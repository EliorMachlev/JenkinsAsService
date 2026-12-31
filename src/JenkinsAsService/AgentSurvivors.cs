// Copyright (c) 2024 All rights reserved

using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace JenkinsAsService;

/// <summary>A process a crashed agent left running, as <see cref="CrashedAgentCleanup"/> judges it.</summary>
/// <param name="Id">The PID.</param>
/// <param name="Name">The image name without extension.</param>
/// <param name="StartedUtc">When it started, which tells a reused PID apart; null when it cannot be read.</param>
/// <param name="ParentId">The PID that started it, which may be gone or reused; null when it cannot be read.</param>
/// <param name="CommandLine">Its command line, never logged (it can hold secrets); null when it cannot be read.</param>
public sealed record SurvivingProcess(int Id, string Name, DateTime? StartedUtc, int? ParentId, string? CommandLine)
{
    /// <summary>
    /// A console window host. It exits with the last process on its console, and ending it early would take those
    /// processes along, a healthy step included: it is never judged nor ended by itself.
    /// </summary>
    internal bool IsConsoleHost =>
        string.Equals(Name, "conhost", StringComparison.OrdinalIgnoreCase)
        || string.Equals(Name, "OpenConsole", StringComparison.OrdinalIgnoreCase);
}

/// <summary>
/// The processes that outlived a crashed agent, taken over from it (<see cref="IAgentProcess.TakeSurvivors"/>).
/// Disposing ends them, and so does the death of this service; <see cref="Release"/> lets them run on.
/// </summary>
public interface IAgentSurvivors : IDisposable
{
    /// <summary>The processes still running. Never throws.</summary>
    IReadOnlyList<SurvivingProcess> Processes();

    /// <summary>Ends one process, if it is still the one described. False, with <paramref name="failure"/>, when it
    /// could not be ended; true when it is gone already. Never throws.</summary>
    bool TryEnd(SurvivingProcess process, out string? failure);

    /// <summary>Ends every process at once. False when Windows refused.</summary>
    bool EndAll();

    /// <summary>Lets go of the processes without ending them.</summary>
    void Release();
}

/// <summary>The production <see cref="IAgentSurvivors"/>: the crashed agent's job object.</summary>
internal sealed class JobSurvivors(AgentJobObject job) : IAgentSurvivors
{
    public IReadOnlyList<SurvivingProcess> Processes() => job.ProcessIds().Select(Describe).OfType<SurvivingProcess>().ToList();

    public bool TryEnd(SurvivingProcess process, out string? failure)
    {
        failure = null;
        try
        {
            using var target = Process.GetProcessById(process.Id);
            // Held from here on, so the PID cannot be reused between the check and the kill.
            _ = target.SafeHandle;
            if (process.StartedUtc is null || target.StartTime.ToUniversalTime() != process.StartedUtc)
            {
                return true; // another process under a reused PID
            }

            target.Kill();
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return true; // already gone
        }
        catch (Exception ex) when (ex is Win32Exception or NotSupportedException)
        {
            failure = ex.Message;
            return false;
        }
    }

    public bool EndAll() => job.TerminateAll();

    public void Release()
    {
        job.TryClearEndWithService(out _);
        job.Dispose();
    }

    public void Dispose() => job.Dispose();

    // Null when the process has gone meanwhile. What cannot be read stays null, and is then never judged an orphan.
    private static SurvivingProcess? Describe(int id)
    {
        try
        {
            using var process = Process.GetProcessById(id);
            DateTime? started = null;
            try
            {
                started = process.StartTime.ToUniversalTime();
            }
            catch (Exception ex) when (ex is Win32Exception or NotSupportedException)
            {
                // Access denied: unknown.
            }

            return new SurvivingProcess(id, process.ProcessName, started, ProcessDetails.ParentId(id),
                ProcessDetails.CommandLine(id));
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return null;
        }
        catch (Exception ex) when (ex is Win32Exception or NotSupportedException)
        {
            return new SurvivingProcess(id, "unknown", null, null, null);
        }
    }
}

/// <summary>What <see cref="Process"/> does not tell about another process: its parent and its command line.</summary>
internal static class ProcessDetails
{
    /// <summary>The PID that started <paramref name="id"/>, or null when it cannot be read.</summary>
    internal static int? ParentId(int id)
    {
        using var process = Open(id);
        if (process is null)
        {
            return null;
        }

        var size = 6 * IntPtr.Size; // PROCESS_BASIC_INFORMATION
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            return NativeMethods.NtQueryInformationProcess(
                process, NativeMethods.ProcessBasicInformation, buffer, size, out _) == 0
                ? (int)Marshal.ReadIntPtr(buffer, 5 * IntPtr.Size) // InheritedFromUniqueProcessId
                : null;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>The command line of <paramref name="id"/>, or null when it cannot be read.</summary>
    internal static string? CommandLine(int id)
    {
        using var process = Open(id);
        if (process is null)
        {
            return null;
        }

        // The first call only asks for the size. A UNICODE_STRING, its text behind it in the same buffer.
        _ = NativeMethods.NtQueryInformationProcess(
            process, NativeMethods.ProcessCommandLineInformation, IntPtr.Zero, 0, out var size);
        if (size < 2 * IntPtr.Size)
        {
            return null;
        }

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (NativeMethods.NtQueryInformationProcess(
                    process, NativeMethods.ProcessCommandLineInformation, buffer, size, out _) != 0)
            {
                return null;
            }

            var bytes = (ushort)Marshal.ReadInt16(buffer);
            var text = Marshal.ReadIntPtr(buffer, IntPtr.Size);
            return text == IntPtr.Zero ? null : Marshal.PtrToStringUni(text, bytes / sizeof(char));
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static SafeProcessHandle? Open(int id)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        var handle = NativeMethods.OpenProcess(NativeMethods.ProcessQueryLimitedInformation, false, id);
        if (!handle.IsInvalid)
        {
            return handle;
        }

        handle.Dispose();
        return null;
    }

    private static class NativeMethods
    {
        internal const uint ProcessQueryLimitedInformation = 0x1000;
        internal const int ProcessBasicInformation = 0;
        internal const int ProcessCommandLineInformation = 60; // Windows 8.1 / Server 2012 R2 and later

        [DllImport("kernel32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern SafeProcessHandle OpenProcess(
            uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, int processId);

        [DllImport("ntdll.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern int NtQueryInformationProcess(
            SafeProcessHandle process, int informationClass, IntPtr information, int length, out int returnLength);
    }
}
