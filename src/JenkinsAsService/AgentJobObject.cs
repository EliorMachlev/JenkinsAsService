// Copyright (c) 2024 All rights reserved

using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace JenkinsAsService;

/// <summary>
/// A Windows job object holding the agent's <c>java.exe</c> and, by inheritance, every process it starts.
/// <para>
/// It exists for the graceful stop. Once <c>java.exe</c> has exited on the stop signal, the build processes it
/// started are orphans: a parent-PID walk (<c>Process.Kill(entireProcessTree: true)</c>) starts from a process
/// that no longer exists and finds none of them. The job still holds them, so a stop can both wait for them
/// and, when the stop timeout runs out, terminate them.
/// </para>
/// <para>
/// Deliberately <b>not</b> <c>JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE</c>: closing the handle (disposing the agent
/// after a crash, or this service dying) leaves the processes alone, exactly as before the job existed, so
/// nothing changes outside a deliberate stop. <c>JOB_OBJECT_LIMIT_BREAKAWAY_OK</c> is set so a build tool that
/// asks to leave the job with <c>CREATE_BREAKAWAY_FROM_JOB</c> still can - without it that CreateProcess fails
/// with access denied, a build break this service would have introduced.
/// </para>
/// <para>
/// Limits: the process is assigned just after it starts, so a child started in that window (in practice none:
/// the JVM is still initialising) is outside the job; and a child that broke away is outside it by request.
/// Both are still reached by the parent-PID walk while <c>java.exe</c> lives.
/// </para>
/// </summary>
internal sealed class AgentJobObject : IDisposable
{
    private readonly SafeFileHandle _job;

    private AgentJobObject(SafeFileHandle job) => _job = job;

    /// <summary>
    /// Creates a job and assigns <paramref name="process"/> to it. Null with <paramref name="error"/> set when
    /// that fails; the caller then falls back to the parent-PID walk alone.
    /// </summary>
    internal static AgentJobObject? TryCreateFor(Process process, out string? error)
    {
        error = null;
        if (!OperatingSystem.IsWindows())
        {
            error = "job objects are Windows-only";
            return null;
        }

        var job = NativeMethods.CreateJobObject(IntPtr.Zero, null);
        if (job.IsInvalid)
        {
            error = $"CreateJobObject failed: {new Win32Exception(Marshal.GetLastWin32Error()).Message}";
            job.Dispose();
            return null;
        }

        var limits = new NativeMethods.JobObjectExtendedLimitInformation
        {
            BasicLimitInformation = new NativeMethods.JobObjectBasicLimitInformation
            {
                LimitFlags = NativeMethods.JobObjectLimitBreakawayOk,
            },
        };

        if (!NativeMethods.SetInformationJobObject(job, NativeMethods.JobObjectExtendedLimitInformationClass,
                ref limits, Marshal.SizeOf<NativeMethods.JobObjectExtendedLimitInformation>()))
        {
            error = $"SetInformationJobObject failed: {new Win32Exception(Marshal.GetLastWin32Error()).Message}";
            job.Dispose();
            return null;
        }

        try
        {
            if (!NativeMethods.AssignProcessToJobObject(job, process.SafeHandle))
            {
                error = $"AssignProcessToJobObject failed: {new Win32Exception(Marshal.GetLastWin32Error()).Message}";
                job.Dispose();
                return null;
            }
        }
        catch (InvalidOperationException)
        {
            // The process has no handle (it was never started, or already disposed).
            error = "the process has already gone";
            job.Dispose();
            return null;
        }

        return new AgentJobObject(job);
    }

    /// <summary>The number of processes in the job that are still running. Zero once the handle is closed.</summary>
    internal int ActiveProcessCount
    {
        get
        {
            if (_job.IsClosed)
            {
                return 0;
            }

            return NativeMethods.QueryInformationJobObject(_job, NativeMethods.JobObjectBasicAccountingInformationClass,
                out NativeMethods.JobObjectBasicAccountingInformation info,
                Marshal.SizeOf<NativeMethods.JobObjectBasicAccountingInformation>(), IntPtr.Zero)
                ? info.ActiveProcesses
                : 0;
        }
    }

    /// <summary>The IDs of the processes in the job. Empty when it cannot be read or the handle is closed.</summary>
    internal IReadOnlyList<int> ProcessIds()
    {
        if (_job.IsClosed)
        {
            return [];
        }

        // JOBOBJECT_BASIC_PROCESS_ID_LIST: two DWORDs (assigned, in list), then ULONG_PTR ids. Grow and retry
        // while the job holds more than the buffer has room for.
        for (var capacity = 64; capacity <= 65_536; capacity *= 4)
        {
            var size = 8 + (capacity * IntPtr.Size);
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                if (NativeMethods.QueryInformationJobObject(
                        _job, NativeMethods.JobObjectBasicProcessIdListClass, buffer, size, IntPtr.Zero))
                {
                    var count = Marshal.ReadInt32(buffer, 4);
                    var ids = new int[count];
                    for (var i = 0; i < count; i++)
                    {
                        ids[i] = (int)Marshal.ReadIntPtr(buffer, 8 + (i * IntPtr.Size));
                    }

                    return ids;
                }

                if (Marshal.GetLastWin32Error() != NativeMethods.ErrorMoreData)
                {
                    return [];
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        return [];
    }

    /// <summary>Terminates every process in the job. False when that failed or the handle is closed.</summary>
    internal bool TerminateAll(uint exitCode = 1) => !_job.IsClosed && NativeMethods.TerminateJobObject(_job, exitCode);

    public void Dispose() => _job.Dispose();

    private static class NativeMethods
    {
        internal const int JobObjectBasicAccountingInformationClass = 1;
        internal const int JobObjectBasicProcessIdListClass = 3;
        internal const int JobObjectExtendedLimitInformationClass = 9;
        internal const uint JobObjectLimitBreakawayOk = 0x00000800;
        internal const int ErrorMoreData = 234;

        [StructLayout(LayoutKind.Sequential)]
        internal struct JobObjectBasicLimitInformation
        {
            internal long PerProcessUserTimeLimit;
            internal long PerJobUserTimeLimit;
            internal uint LimitFlags;
            internal UIntPtr MinimumWorkingSetSize;
            internal UIntPtr MaximumWorkingSetSize;
            internal uint ActiveProcessLimit;
            internal UIntPtr Affinity;
            internal uint PriorityClass;
            internal uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct IoCounters
        {
            internal ulong ReadOperationCount;
            internal ulong WriteOperationCount;
            internal ulong OtherOperationCount;
            internal ulong ReadTransferCount;
            internal ulong WriteTransferCount;
            internal ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct JobObjectExtendedLimitInformation
        {
            internal JobObjectBasicLimitInformation BasicLimitInformation;
            internal IoCounters IoInfo;
            internal UIntPtr ProcessMemoryLimit;
            internal UIntPtr JobMemoryLimit;
            internal UIntPtr PeakProcessMemoryUsed;
            internal UIntPtr PeakJobMemoryUsed;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct JobObjectBasicAccountingInformation
        {
            internal long TotalUserTime;
            internal long TotalKernelTime;
            internal long ThisPeriodTotalUserTime;
            internal long ThisPeriodTotalKernelTime;
            internal uint TotalPageFaultCount;
            internal int TotalProcesses;
            internal int ActiveProcesses;
            internal int TotalTerminatedProcesses;
        }

        [DllImport("kernel32.dll", EntryPoint = "CreateJobObjectW", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern SafeFileHandle CreateJobObject(IntPtr jobAttributes, string? name);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SetInformationJobObject(
            SafeFileHandle job, int infoClass, ref JobObjectExtendedLimitInformation info, int length);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeProcessHandle process);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool QueryInformationJobObject(
            SafeFileHandle job, int infoClass, out JobObjectBasicAccountingInformation info, int length, IntPtr returnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool QueryInformationJobObject(
            SafeFileHandle job, int infoClass, IntPtr info, int length, IntPtr returnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool TerminateJobObject(SafeFileHandle job, uint exitCode);
    }
}
