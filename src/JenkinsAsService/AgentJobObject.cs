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
/// With <see cref="AgentJobLimits.EndWithService"/> the job is <c>JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE</c>: Windows
/// closes the handle of a service that died, which ends the agent and its builds at once instead of leaving them
/// connected and unsupervised. After a crash of the agent alone <see cref="TryClearEndWithService"/> takes that
/// back before the handle is closed, so a Pipeline step that outlived its agent runs on and Jenkins can reattach
/// to it. <c>JOB_OBJECT_LIMIT_BREAKAWAY_OK</c> is set so a build tool that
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
    /// Creates a job with <paramref name="limits"/> and assigns <paramref name="process"/> to it. Null with
    /// <paramref name="error"/> set when that fails; the caller then falls back to the parent-PID walk alone.
    /// A limit Windows refuses does not cost the job: it is created without that limit and
    /// <paramref name="limitError"/> says which one and why.
    /// </summary>
    internal static AgentJobObject? TryCreateFor(Process process, AgentJobLimits limits, out string? error,
        out string? limitError)
    {
        error = null;
        limitError = null;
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

        // The flags alone, then each limit on top of them, so a refused limit never costs the graceful stop
        // its job, nor the other limit.
        if (!ApplyExtendedLimits(limits, set => SetExtendedLimits(job, set), out var basicError, out limitError))
        {
            error = $"SetInformationJobObject failed: {basicError}";
            job.Dispose();
            return null;
        }

        if (limits.CpuRatePercent > 0)
        {
            // A hard cap on the whole job, java.exe included: busy builds can use all of it and delay remoting's ping
            // replies. Kept hard (not weight-based) because the setting promises a percentage; the risk is documented.
            var rate = new NativeMethods.JobObjectCpuRateControlInformation
            {
                ControlFlags = NativeMethods.JobObjectCpuRateControlEnable | NativeMethods.JobObjectCpuRateControlHardCap,
                // In hundredths of a percent of the whole machine (all processors).
                CpuRate = (uint)(limits.CpuRatePercent * 100),
            };
            if (!NativeMethods.SetInformationJobObject(job, NativeMethods.JobObjectCpuRateControlInformationClass,
                    ref rate, Marshal.SizeOf<NativeMethods.JobObjectCpuRateControlInformation>()))
            {
                var cpuError = $"{ConfigKeys.Limits.CpuPercentPath} not applied: " +
                               new Win32Exception(Marshal.GetLastWin32Error()).Message;
                limitError = limitError is null ? cpuError : $"{limitError}; {cpuError}";
            }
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

    /// <summary>
    /// Sets the job's extended limits through <paramref name="trySet"/>, which applies one whole limit set and
    /// returns null, or why Windows refused it. First the flags alone (breakaway, and
    /// kill-on-close if asked for): false, with <paramref name="error"/>,
    /// when even that is refused. Then <c>Limits:Priority</c> and <c>Limits:MemoryMb</c> one at a time,
    /// each call carrying what was accepted before it (a set replaces the job's limits), so a refused priority does
    /// not cost the memory cap or the reverse. After a refusal the accepted set is applied again, in case the failed
    /// call changed anything. <paramref name="limitError"/> names each refused setting with the reason.
    /// </summary>
    internal static bool ApplyExtendedLimits(AgentJobLimits limits, Func<AgentJobLimits, string?> trySet,
        out string? error, out string? limitError)
    {
        limitError = null;
        var applied = AgentJobLimits.None with { EndWithService = limits.EndWithService };
        error = trySet(applied);
        if (error is not null)
        {
            return false;
        }

        var refused = new List<string>();
        if (limits.Priority != AgentPriority.Normal)
        {
            applied = Add(applied with { Priority = limits.Priority }, ConfigKeys.Limits.PriorityPath);
        }

        if (limits.MemoryLimitMb > 0)
        {
            applied = Add(applied with { MemoryLimitMb = limits.MemoryLimitMb }, ConfigKeys.Limits.MemoryMbPath);
        }

        limitError = refused.Count == 0 ? null : string.Join("; ", refused);
        return true;

        AgentJobLimits Add(AgentJobLimits next, string setting)
        {
            if (trySet(next) is not { } reason)
            {
                return next;
            }

            refused.Add($"{setting} not applied: {reason}");
            trySet(applied);
            return applied;
        }
    }

    private static string? SetExtendedLimits(SafeFileHandle job, AgentJobLimits limits)
    {
        var info = ExtendedLimits(limits);
        return NativeMethods.SetInformationJobObject(job, NativeMethods.JobObjectExtendedLimitInformationClass,
            ref info, Marshal.SizeOf<NativeMethods.JobObjectExtendedLimitInformation>())
            ? null
            : new Win32Exception(Marshal.GetLastWin32Error()).Message;
    }

    /// <summary>The extended limits for <paramref name="limits"/>, always with breakaway allowed.</summary>
    private static NativeMethods.JobObjectExtendedLimitInformation ExtendedLimits(AgentJobLimits limits)
    {
        var flags = NativeMethods.JobObjectLimitBreakawayOk;
        if (limits.EndWithService)
        {
            flags |= NativeMethods.JobObjectLimitKillOnJobClose;
        }

        uint priorityClass = 0;
        if (limits.Priority != AgentPriority.Normal)
        {
            flags |= NativeMethods.JobObjectLimitPriorityClass;
            priorityClass = limits.Priority == AgentPriority.Idle
                ? NativeMethods.IdlePriorityClass
                : NativeMethods.BelowNormalPriorityClass;
        }

        UIntPtr jobMemory = UIntPtr.Zero;
        if (limits.MemoryLimitMb > 0)
        {
            flags |= NativeMethods.JobObjectLimitJobMemory;
            jobMemory = JobMemoryLimitBytes(limits.MemoryLimitMb, nuint.MaxValue);
        }

        return new NativeMethods.JobObjectExtendedLimitInformation
        {
            BasicLimitInformation = new NativeMethods.JobObjectBasicLimitInformation
            {
                LimitFlags = flags,
                PriorityClass = priorityClass,
            },
            JobMemoryLimit = jobMemory,
        };
    }

    /// <summary>
    /// <paramref name="memoryLimitMb"/> in bytes, saturated at <paramref name="maxBytes"/> (the largest pointer-sized
    /// value) rather than wrapped: in a 32-bit process 4096 MB would otherwise truncate to 0. The validator already
    /// refuses a cap the process cannot apply; this keeps a value that slipped past it from becoming no memory at all.
    /// </summary>
    internal static nuint JobMemoryLimitBytes(int memoryLimitMb, ulong maxBytes) =>
        (nuint)Math.Min((ulong)memoryLimitMb * 1024UL * 1024UL, maxBytes);

    /// <summary>The most memory the job ever had committed, in bytes; null when it cannot be read.</summary>
    internal long? PeakJobMemoryUsed
    {
        get
        {
            if (_job.IsClosed)
            {
                return null;
            }

            return NativeMethods.QueryInformationJobObject(_job, NativeMethods.JobObjectExtendedLimitInformationClass,
                out NativeMethods.JobObjectExtendedLimitInformation info,
                Marshal.SizeOf<NativeMethods.JobObjectExtendedLimitInformation>(), IntPtr.Zero)
                ? (long)info.PeakJobMemoryUsed.ToUInt64()
                : null;
        }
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

    /// <summary>
    /// Every process ever put in the job, including those that have exited: it only grows, so a process that started
    /// and ended between two reads still shows. Null when it cannot be read or the handle is closed.
    /// </summary>
    internal int? TotalProcessCount
    {
        get
        {
            if (_job.IsClosed)
            {
                return null;
            }

            return NativeMethods.QueryInformationJobObject(_job, NativeMethods.JobObjectBasicAccountingInformationClass,
                out NativeMethods.JobObjectBasicAccountingInformation info,
                Marshal.SizeOf<NativeMethods.JobObjectBasicAccountingInformation>(), IntPtr.Zero)
                ? info.TotalProcesses
                : null;
        }
    }

    /// <summary>The IDs of the processes in the job; empty once the handle is closed, null when it cannot be read.</summary>
    internal IReadOnlyList<int>? ProcessIds()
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
                    return null;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        return null;
    }

    /// <summary>
    /// Takes <see cref="AgentJobLimits.EndWithService"/> back, so closing the handle leaves the processes running;
    /// the other limits stay as they are. False, with <paramref name="error"/>, when Windows refused.
    /// </summary>
    internal bool TryClearEndWithService(out string? error)
    {
        error = null;
        if (_job.IsClosed)
        {
            return true; // closing it already decided what happened to the processes
        }

        // Read back rather than rebuilt: a limit Windows refused at the start must not be tried again here.
        var size = Marshal.SizeOf<NativeMethods.JobObjectExtendedLimitInformation>();
        if (NativeMethods.QueryInformationJobObject(_job, NativeMethods.JobObjectExtendedLimitInformationClass,
                out NativeMethods.JobObjectExtendedLimitInformation info, size, IntPtr.Zero))
        {
            info.BasicLimitInformation.LimitFlags &= ~NativeMethods.JobObjectLimitKillOnJobClose;
            if (NativeMethods.SetInformationJobObject(
                    _job, NativeMethods.JobObjectExtendedLimitInformationClass, ref info, size))
            {
                return true;
            }
        }

        error = new Win32Exception(Marshal.GetLastWin32Error()).Message;
        return false;
    }

    /// <summary>Terminates every process in the job. False when that failed or the handle is closed.</summary>
    internal bool TerminateAll(uint exitCode = 1) => !_job.IsClosed && NativeMethods.TerminateJobObject(_job, exitCode);

    public void Dispose() => _job.Dispose();

    private static class NativeMethods
    {
        internal const int JobObjectBasicAccountingInformationClass = 1;
        internal const int JobObjectBasicProcessIdListClass = 3;
        internal const int JobObjectExtendedLimitInformationClass = 9;
        internal const int JobObjectCpuRateControlInformationClass = 15;
        internal const uint JobObjectLimitPriorityClass = 0x00000020;
        internal const uint JobObjectLimitJobMemory = 0x00000200;
        internal const uint JobObjectLimitBreakawayOk = 0x00000800;
        internal const uint JobObjectLimitKillOnJobClose = 0x00002000;
        internal const uint JobObjectCpuRateControlEnable = 0x1;
        internal const uint JobObjectCpuRateControlHardCap = 0x4;
        internal const uint IdlePriorityClass = 0x00000040;
        internal const uint BelowNormalPriorityClass = 0x00004000;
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

        /// <summary>JOBOBJECT_CPU_RATE_CONTROL_INFORMATION with the CpuRate member of its union.</summary>
        [StructLayout(LayoutKind.Sequential)]
        internal struct JobObjectCpuRateControlInformation
        {
            internal uint ControlFlags;
            internal uint CpuRate;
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
        internal static extern bool SetInformationJobObject(
            SafeFileHandle job, int infoClass, ref JobObjectCpuRateControlInformation info, int length);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool QueryInformationJobObject(
            SafeFileHandle job, int infoClass, out JobObjectExtendedLimitInformation info, int length, IntPtr returnLength);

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
