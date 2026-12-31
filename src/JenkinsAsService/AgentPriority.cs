// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// CPU priority class of the agent and every build process under it (<c>Limits:Priority</c>), applied through
/// the agent's job object. Nothing above Normal: a build outranking interactive work is never wanted, and raising
/// a job's priority needs a privilege the service account may not hold.
/// </summary>
public enum AgentPriority
{
    /// <summary>Windows' default for a service child; nothing is set on the job.</summary>
    Normal,

    /// <summary>Below other Normal processes: builds yield to the rest of the machine.</summary>
    BelowNormal,

    /// <summary>Runs only when the machine is otherwise idle.</summary>
    Idle,
}

/// <summary>The resource limits applied to the agent's job object (#136). <see cref="None"/> applies nothing.</summary>
/// <param name="Priority">The priority class of every process in the job.</param>
/// <param name="MemoryLimitMb">The commit cap of the whole job, MB; 0 = none.</param>
/// <param name="CpuRatePercent">The hard CPU cap of the whole job, percent of the machine; 0 = none.</param>
public sealed record AgentJobLimits(AgentPriority Priority, int MemoryLimitMb, int CpuRatePercent)
{
    /// <summary>Largest accepted <c>Limits:MemoryMb</c>: 1 TiB in MB, far above any build host.</summary>
    internal const int MaxMemoryLimitMb = 1024 * 1024;

    /// <summary>
    /// Largest <c>Limits:MemoryMb</c> a 32-bit (x86) service can apply: the job object takes the cap as a
    /// pointer-sized byte count, which tops out just under 4 GiB, so 4096 MB would wrap to 0.
    /// </summary>
    internal const int MaxMemoryLimitMb32Bit = 4095;

    /// <summary>The largest <c>Limits:MemoryMb</c> this process can apply.</summary>
    internal static int EffectiveMaxMemoryLimitMb => MaxMemoryLimitMbFor(IntPtr.Size);

    /// <summary>The largest cap a process with pointers of <paramref name="pointerSize"/> bytes can apply.</summary>
    internal static int MaxMemoryLimitMbFor(int pointerSize) =>
        pointerSize == 4 ? MaxMemoryLimitMb32Bit : MaxMemoryLimitMb;

    /// <summary>
    /// The accepted <c>Limits:MemoryMb</c> values in words, for messages: 0, or 64 MB to
    /// <see cref="EffectiveMaxMemoryLimitMb"/>, naming the 32-bit cap when it is the one that applies.
    /// </summary>
    internal static string MemoryLimitRange(int maxMb) =>
        $"0 (no cap) or a whole number of MB from {MinMemoryLimitMb} to {maxMb}"
        + (maxMb == MaxMemoryLimitMb32Bit ? ", the most a 32-bit (x86) installation can apply" : "");

    /// <summary>Smallest non-zero <c>Limits:MemoryMb</c>: below it a JVM cannot even start.</summary>
    internal const int MinMemoryLimitMb = 64;

    /// <summary>No limit: the job holds the tree for the graceful stop only.</summary>
    public static AgentJobLimits None { get; } = new(AgentPriority.Normal, 0, 0);

    /// <summary>
    /// True when Windows ends the job's processes once this service is gone, a crash included. The agent's job
    /// loses it when the agent alone crashes: see <see cref="IAgentProcess.TryLetSurvivorsRun"/>.
    /// </summary>
    public bool EndWithService { get; init; }

    /// <summary>True when at least one limit is set.</summary>
    public bool Any => Priority != AgentPriority.Normal || MemoryLimitMb > 0 || CpuRatePercent > 0;

    /// <summary>The limits of <paramref name="agent"/>.</summary>
    internal static AgentJobLimits From(ServiceSettings agent) =>
        new(agent.Limits.Priority, agent.Limits.MemoryMb, agent.Limits.CpuPercent);

    /// <summary>
    /// True when <paramref name="value"/> is a valid <c>Limits:MemoryMb</c>: 0 (none) or 64 MB to 1 TiB,
    /// or to <see cref="MaxMemoryLimitMb32Bit"/> in a 32-bit process.
    /// </summary>
    internal static bool IsValidMemoryLimit(int value) => IsValidMemoryLimit(value, EffectiveMaxMemoryLimitMb);

    /// <summary><see cref="IsValidMemoryLimit(int)"/> against an explicit largest value.</summary>
    internal static bool IsValidMemoryLimit(int value, int maxMb) =>
        value == 0 || (value >= MinMemoryLimitMb && value <= maxMb);

    /// <summary>What <c>Limits:CpuPercent</c> accepts, in words: the validator's message and <c>update-secret</c>'s share it.</summary>
    internal const string CpuRateFormat = "0 (no cap) or a whole number from 1 to 100 (percent of the machine)";

    /// <summary>The <c>Limits:Priority</c> values for messages, from the enum so a new one cannot be left out.</summary>
    internal static readonly string PriorityNames = OrList(Enum.GetNames<AgentPriority>());

    /// <summary>True when <paramref name="value"/> is a valid <c>Limits:CpuPercent</c>: 0 (none) or 1-100.</summary>
    internal static bool IsValidCpuRate(int value) => value is >= 0 and <= 100;

    /// <summary>
    /// True when a peak of <paramref name="peakBytes"/> committed bytes means the job ran into its memory cap: an
    /// allocation over it fails rather than being counted, so a peak within 5% of the cap is the trace it leaves.
    /// </summary>
    internal bool ReachedMemoryLimit(long peakBytes) =>
        MemoryLimitMb > 0 && peakBytes >= MemoryLimitMb * 1024L * 1024L * 95 / 100;

    // "A, B or C".
    internal static string OrList(string[] names) =>
        names.Length < 2 ? string.Concat(names) : $"{string.Join(", ", names[..^1])} or {names[^1]}";
}
