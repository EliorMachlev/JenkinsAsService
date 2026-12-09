// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// CPU priority class of the agent and every build process under it (<c>Agent:PriorityClass</c>), applied through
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
    /// <summary>Largest accepted <c>Agent:JobMemoryLimitMb</c>: 1 TiB in MB, far above any build host.</summary>
    internal const int MaxMemoryLimitMb = 1024 * 1024;

    /// <summary>Smallest non-zero <c>Agent:JobMemoryLimitMb</c>: below it a JVM cannot even start.</summary>
    internal const int MinMemoryLimitMb = 64;

    /// <summary>No limit: the job holds the tree for the graceful stop only.</summary>
    public static AgentJobLimits None { get; } = new(AgentPriority.Normal, 0, 0);

    /// <summary>True when at least one limit is set.</summary>
    public bool Any => Priority != AgentPriority.Normal || MemoryLimitMb > 0 || CpuRatePercent > 0;

    /// <summary>The limits of <paramref name="agent"/>.</summary>
    internal static AgentJobLimits From(AgentSettings agent) =>
        new(agent.PriorityClass, agent.JobMemoryLimitMb, agent.CpuRatePercent);

    /// <summary>True when <paramref name="value"/> is a valid <c>Agent:JobMemoryLimitMb</c>: 0 (none) or 64 MB to 1 TiB.</summary>
    internal static bool IsValidMemoryLimit(int value) =>
        value == 0 || value is >= MinMemoryLimitMb and <= MaxMemoryLimitMb;

    /// <summary>True when <paramref name="value"/> is a valid <c>Agent:CpuRatePercent</c>: 0 (none) or 1-100.</summary>
    internal static bool IsValidCpuRate(int value) => value is >= 0 and <= 100;

    /// <summary>
    /// True when a peak of <paramref name="peakBytes"/> committed bytes means the job ran into its memory cap: an
    /// allocation over it fails rather than being counted, so a peak within 5% of the cap is the trace it leaves.
    /// </summary>
    internal bool ReachedMemoryLimit(long peakBytes) =>
        MemoryLimitMb > 0 && peakBytes >= MemoryLimitMb * 1024L * 1024L * 95 / 100;
}
