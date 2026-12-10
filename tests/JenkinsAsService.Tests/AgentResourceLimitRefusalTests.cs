// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// #166 B12 and the unit-testable half of B8: what is refused for <c>Agent:PriorityClass</c>,
/// <c>Agent:JobMemoryLimitMb</c> and <c>Agent:CpuRatePercent</c>, at service start and in <c>update-secret</c>.
/// </summary>
public class AgentResourceLimitRefusalTests
{
    private static ServiceSettings Settings(Action<AgentSettings> configure)
    {
        var settings = new ServiceSettings
        {
            Connection = new() { Url = "https://jenkins:8443" },
            Secret = new() { Value = "cipher", Mode = SecretMode.Unprotected },
        };
        configure(settings.Agent);
        return settings;
    }

    [Fact]
    public void An_undefined_priority_class_is_refused_by_name()
    {
        var act = () => ServiceSettingsValidator.Validate(Settings(a => a.PriorityClass = (AgentPriority)99));

        act.Should().Throw<InvalidOperationException>()
            .WithMessage($"*{ConfigKeys.Agent.PriorityClassPath}*{AgentJobLimits.PriorityNames}*");
    }

    [Theory]
    [InlineData(AgentPriority.Normal)]
    [InlineData(AgentPriority.BelowNormal)]
    [InlineData(AgentPriority.Idle)]
    public void Every_defined_priority_class_is_accepted(AgentPriority priority)
    {
        var act = () => ServiceSettingsValidator.Validate(Settings(a => a.PriorityClass = priority));

        act.Should().NotThrow();
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    [InlineData(63)]
    [InlineData(AgentJobLimits.MaxMemoryLimitMb + 1)]
    public void A_memory_cap_outside_zero_or_64MB_to_the_maximum_is_refused(int megabytes)
    {
        var act = () => ServiceSettingsValidator.Validate(Settings(a => a.JobMemoryLimitMb = megabytes));

        act.Should().Throw<InvalidOperationException>()
            .WithMessage($"*{ConfigKeys.Agent.JobMemoryLimitMbPath}*");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(AgentJobLimits.MinMemoryLimitMb)]
    [InlineData(4095)]
    public void A_memory_cap_of_zero_or_within_range_is_accepted(int megabytes)
    {
        var act = () => ServiceSettingsValidator.Validate(Settings(a => a.JobMemoryLimitMb = megabytes));

        act.Should().NotThrow();
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(101)]
    public void A_cpu_rate_outside_zero_to_100_is_refused(int percent)
    {
        var act = () => ServiceSettingsValidator.Validate(Settings(a => a.CpuRatePercent = percent));

        act.Should().Throw<InvalidOperationException>()
            .WithMessage($"*{ConfigKeys.Agent.CpuRatePercentPath}*{AgentJobLimits.CpuRateFormat}*");
    }

    /// <summary>B8: a 32-bit service takes the cap as a pointer-sized byte count, which tops out below 4 GiB.</summary>
    [Theory]
    [InlineData(4, AgentJobLimits.MaxMemoryLimitMb32Bit)]
    [InlineData(8, AgentJobLimits.MaxMemoryLimitMb)]
    public void The_largest_memory_cap_follows_the_pointer_size(int pointerSize, int expected) =>
        AgentJobLimits.MaxMemoryLimitMbFor(pointerSize).Should().Be(expected);

    [Fact]
    public void On_a_32_bit_process_4096_MB_is_refused_and_the_message_names_the_x86_limit()
    {
        const int x86Max = AgentJobLimits.MaxMemoryLimitMb32Bit;

        AgentJobLimits.IsValidMemoryLimit(x86Max, x86Max).Should().BeTrue();
        AgentJobLimits.IsValidMemoryLimit(x86Max + 1, x86Max).Should().BeFalse();
        AgentJobLimits.MemoryLimitRange(x86Max).Should().Contain("32-bit (x86)").And.Contain(x86Max.ToString());
        AgentJobLimits.MemoryLimitRange(AgentJobLimits.MaxMemoryLimitMb).Should().NotContain("x86");
    }
}
