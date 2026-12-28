// Copyright (c) 2024 All rights reserved
using System.Globalization;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// #166 B12 and the unit-testable half of B8: what is refused for <c>Limits:Priority</c>,
/// <c>Limits:MemoryMb</c> and <c>Limits:CpuPercent</c>, at service start and in <c>update-secret</c>.
/// </summary>
public class AgentResourceLimitRefusalTests
{
    private static ServiceSettings Settings(Action<LimitSettings> configure)
    {
        var settings = new ServiceSettings { Url = "https://jenkins:8443", Secret = "cipher" };
        configure(settings.Limits);
        return settings;
    }

    [Fact]
    public void AnUndefinedPriorityClassIsRefusedByName()
    {
        var act = () => ServiceSettingsValidator.Validate(Settings(a => a.Priority = (AgentPriority)99));

        act.Should().Throw<InvalidOperationException>()
            .WithMessage($"*{ConfigKeys.Limits.PriorityPath}*{AgentJobLimits.PriorityNames}*");
    }

    [Theory]
    [InlineData(AgentPriority.Normal)]
    [InlineData(AgentPriority.BelowNormal)]
    [InlineData(AgentPriority.Idle)]
    public void EveryDefinedPriorityClassIsAccepted(AgentPriority priority)
    {
        var act = () => ServiceSettingsValidator.Validate(Settings(a => a.Priority = priority));

        act.Should().NotThrow();
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    [InlineData(63)]
    [InlineData(AgentJobLimits.MaxMemoryLimitMb + 1)]
    public void AMemoryCapOutsideZeroOr64MBToTheMaximumIsRefused(int megabytes)
    {
        var act = () => ServiceSettingsValidator.Validate(Settings(a => a.MemoryMb = megabytes));

        act.Should().Throw<InvalidOperationException>()
            .WithMessage($"*{ConfigKeys.Limits.MemoryMbPath}*");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(AgentJobLimits.MinMemoryLimitMb)]
    [InlineData(4095)]
    public void AMemoryCapOfZeroOrWithinRangeIsAccepted(int megabytes)
    {
        var act = () => ServiceSettingsValidator.Validate(Settings(a => a.MemoryMb = megabytes));

        act.Should().NotThrow();
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(101)]
    public void ACpuRateOutsideZeroTo100IsRefused(int percent)
    {
        var act = () => ServiceSettingsValidator.Validate(Settings(a => a.CpuPercent = percent));

        act.Should().Throw<InvalidOperationException>()
            .WithMessage($"*{ConfigKeys.Limits.CpuPercentPath}*{AgentJobLimits.CpuRateFormat}*");
    }

    /// <summary>B8: a 32-bit service takes the cap as a pointer-sized byte count, which tops out below 4 GiB.</summary>
    [Theory]
    [InlineData(4, AgentJobLimits.MaxMemoryLimitMb32Bit)]
    [InlineData(8, AgentJobLimits.MaxMemoryLimitMb)]
    public void TheLargestMemoryCapFollowsThePointerSize(int pointerSize, int expected) =>
        AgentJobLimits.MaxMemoryLimitMbFor(pointerSize).Should().Be(expected);

    [Fact]
    public void OnA32BitProcess4096MBIsRefusedAndTheMessageNamesTheX86Limit()
    {
        const int x86Max = AgentJobLimits.MaxMemoryLimitMb32Bit;

        AgentJobLimits.IsValidMemoryLimit(x86Max, x86Max).Should().BeTrue();
        AgentJobLimits.IsValidMemoryLimit(x86Max + 1, x86Max).Should().BeFalse();
        AgentJobLimits.MemoryLimitRange(x86Max).Should().Contain("32-bit (x86)").And
            .Contain(x86Max.ToString(CultureInfo.InvariantCulture));
        AgentJobLimits.MemoryLimitRange(AgentJobLimits.MaxMemoryLimitMb).Should().NotContain("x86");
    }
}
