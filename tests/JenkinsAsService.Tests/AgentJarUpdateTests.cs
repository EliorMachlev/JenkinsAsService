// Copyright (c) 2024 All rights reserved

using FluentAssertions;

namespace JenkinsAsService.Tests;

public sealed class AgentJarUpdateTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 14, 8, 0, 0, TimeSpan.Zero);
    private static readonly AgentTreeActivity Idle = new(ProcessesStarted: 2, BuildProcessesRunning: 0);

    private static AgentJarUpdate Schedule() => new(TimeSpan.FromMinutes(15), TimeSpan.FromMinutes(30), T0);

    [Fact]
    public void ChecksOncePerIntervalFromTheAgentStart()
    {
        var update = Schedule();

        update.CheckDue(T0.AddMinutes(14)).Should().BeFalse();
        update.CheckDue(T0.AddMinutes(15)).Should().BeTrue();

        update.CheckCompleted(T0.AddMinutes(15), newJarAvailable: false);
        update.CheckDue(T0.AddMinutes(29)).Should().BeFalse();
        update.CheckDue(T0.AddMinutes(30)).Should().BeTrue();
    }

    [Fact]
    public void StopsCheckingOnceANewJarIsWaiting()
    {
        var update = Schedule();
        update.CheckCompleted(T0.AddMinutes(15), newJarAvailable: true);

        update.UpdatePending.Should().BeTrue();
        update.CheckDue(T0.AddHours(5)).Should().BeFalse();
    }

    [Fact]
    public void AppliesOnlyAfterTheWholeIdleWindow()
    {
        var update = Schedule();
        update.Observe(Idle, T0);
        update.CheckCompleted(T0.AddMinutes(15), newJarAvailable: true);

        update.Observe(Idle, T0.AddMinutes(29));
        update.ShouldApply(T0.AddMinutes(29)).Should().BeFalse();

        update.Observe(Idle, T0.AddMinutes(30));
        update.ShouldApply(T0.AddMinutes(30)).Should().BeTrue("idleness counts from before the jar was found");
    }

    [Fact]
    public void NeverAppliesWithoutANewJar()
    {
        var update = Schedule();
        update.Observe(Idle, T0);
        update.Observe(Idle, T0.AddHours(3));

        update.ShouldApply(T0.AddHours(3)).Should().BeFalse();
    }

    [Fact]
    public void ARunningBuildProcessRestartsTheIdleWindow()
    {
        var update = Schedule();
        update.CheckCompleted(T0, newJarAvailable: true);
        update.Observe(Idle, T0);
        update.Observe(Idle with { BuildProcessesRunning = 1 }, T0.AddMinutes(20));
        update.Observe(Idle, T0.AddMinutes(21));

        update.ShouldApply(T0.AddMinutes(40)).Should().BeFalse();
        update.Observe(Idle, T0.AddMinutes(51));
        update.ShouldApply(T0.AddMinutes(51)).Should().BeTrue();
    }

    [Fact]
    public void ABuildProcessThatStartedAndEndedBetweenSamplesRestartsTheIdleWindow()
    {
        var update = Schedule();
        update.CheckCompleted(T0, newJarAvailable: true);
        update.Observe(Idle, T0);
        update.Observe(Idle with { ProcessesStarted = 3 }, T0.AddMinutes(20));
        update.IdleFor(T0.AddMinutes(20)).Should().BeNull("a process was started since the last sample");

        update.Observe(Idle with { ProcessesStarted = 3 }, T0.AddMinutes(21));
        update.ShouldApply(T0.AddMinutes(31)).Should().BeFalse();
        update.IdleFor(T0.AddMinutes(31)).Should().Be(TimeSpan.FromMinutes(10));
    }

    [Fact]
    public void AnUnobservableTreeCountsAsBusy()
    {
        var update = Schedule();
        update.CheckCompleted(T0, newJarAvailable: true);
        update.Observe(null, T0);
        update.Observe(null, T0.AddHours(2));

        update.ShouldApply(T0.AddHours(2)).Should().BeFalse();
    }

    [Theory]
    [InlineData("0", false, true)]
    [InlineData("59s", false, true)]
    [InlineData("1m", true, true)]
    [InlineData("7d", true, true)]
    [InlineData("10081m", false, false)]
    public void ValidatesTheDurations(string text, bool validInterval, bool validIdle)
    {
        Duration.TryParse(text, out var value).Should().BeTrue();
        AgentJarUpdate.IsValidCheckInterval(value).Should().Be(validInterval);
        AgentJarUpdate.IsValidIdle(value).Should().Be(validIdle);
    }

    [Fact]
    public void ANegativeIdleIsRefused() =>
        AgentJarUpdate.IsValidIdle(Duration.FromMinutes(-1)).Should().BeFalse();
}
