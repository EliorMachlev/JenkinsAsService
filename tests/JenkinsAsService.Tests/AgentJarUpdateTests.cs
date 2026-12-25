// Copyright (c) 2024 All rights reserved

using FluentAssertions;

namespace JenkinsAsService.Tests;

public sealed class AgentJarUpdateTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 14, 8, 0, 0, TimeSpan.Zero);
    private static readonly AgentTreeActivity Idle = new(ProcessesStarted: 2, BuildProcessesRunning: 0);

    private static AgentJarUpdate Schedule() => new(TimeSpan.FromMinutes(15), TimeSpan.FromMinutes(30), T0);

    [Fact]
    public void Checks_once_per_interval_from_the_agent_start()
    {
        var update = Schedule();

        update.CheckDue(T0.AddMinutes(14)).Should().BeFalse();
        update.CheckDue(T0.AddMinutes(15)).Should().BeTrue();

        update.CheckCompleted(T0.AddMinutes(15), newJarAvailable: false);
        update.CheckDue(T0.AddMinutes(29)).Should().BeFalse();
        update.CheckDue(T0.AddMinutes(30)).Should().BeTrue();
    }

    [Fact]
    public void Stops_checking_once_a_new_jar_is_waiting()
    {
        var update = Schedule();
        update.CheckCompleted(T0.AddMinutes(15), newJarAvailable: true);

        update.UpdatePending.Should().BeTrue();
        update.CheckDue(T0.AddHours(5)).Should().BeFalse();
    }

    [Fact]
    public void Applies_only_after_the_whole_idle_window()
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
    public void Never_applies_without_a_new_jar()
    {
        var update = Schedule();
        update.Observe(Idle, T0);
        update.Observe(Idle, T0.AddHours(3));

        update.ShouldApply(T0.AddHours(3)).Should().BeFalse();
    }

    [Fact]
    public void A_running_build_process_restarts_the_idle_window()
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
    public void A_build_process_that_started_and_ended_between_samples_restarts_the_idle_window()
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
    public void An_unobservable_tree_counts_as_busy()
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
    public void Validates_the_durations(string text, bool validInterval, bool validIdle)
    {
        Duration.TryParse(text, out var value).Should().BeTrue();
        AgentJarUpdate.IsValidCheckInterval(value).Should().Be(validInterval);
        AgentJarUpdate.IsValidIdle(value).Should().Be(validIdle);
    }

    [Fact]
    public void A_negative_idle_is_refused() =>
        AgentJarUpdate.IsValidIdle(Duration.FromMinutes(-1)).Should().BeFalse();
}
