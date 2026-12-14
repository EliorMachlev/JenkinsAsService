// Copyright (c) 2024 All rights reserved

using FluentAssertions;

namespace JenkinsAsService.Tests;

public sealed class AgentPidFileTests
{
    private static readonly AgentProcessIdentity Agent =
        new(4242, "java", new DateTime(2026, 12, 14, 8, 0, 0, DateTimeKind.Utc));

    private static string PidPath(string dir) => Path.Join(dir, AgentPidFile.FileName);

    [Fact]
    public void A_recorded_agent_still_running_is_killed_and_the_record_dropped()
    {
        using var dir = new TempDirectory();
        AgentPidFile.Write(dir, Agent, _ => { });
        List<int> killed = [];

        var result = AgentPidFile.KillLeftover(dir, _ => { }, id => id == Agent.Id ? Agent : null, killed.Add);

        result.Should().Be(Agent);
        killed.Should().Equal(Agent.Id);
        File.Exists(PidPath(dir)).Should().BeFalse();
    }

    [Theory]
    [InlineData("other", 0)]   // PID reused by another image
    [InlineData("java", 1)]    // PID reused by a later java
    public void A_reused_pid_is_never_killed(string name, int laterTicks)
    {
        using var dir = new TempDirectory();
        AgentPidFile.Write(dir, Agent, _ => { });
        var running = Agent with { Name = name, StartTimeUtc = Agent.StartTimeUtc.AddTicks(laterTicks) };
        List<int> killed = [];

        AgentPidFile.KillLeftover(dir, _ => { }, _ => running, killed.Add).Should().BeNull();

        killed.Should().BeEmpty();
        File.Exists(PidPath(dir)).Should().BeFalse();
    }

    [Fact]
    public void A_gone_process_or_no_record_kills_nothing()
    {
        using var dir = new TempDirectory();
        List<int> killed = [];
        AgentPidFile.KillLeftover(dir, _ => { }, _ => Agent, killed.Add).Should().BeNull();

        AgentPidFile.Write(dir, Agent, _ => { });
        AgentPidFile.KillLeftover(dir, _ => { }, _ => null, killed.Add).Should().BeNull();

        killed.Should().BeEmpty();
        File.Exists(PidPath(dir)).Should().BeFalse();
    }

    [Theory]
    [InlineData("")]
    [InlineData("garbage")]
    [InlineData("4242\njava")]
    [InlineData("-1\njava\n5")]
    [InlineData("4242\n\n5")]
    [InlineData("4242\njava\n99999999999999999999")]
    public void A_corrupt_record_is_dropped_without_killing(string text)
    {
        using var dir = new TempDirectory();
        File.WriteAllText(PidPath(dir), text);
        List<int> killed = [];

        AgentPidFile.KillLeftover(dir, _ => { }, _ => Agent, killed.Add).Should().BeNull();

        killed.Should().BeEmpty();
        File.Exists(PidPath(dir)).Should().BeFalse();
    }

    [Fact]
    public void A_failed_kill_is_reported_not_thrown()
    {
        using var dir = new TempDirectory();
        AgentPidFile.Write(dir, Agent, _ => { });
        List<string> warnings = [];

        AgentPidFile.KillLeftover(dir, warnings.Add, _ => Agent, _ => throw new InvalidOperationException("denied"))
            .Should().BeNull();

        warnings.Should().ContainSingle().Which.Should().Contain("PID 4242").And.Contain("denied");
    }

    [Fact]
    public void The_record_round_trips()
    {
        AgentPidFile.Parse(AgentPidFile.Format(Agent)).Should().Be(Agent);
    }

    [Fact]
    public void The_identity_of_this_process_matches_a_fresh_lookup()
    {
        using var self = System.Diagnostics.Process.GetCurrentProcess();
        var identity = AgentPidFile.IdentityOf(self);

        identity.Should().NotBeNull();
        AgentPidFile.Parse(AgentPidFile.Format(identity!.Value)).Should().Be(identity);
    }
}
