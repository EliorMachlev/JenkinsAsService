// Copyright (c) 2024 All rights reserved

using FluentAssertions;

namespace JenkinsAsService.Tests;

public sealed class AgentPidFileTests
{
    private static readonly AgentProcessIdentity Agent =
        new(4242, "java", new DateTime(2026, 12, 14, 8, 0, 0, DateTimeKind.Utc));

    private static string PidPath(string dir) => AgentPidFile.PathIn(dir);

    private sealed class FakeLeftover(AgentProcessIdentity? identity, bool dies = true, Exception? killFails = null,
        string? name = null, bool held = true) : ILeftoverProcess
    {
        public bool Held => held;
        public int Kills { get; private set; }
        public bool Disposed { get; private set; }
        public AgentProcessIdentity? Identity => identity;
        public string? Name => name ?? identity?.Name;
        public bool HasExited { get; private set; }

        public void KillTree(TimeSpan wait)
        {
            Kills++;
            if (killFails is not null)
            {
                throw killFails;
            }

            HasExited = dies;
        }

        public void Dispose() => Disposed = true;
    }

    [Fact]
    public void A_recorded_agent_still_running_is_killed_through_the_handle_it_was_checked_on()
    {
        using var dir = new TempDirectory();
        AgentPidFile.Write(dir, Agent, _ => { });
        var process = new FakeLeftover(Agent);
        List<int> opened = [];

        var result = AgentPidFile.KillLeftover(dir, _ => { }, id =>
        {
            opened.Add(id);
            return process;
        });

        result.Should().Be(Agent);
        opened.Should().Equal(Agent.Id); // opened once: checked and killed on the same handle
        process.Kills.Should().Be(1);
        process.Disposed.Should().BeTrue();
        File.Exists(PidPath(dir)).Should().BeFalse();
    }

    [Theory]
    [InlineData("other", 0)] // PID reused by another image
    [InlineData("java", 1)]  // PID reused by a later java
    public void A_reused_pid_is_never_killed(string name, int laterTicks)
    {
        using var dir = new TempDirectory();
        AgentPidFile.Write(dir, Agent, _ => { });
        var process = new FakeLeftover(Agent with { Name = name, StartTimeUtc = Agent.StartTimeUtc.AddTicks(laterTicks) });

        AgentPidFile.KillLeftover(dir, _ => { }, _ => process).Should().BeNull();

        process.Kills.Should().Be(0);
        File.Exists(PidPath(dir)).Should().BeFalse();
    }

    [Fact]
    public void A_gone_process_or_no_record_kills_nothing()
    {
        using var dir = new TempDirectory();
        var process = new FakeLeftover(Agent);
        AgentPidFile.KillLeftover(dir, _ => { }, _ => process).Should().BeNull();

        AgentPidFile.Write(dir, Agent, _ => { });
        AgentPidFile.KillLeftover(dir, _ => { }, _ => null).Should().BeNull();

        process.Kills.Should().Be(0);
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
        Directory.CreateDirectory(DataPaths.ServiceFolderPath(dir));
        File.WriteAllText(PidPath(dir), text);
        var process = new FakeLeftover(Agent);

        AgentPidFile.KillLeftover(dir, _ => { }, _ => process).Should().BeNull();

        process.Kills.Should().Be(0);
        File.Exists(PidPath(dir)).Should().BeFalse();
    }

    [Fact]
    public void A_failed_kill_keeps_the_record_and_refuses_the_start()
    {
        using var dir = new TempDirectory();
        AgentPidFile.Write(dir, Agent, _ => { });

        var act = () => AgentPidFile.KillLeftover(dir, _ => { },
            _ => new FakeLeftover(Agent, killFails: new InvalidOperationException("denied")));

        act.Should().Throw<LeftoverAgentException>().WithMessage("*PID 4242*denied*");
        File.Exists(PidPath(dir)).Should().BeTrue();
    }

    [Fact]
    public void An_agent_still_running_after_the_kill_refuses_the_start()
    {
        using var dir = new TempDirectory();
        AgentPidFile.Write(dir, Agent, _ => { });

        var act = () => AgentPidFile.KillLeftover(dir, _ => { }, _ => new FakeLeftover(Agent, dies: false));

        act.Should().Throw<LeftoverAgentException>().WithMessage("*still running*");
        File.Exists(PidPath(dir)).Should().BeTrue();
    }

    [Fact]
    public void A_running_agent_this_account_cannot_open_keeps_the_record_and_refuses_the_start()
    {
        using var dir = new TempDirectory();
        AgentPidFile.Write(dir, Agent, _ => { });
        var process = new FakeLeftover(identity: null, name: "JAVA");

        var act = () => AgentPidFile.KillLeftover(dir, _ => { }, _ => process);

        act.Should().Throw<LeftoverAgentException>().WithMessage("*PID 4242*could not be opened*");
        process.Kills.Should().Be(0);
        process.Disposed.Should().BeTrue();
        File.Exists(PidPath(dir)).Should().BeTrue();
    }

    [Fact]
    public void The_agent_confirmed_by_identity_but_not_held_open_is_not_killed_and_refuses_the_start()
    {
        using var dir = new TempDirectory();
        AgentPidFile.Write(dir, Agent, _ => { });
        var process = new FakeLeftover(Agent, held: false);

        var act = () => AgentPidFile.KillLeftover(dir, _ => { }, _ => process);

        act.Should().Throw<LeftoverAgentException>().WithMessage("*PID 4242*could not be opened to stop it*");
        process.Kills.Should().Be(0, "a kill by PID, not through a held handle, could hit a process that reused it");
        File.Exists(PidPath(dir)).Should().BeTrue();
    }

    [Fact]
    public void A_java_process_not_held_open_whose_start_time_differs_drops_the_record()
    {
        using var dir = new TempDirectory();
        AgentPidFile.Write(dir, Agent, _ => { });
        var process = new FakeLeftover(Agent with { StartTimeUtc = Agent.StartTimeUtc.AddHours(1) }, held: false);

        AgentPidFile.KillLeftover(dir, _ => { }, _ => process).Should().BeNull();

        process.Kills.Should().Be(0);
        File.Exists(PidPath(dir)).Should().BeFalse("another java.exe took the PID; the agent is gone");
    }

    [Theory]
    [InlineData("svchost")] // the PID now belongs to another image
    [InlineData(null)] // exited while being looked at
    public void An_unreadable_process_that_is_not_the_agent_drops_the_record(string? name)
    {
        using var dir = new TempDirectory();
        AgentPidFile.Write(dir, Agent, _ => { });
        var process = new FakeLeftover(identity: null, name: name ?? "");

        AgentPidFile.KillLeftover(dir, _ => { }, _ => name is null ? new FakeLeftover(null) : process)
            .Should().BeNull();

        process.Kills.Should().Be(0);
        File.Exists(PidPath(dir)).Should().BeFalse();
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

    [Fact]
    public void The_record_is_written_whole_into_the_service_only_folder()
    {
        using var dir = new TempDirectory();
        var later = Agent with { Id = 5151 };
        List<string> warnings = [];

        AgentPidFile.Write(dir, Agent, warnings.Add);
        AgentPidFile.Write(dir, later, warnings.Add);

        warnings.Should().BeEmpty();
        Path.GetDirectoryName(PidPath(dir)).Should().Be(DataPaths.ServiceFolderPath(dir));
        File.Exists(Path.Join(dir, AgentPidFile.FileName)).Should().BeFalse("not in the data folder's root");
        AgentPidFile.Parse(File.ReadAllText(PidPath(dir))).Should().Be(later, "the second write replaces the first");
        Directory.GetFiles(DataPaths.ServiceFolderPath(dir)).Should().ContainSingle("no temp file is left behind");
    }

    [Fact]
    public void A_service_folder_that_is_a_link_is_neither_written_nor_read()
    {
        using var dir = new TempDirectory();
        using var elsewhere = new TempDirectory();
        File.WriteAllText(Path.Join(elsewhere, AgentPidFile.FileName), AgentPidFile.Format(Agent));
        try
        {
            Directory.CreateSymbolicLink(DataPaths.ServiceFolderPath(dir), elsewhere);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // creating a symbolic link needs Developer Mode or elevation on Windows
        }

        List<string> warnings = [];
        var opened = 0;

        AgentPidFile.KillLeftover(dir, warnings.Add, _ =>
        {
            opened++;
            return new FakeLeftover(Agent);
        }).Should().BeNull();
        AgentPidFile.Write(dir, Agent with { Id = 5151 }, warnings.Add);
        AgentPidFile.Delete(dir);

        opened.Should().Be(0, "a planted record must not name a process to kill");
        warnings.Should().HaveCount(2).And.OnlyContain(w => w.Contains("link", StringComparison.Ordinal));
        AgentPidFile.Parse(File.ReadAllText(Path.Join(elsewhere, AgentPidFile.FileName))).Should().Be(Agent,
            "nothing is written or deleted through the link");
    }
}
