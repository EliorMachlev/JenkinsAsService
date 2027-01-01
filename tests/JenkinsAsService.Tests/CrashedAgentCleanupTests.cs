// Copyright (c) 2024 All rights reserved

using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>Which processes of a crashed agent are ended, and when (<c>OrphanCleanup</c>, #227).</summary>
public sealed class CrashedAgentCleanupTests : IDisposable
{
    private const string Step = @"cmd /c """"C:\ws\job@tmp\durable-0a1b2c3d\jenkins-wrap.bat""""";
    private static readonly TimeSpan Limit = TimeSpan.FromMinutes(6);
    private static readonly DateTime Started = DateTime.UtcNow.AddMinutes(-10);

    private readonly CapturingLogger<CrashedAgentCleanupTests> _logger = new();
    private TimeSpan _now = TimeSpan.FromHours(1);
    private readonly CrashedAgentCleanup _cleanup;

    public CrashedAgentCleanupTests() => _cleanup = new CrashedAgentCleanup(Limit, _logger, () => _now);

    public void Dispose() => _cleanup.Dispose();

    private static SurvivingProcess Process(int id, int? parent, string? commandLine, string name = "cmd",
        DateTime? started = null) => new(id, name, started ?? Started, parent, commandLine);

    // Hands the processes over as a crash does; build(agentId) makes them, so they can name the agent as parent.
    private FakeSurvivors Crash(Func<int, SurvivingProcess[]> build, CrashedAgentCleanup? cleanup = null,
        bool takenOver = true, string? endFailure = null, bool unreadable = false)
    {
        const int id = 500;
        var survivors = new FakeSurvivors(build(id)) { EndFailure = endFailure, Unreadable = unreadable };
        var agent = new FakeAgentProcess { FixedId = id, LeftBehind = survivors };
        (cleanup ?? _cleanup).TakeOver(agent).Should().Be(takenOver);
        return survivors;
    }

    [Fact]
    public void WhatTheAgentStartedOutsideAStepIsEndedAtOnceWithItsChildren()
    {
        var left = Crash(agent =>
        [
            Process(11, agent, @"cmd /c call C:\Temp\jenkins123.bat"),
            Process(12, 11, "msbuild app.sln"),
            Process(13, agent, Step),
            Process(14, 13, "ping -t localhost"),
        ]);

        left.Ended.Should().BeEquivalentTo([11, 12]);
        left.AllEnded.Should().BeFalse();
    }

    [Fact]
    public void WhatCannotBeJudgedIsLeftUntilTheLimit()
    {
        var left = Crash(agent =>
        [
            Process(11, agent, null), // unreadable command line
            Process(12, 9_999_999, "server.exe"), // its parent has gone
            Process(13, agent, "late.exe", started: DateTime.UtcNow.AddMinutes(5)), // the agent's PID, reused
        ]);

        _now += Limit;
        _cleanup.Sweep();
        left.Ended.Should().BeEmpty();
        left.AllEnded.Should().BeFalse("the limit has not passed yet");

        _now += TimeSpan.FromSeconds(1);
        _cleanup.Sweep();
        left.AllEnded.Should().BeTrue();
        left.Disposed.Should().BeTrue();
    }

    [Fact]
    public void AConsoleHostIsNeverEndedByItselfNorKeepsTheProcessesHeld()
    {
        var left = Crash(agent => [Process(11, agent, "conhost.exe 0x4", "conhost"), Process(12, agent, Step)]);
        left.Ended.Should().BeEmpty("a step can be attached to that console");

        left.Exit(12);
        _cleanup.Sweep();
        left.Released.Should().BeTrue();
        left.AllEnded.Should().BeFalse();
    }

    [Fact]
    public void ProcessesThatCannotBeListedAreKeptAndJudgedLater()
    {
        var left = Crash(agent => [Process(11, agent, "orphan.exe"), Process(12, agent, Step)], unreadable: true);
        _cleanup.Sweep();
        left.Released.Should().BeFalse("unknown is not the same as none");
        left.Disposed.Should().BeFalse();

        left.Unreadable = false;
        _cleanup.Sweep();
        left.Ended.Should().Equal(11);

        left.Unreadable = true;
        _now += Limit + TimeSpan.FromSeconds(1);
        _cleanup.Sweep();
        left.AllEnded.Should().BeTrue("the limit holds for what cannot be listed too");
    }

    [Fact]
    public void AJobWindowsRefusesToLetGoOfIsKeptAndTriedAgain()
    {
        var left = Crash(agent => [Process(11, agent, Step)]);
        left.ReleaseRefused = true;
        left.Exit(11);
        _cleanup.Sweep();
        left.Disposed.Should().BeFalse("closing it would end what is in it");

        left.ReleaseRefused = false;
        _cleanup.Sweep();
        left.Released.Should().BeTrue();
    }

    [Fact]
    public void AProcessStaysPartOfItsStepWhenTheOneBetweenThemExits()
    {
        var left = Crash(agent => [Process(11, agent, Step), Process(12, 11, "powershell.exe"), Process(13, 12, "tool.exe")]);
        _cleanup.AgentConnected();

        left.Exit(11);
        left.Exit(12);
        _cleanup.Sweep();
        _cleanup.Sweep();

        _cleanup.HasReattachableStep.Should().BeTrue();
        left.Ended.Should().BeEmpty();
    }

    [Fact]
    public void AProcessOlderThanTheOrphanThatTookItsParentsPidIsLeft()
    {
        // 12's parent had the PID 11 and has gone; the orphan that has it now started later.
        var left = Crash(agent =>
        [
            Process(11, agent, "orphan.exe", started: Started.AddMinutes(5)),
            Process(12, 11, "tool.exe"),
        ]);
        _cleanup.Sweep();

        left.Ended.Should().Equal(11);
    }

    [Fact]
    public async Task WaitingForAStepEndsWithTheStepOrAtTheTimeout()
    {
        using var cleanup = new CrashedAgentCleanup(Limit, _logger); // the real clock
        var left = Crash(agent => [Process(11, agent, Step)], cleanup);
        cleanup.AgentConnected();
        var token = TestContext.Current.CancellationToken;

        // The fastest of a few: a busy machine can delay any one of them, but a whole poll is never under 450 ms.
        var fastest = long.MaxValue;
        for (var attempt = 0; attempt < 10 && fastest >= 450; attempt++)
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            await cleanup.WaitForStepsAsync(TimeSpan.FromMilliseconds(50), token);
            fastest = Math.Min(fastest, clock.ElapsedMilliseconds);
        }

        fastest.Should().BeLessThan(450, "it does not sleep a whole poll past the timeout");
        cleanup.HasReattachableStep.Should().BeTrue();

        var wait = cleanup.WaitForStepsAsync(TimeSpan.FromMinutes(1), token);
        wait.IsCompleted.Should().BeFalse();
        left.Exit(11);
        await wait.WaitAsync(TimeSpan.FromSeconds(15), token);
    }

    [Fact]
    public void AnAgentBackInTimeKeepsTheStepHoweverLongItRuns()
    {
        var left = Crash(agent => [Process(11, agent, Step)]);
        _now += Limit;
        _cleanup.AgentConnected();
        _cleanup.HasReattachableStep.Should().BeTrue();

        _now += TimeSpan.FromDays(1);
        _cleanup.Sweep();
        _cleanup.Sweep();

        left.AllEnded.Should().BeFalse();
        _logger.Entries.Count(e => e.Message.StartsWith("The agent is back", StringComparison.Ordinal)).Should().Be(1);
    }

    [Fact]
    public void AnAgentThatHoldsAConnectionIsBackWithoutLoggingIt()
    {
        var left = Crash(agent => [Process(11, agent, Step)]);
        var agent = new FakeAgentProcess { OpenPorts = [] };
        _cleanup.AgentStarted(agent);
        agent.OpenPorts = [1];
        _cleanup.Sweep();
        _cleanup.HasReattachableStep.Should().BeFalse("a failed attempt opens a connection too");

        _now += CrashedAgentCleanup.HeldConnection;
        _cleanup.Sweep();
        _cleanup.HasReattachableStep.Should().BeTrue();

        _now += TimeSpan.FromDays(1);
        _cleanup.Sweep();
        left.AllEnded.Should().BeFalse();
    }

    [Fact]
    public void AnAgentThatOnlyKeepsTryingToConnectIsNotBack()
    {
        var left = Crash(agent => [Process(11, agent, Step)]);
        var agent = new FakeAgentProcess { OpenPorts = [] };
        _cleanup.AgentStarted(agent);
        for (var port = 1; !left.AllEnded; port++)
        {
            port.Should().BeLessThan(100, "the limit ends the step");
            agent.OpenPorts = [port]; // a new connection each time
            _now += TimeSpan.FromSeconds(10);
            _cleanup.Sweep();
            _cleanup.HasReattachableStep.Should().BeFalse();
        }
    }

    [Fact]
    public void AConnectionOpenedInTimeStillCountsWhenItsConnectedLineComesAfterTheLimit()
    {
        var left = Crash(agent => [Process(11, agent, Step)]);
        _now += Limit;
        _cleanup.AgentStarted(new FakeAgentProcess { OpenPorts = [1] });
        _now += TimeSpan.FromSeconds(5);
        _cleanup.AgentConnected();
        _cleanup.Sweep();

        left.AllEnded.Should().BeFalse();
        _cleanup.HasReattachableStep.Should().BeTrue();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AConnectionOpenedJustInTimeIsGivenTheTimeToProveItself(bool held)
    {
        var left = Crash(agent => [Process(11, agent, Step)]);
        var agent = new FakeAgentProcess { OpenPorts = [1] };
        _now += Limit;
        _cleanup.AgentStarted(agent);
        _now += TimeSpan.FromSeconds(10);
        _cleanup.Sweep();
        left.AllEnded.Should().BeFalse("the agent may be connected");

        agent.OpenPorts = held ? [1] : [2];
        _now += CrashedAgentCleanup.HeldConnection;
        _cleanup.Sweep();
        left.AllEnded.Should().Be(!held);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)] // they cannot be listed
    public void OnceAnAgentHasLoggedThatItConnectedOnlyThatLineCounts(bool listed)
    {
        _cleanup.AgentConnected(); // the agent that crashes next
        var left = Crash(agent => [Process(11, agent, Step)]);
        _cleanup.AgentStarted(new FakeAgentProcess { OpenPorts = listed ? [1] : null });
        _now += CrashedAgentCleanup.HeldConnection;
        _cleanup.Sweep();
        _now += CrashedAgentCleanup.HeldConnection;
        _cleanup.Sweep();
        _cleanup.HasReattachableStep.Should().BeFalse("the line is not switched off, and this agent has not logged it");

        _now += Limit;
        _cleanup.Sweep();
        left.AllEnded.Should().BeTrue();
    }

    [Theory]
    [InlineData("hides the line", true)]
    [InlineData("as before", false)]
    public void AChangedLoggingConfigurationMayHideTheLineSoAHeldConnectionCountsAgain(string config, bool back)
    {
        _cleanup.AgentStarting("as before");
        _cleanup.AgentConnected(); // it can be this early
        _cleanup.AgentStarted(new FakeAgentProcess { OpenPorts = [] });
        var left = Crash(agent => [Process(11, agent, Step)]);
        _cleanup.AgentStarting(config);
        _cleanup.AgentStarted(new FakeAgentProcess { OpenPorts = [1] });
        _now += CrashedAgentCleanup.HeldConnection;
        _cleanup.Sweep();
        _cleanup.HasReattachableStep.Should().Be(back);

        _now += Limit;
        _cleanup.Sweep();
        left.AllEnded.Should().Be(!back);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AnAgentWhoseConnectionsCannotBeListedCountsAsBackOnlyAtTheLimit(bool listedLater)
    {
        var left = Crash(agent => [Process(11, agent, Step)]);
        var agent = new FakeAgentProcess { OpenPorts = null };
        _cleanup.AgentStarted(agent);
        _now += Limit;
        _cleanup.Sweep();
        _cleanup.HasReattachableStep.Should().BeFalse("listing them is tried again until the limit");

        agent.OpenPorts = listedLater ? [] : null;
        _now += TimeSpan.FromSeconds(1);
        _cleanup.Sweep();
        left.AllEnded.Should().Be(listedLater);
        _cleanup.HasReattachableStep.Should().Be(!listedLater);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AConnectionFirstListedAfterTheLimitMayHaveBeenOpenBefore(bool held)
    {
        var left = Crash(agent => [Process(11, agent, Step)]);
        var agent = new FakeAgentProcess { OpenPorts = null };
        _cleanup.AgentStarted(agent);
        _now += Limit;
        _cleanup.Sweep();
        agent.OpenPorts = [1];
        _now += TimeSpan.FromSeconds(10);
        _cleanup.Sweep();
        left.AllEnded.Should().BeFalse();

        agent.OpenPorts = held ? [1] : [2];
        _now += CrashedAgentCleanup.HeldConnection;
        _cleanup.Sweep();
        left.AllEnded.Should().Be(!held);
    }

    [Fact]
    public void AConnectedLineAfterTheLimitCountsWhenTheConnectionsCouldNotBeListedInTime()
    {
        var left = Crash(agent => [Process(11, agent, Step)]);
        _cleanup.AgentStarted(new FakeAgentProcess { OpenPorts = null });
        _now += Limit;
        _cleanup.Sweep();
        _now += TimeSpan.FromSeconds(1);
        _cleanup.AgentConnected();
        _cleanup.Sweep();

        left.AllEnded.Should().BeFalse();
        _cleanup.HasReattachableStep.Should().BeTrue();
    }

    [Fact]
    public void AConnectionIsHeldFromWhenItWasFirstListedNotFromAFailedListingBefore()
    {
        Crash(agent => [Process(11, agent, Step)]);
        var agent = new FakeAgentProcess { OpenPorts = null };
        _cleanup.AgentStarted(agent);
        agent.OpenPorts = [1];
        _now += TimeSpan.FromSeconds(10);
        _cleanup.Sweep();
        _now += CrashedAgentCleanup.HeldConnection - TimeSpan.FromSeconds(10);
        _cleanup.Sweep();
        _cleanup.HasReattachableStep.Should().BeFalse("it has been seen open for 20 seconds only");

        _now += TimeSpan.FromSeconds(10);
        _cleanup.Sweep();
        _cleanup.HasReattachableStep.Should().BeTrue();
    }

    [Fact]
    public void TheLoggingConfigurationIsReadWhenThereIsOne()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, ".level=OFF");
            RemotingLog.ReadConfig(path).Should().Be(".level=OFF");
        }
        finally
        {
            File.Delete(path);
        }

        RemotingLog.ReadConfig(path).Should().BeNull();
        RemotingLog.ReadConfig(null).Should().BeNull();
    }

    [Fact]
    public void AnAgentBackTooLateDoesNotSaveTheStep()
    {
        var left = Crash(agent => [Process(11, agent, Step)]);
        _now += Limit + TimeSpan.FromSeconds(1);
        _cleanup.AgentConnected();
        _cleanup.Sweep();

        left.AllEnded.Should().BeTrue();
    }

    [Fact]
    public void ASecondCrashStartsTheTimeAgainAndRepeatedOnesWithoutAConnectionDoNot()
    {
        var left = Crash(agent => [Process(11, agent, Step)]);
        _cleanup.AgentConnected();
        _now += TimeSpan.FromHours(1);
        _cleanup.AgentGone();
        _now += TimeSpan.FromMinutes(4);
        _cleanup.AgentGone();
        _cleanup.Sweep();
        left.AllEnded.Should().BeFalse();

        _now += TimeSpan.FromMinutes(3);
        _cleanup.Sweep();
        left.AllEnded.Should().BeTrue();
    }

    [Fact]
    public void ClosingEndsWhatIsLeftAndWhatComesAfter()
    {
        var left = Crash(agent => [Process(11, agent, Step)]);
        _cleanup.Close();
        left.AllEnded.Should().BeTrue();

        Crash(agent => [Process(21, agent, Step)]).AllEnded.Should().BeTrue();
    }

    [Fact]
    public void SwitchedOffNothingIsTakenOver()
    {
        using var off = new CrashedAgentCleanup(null, _logger);
        var left = Crash(agent => [Process(11, agent, "orphan.exe")], off, takenOver: false);

        off.Close();
        left.Ended.Should().BeEmpty();
        left.AllEnded.Should().BeFalse();
    }

    [Fact]
    public void ALimitOfZeroEndsEverythingAtOnceAStepIncluded()
    {
        using var immediate = new CrashedAgentCleanup(TimeSpan.Zero, _logger, () => _now);
        var left = Crash(agent => [Process(11, agent, Step), Process(12, agent, null)], immediate);

        left.AllEnded.Should().BeTrue();
        left.Disposed.Should().BeTrue();
        immediate.HasReattachableStep.Should().BeFalse();
        _logger.Entries.Should().Contain(e => e.Message.Contains("OrphanCleanup:After is 0", StringComparison.Ordinal));
    }

    [Fact]
    public void AProcessThatCannotBeEndedIsReportedOnce()
    {
        Crash(agent => [Process(11, agent, "orphan.exe")], endFailure: "Access is denied");
        _cleanup.Sweep();

        _logger.Entries.Count(e => e.Message.Contains("Access is denied", StringComparison.Ordinal)).Should().Be(1);
    }

    [Fact]
    public void ACommandLineIsNeverLogged()
    {
        Crash(agent => [Process(11, agent, "deploy --password hunter2")]);
        _cleanup.Close();

        _logger.Entries.Should().NotBeEmpty();
        _logger.Entries.Should().NotContain(e => e.Message.Contains("hunter2", StringComparison.Ordinal));
    }

    [Fact]
    public void AStepWhoseFolderHasGoneIsEndedOnTheSecondLook()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // the folder is recognised under a drive or a share only
        }

        var folder = Path.Join(Path.GetTempPath(), Guid.NewGuid().ToString("N") + "@tmp", "durable-0a1b2c3d");
        Directory.CreateDirectory(folder);
        try
        {
            var left = Crash(agent => [Process(11, agent, $"cmd /c \"\"{folder}\\jenkins-wrap.bat\"\"")]);
            Directory.Delete(folder);
            _cleanup.Sweep();
            left.Ended.Should().BeEmpty();
            _cleanup.Sweep();
            left.Ended.Should().Equal(11);
        }
        finally
        {
            Directory.Delete(Path.GetDirectoryName(folder)!, recursive: true);
        }
    }

    [Theory]
    [InlineData(Step, @"C:\ws\job@tmp\durable-0a1b2c3d")]
    [InlineData(@"C:\Program Files\PowerShell\7\pwsh.exe -NonInteractive -Command "". 'D:\my ws@tmp\durable-0a1b2c3d\powershellHelper.ps1'; Execute""",
        @"D:\my ws@tmp\durable-0a1b2c3d")]
    [InlineData(@"C:\c\durable-task\durable_task_monitor.exe -daemon -controldir=C:\ws@tmp\durable-0a1b2c3d -result=x",
        @"C:\ws@tmp\durable-0a1b2c3d")]
    [InlineData(@"cmd /c ""\\srv\ws@tmp\durable-0a1b2c3d\jenkins-main.bat""", @"\\srv\ws@tmp\durable-0a1b2c3d")]
    [InlineData(@"cmd /c call C:\Temp\jenkins123.bat", null)]
    [InlineData(@"C:\caches\durable-task\x.exe", null)]
    public void TheStepFolderIsReadFromTheCommandLine(string commandLine, string? expected) =>
        CrashedAgentCleanup.StepFolder(commandLine).Should().Be(expected);

    [Theory]
    [InlineData("0", true)]
    [InlineData("30s", true)]
    [InlineData("1m", true)]
    [InlineData("7d", true)]
    [InlineData("8d", false)]
    public void TheLimitIsAtMostAWeek(string text, bool valid)
    {
        Duration.TryParse(text, out var value).Should().BeTrue();
        CrashedAgentCleanup.IsValidLimit(value).Should().Be(valid);
    }
}
