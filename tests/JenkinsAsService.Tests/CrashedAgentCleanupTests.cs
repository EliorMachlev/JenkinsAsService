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
    private FakeSurvivors Crash(Func<int, SurvivingProcess[]> build, CrashedAgentCleanup? cleanup = null)
    {
        var id = new FakeAgentProcess().Id;
        var survivors = new FakeSurvivors(build(id));
        var agent = new FakeAgentProcess { FixedId = id, LeftBehind = survivors };
        (cleanup ?? _cleanup).TakeOver(agent).Should().Be(cleanup is null);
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
        var left = Crash(agent => [Process(11, agent, "orphan.exe")], off);

        off.Close();
        left.Ended.Should().BeEmpty();
        left.AllEnded.Should().BeFalse();
    }

    [Fact]
    public void ALimitOfZeroEndsEverythingAtOnceAStepIncluded()
    {
        using var immediate = new CrashedAgentCleanup(TimeSpan.Zero, _logger, () => _now);
        var id = new FakeAgentProcess().Id;
        var left = new FakeSurvivors(Process(11, id, Step), Process(12, id, null));
        immediate.TakeOver(new FakeAgentProcess { FixedId = id, LeftBehind = left }).Should().BeTrue();

        left.AllEnded.Should().BeTrue();
        left.Disposed.Should().BeTrue();
        immediate.HasReattachableStep.Should().BeFalse();
        _logger.Entries.Should().Contain(e => e.Message.Contains("OrphanCleanup:After is 0", StringComparison.Ordinal));
    }

    [Fact]
    public void AProcessThatCannotBeEndedIsReportedOnce()
    {
        var id = new FakeAgentProcess().Id;
        var survivors = new FakeSurvivors(Process(11, id, "orphan.exe")) { EndFailure = "Access is denied" };
        _cleanup.TakeOver(new FakeAgentProcess { FixedId = id, LeftBehind = survivors }).Should().BeTrue();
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
