// Copyright (c) 2024 All rights reserved

using System.Diagnostics;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// <see cref="CrashedAgentCleanup"/> and the production <see cref="IAgentSurvivors"/> against real processes (#227):
/// the parent and command line Windows reports, ending one process, and taking over a crashed agent's job object.
/// A batch file stands in for <c>java.exe</c>. It starts a build outside a step, a Pipeline step and a tool of its
/// own, each running a <c>ping</c> told apart by its address, and is then killed by itself.
/// </summary>
public sealed class CrashedAgentProcessTests : IAsyncLifetime
{
    private const string BuildAddress = "127.0.0.2";
    private const string StepAddress = "127.0.0.3";
    private const string ToolAddress = "127.0.0.4";

    private static readonly TimeSpan Generous = TimeSpan.FromSeconds(30);

    private readonly string _directory = Path.Join(Path.GetTempPath(), $"jas-crash-{Guid.NewGuid():N}");
    private readonly List<Process> _pings = [];
    private IAgentProcess? _agent;

    private string StepFolder => Path.Join(_directory, "durable-0a1b2c3d");

    public async ValueTask InitializeAsync()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        Directory.CreateDirectory(StepFolder);
        await File.WriteAllTextAsync(Path.Join(_directory, "build.bat"), Ping(BuildAddress));
        await File.WriteAllTextAsync(Path.Join(StepFolder, "jenkins-wrap.bat"), Ping(StepAddress));
        // It waits for "go", written once the job is assigned: a child started before that would be outside the job.
        await File.WriteAllTextAsync(Path.Join(_directory, "agent.bat"), $"""
            @echo off
            :wait
            if exist go goto run
            ping -n 2 127.0.0.1 >nul
            goto wait
            :run
            start "" /b cmd /c build.bat
            start "" /b cmd /c "%CD%\durable-0a1b2c3d\jenkins-wrap.bat"
            {Ping(ToolAddress)}
            """.ReplaceLineEndings("\r\n"));

        var startInfo = new ProcessStartInfo("cmd.exe")
        {
            WorkingDirectory = _directory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        startInfo.ArgumentList.Add("/c");
        startInfo.ArgumentList.Add("agent.bat");
        _agent = new AgentProcessLauncher().Start(startInfo, _ => { }, AgentJobLimits.None with { EndWithService = true });
        try
        {
            await File.WriteAllTextAsync(Path.Join(_directory, "go"), "");
            await HoldPings(_agent);
        }
        catch
        {
            await DisposeAsync(); // xunit does not call it when this method throws
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        _agent?.KillAll();
        _agent?.Dispose();
        foreach (var ping in _pings)
        {
            if (!ping.HasExited)
            {
                ping.Kill();
            }

            ping.Dispose();
        }

        // A killed process lets go of its working directory a moment after it is reported gone.
        for (var attempt = 1; Directory.Exists(_directory); attempt++)
        {
            try
            {
                Directory.Delete(_directory, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && attempt < 50)
            {
                await Task.Delay(100);
            }
        }
    }

    [Fact]
    public async Task OnlyTheStepOutlivesTheCrashUntilItsFolderIsGone()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Needs Windows job objects.");
        var agent = await CrashAgent();
        var (build, step, tool) = (PingTo(BuildAddress), PingTo(StepAddress), PingTo(ToolAddress));
        using var cleanup = new CrashedAgentCleanup(
            TimeSpan.FromMinutes(6), new CapturingLogger<CrashedAgentProcessTests>());

        cleanup.TakeOver(agent).Should().BeTrue();
        agent.Dispose();

        build.WaitForExit(Generous).Should().BeTrue("a build outside a step cannot be reattached, children included");
        tool.WaitForExit(Generous).Should().BeTrue("the agent started it itself, outside a step");
        step.WaitForExit(TimeSpan.FromSeconds(1)).Should().BeFalse("Jenkins can reattach to the step");

        Directory.Delete(StepFolder, recursive: true);
        cleanup.Sweep();
        cleanup.Sweep();

        step.WaitForExit(Generous).Should().BeTrue("Jenkins has finished with a step whose folder is gone");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheTakenOverJobEndsOneProcessAloneAndTheRestOnlyWhenNotReleased(bool release)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Needs Windows job objects.");
        var agent = await CrashAgent();
        var (build, step, tool) = (PingTo(BuildAddress), PingTo(StepAddress), PingTo(ToolAddress));

        var agentId = agent.Id;
        using var survivors = agent.TakeSurvivors();
        agent.Dispose();

        survivors.Should().NotBeNull();
        var left = survivors!.Processes()!;
        var leftTool = left.Single(p => p.Id == tool.Id);
        leftTool.ParentId.Should().Be(agentId, "the agent started it, though it has gone since");
        leftTool.StartedUtc.Should().Be(tool.StartTime.ToUniversalTime());
        var buildShell = left.Single(p => p.Id == left.Single(b => b.Id == build.Id).ParentId);
        buildShell.ParentId.Should().Be(agentId);
        buildShell.CommandLine.Should().Contain("build.bat");
        var stepShell = left.Single(p => p.Id == left.Single(s => s.Id == step.Id).ParentId);
        CrashedAgentCleanup.StepFolder(stepShell.CommandLine!).Should().BeEquivalentTo(StepFolder);

        survivors.TryEnd(leftTool with { StartedUtc = leftTool.StartedUtc!.Value.AddSeconds(-1) }, out _);
        tool.WaitForExit(TimeSpan.FromSeconds(1)).Should().BeFalse("its PID was reused, as far as the start time tells");

        survivors.TryEnd(leftTool, out var failure).Should().BeTrue(failure);
        tool.WaitForExit(Generous).Should().BeTrue();
        build.HasExited.Should().BeFalse("only the one process was to end");
        step.HasExited.Should().BeFalse();

        if (release)
        {
            survivors.TryRelease().Should().BeTrue();
        }
        else
        {
            survivors.Dispose();
        }

        step.WaitForExit(release ? TimeSpan.FromSeconds(1) : Generous).Should().Be(!release);
        build.WaitForExit(release ? TimeSpan.Zero : Generous).Should().Be(!release);
    }

    private static string Ping(string address) => $"ping -n 300 {address} >nul";

    // Ends the agent's own process only, as a crash of java.exe does, and then what the worker does after one.
    private async Task<IAgentProcess> CrashAgent()
    {
        var agent = _agent!;
        using (var process = Process.GetProcessById(agent.Id))
        {
            process.Kill(entireProcessTree: false);
            await process.WaitForExitAsync(TestContext.Current.CancellationToken);
        }

        agent.Kill();
        return agent;
    }

    private Process PingTo(string address) =>
        _pings.Single(p => ProcessDetails.Read(p.Id).CommandLine?.Contains(address, StringComparison.Ordinal) == true);

    // Waits until all three run, and holds them open so that a reused PID can never be taken for one of them.
    private async Task HoldPings(IAgentProcess agent)
    {
        var clock = Stopwatch.StartNew();
        List<int> ids;
        while ((ids = PingIds(agent)).Count < 3)
        {
            clock.Elapsed.Should().BeLessThan(Generous, "the stand-in agent starts three pings");
            await Task.Delay(100);
        }

        foreach (var id in ids)
        {
            var ping = Process.GetProcessById(id);
            _ = ping.SafeHandle;
            _pings.Add(ping);
        }
    }

    private static List<int> PingIds(IAgentProcess agent) => agent.RunningProcesses()
        .Where(p => p.StartsWith("PING", StringComparison.OrdinalIgnoreCase))
        .Select(p => int.Parse(p[(p.LastIndexOf('(') + 1)..^1], System.Globalization.CultureInfo.InvariantCulture))
        .ToList();
}
