// Copyright (c) 2024 All rights reserved

using System.Diagnostics;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// The production <see cref="IAgentProcess"/> against real processes: CTRL+C delivery through
/// <see cref="ConsoleCtrlSignal"/>, and the <see cref="AgentJobObject"/> that lets a stop see and kill the
/// processes an agent leaves behind. <c>ping</c> stands in for <c>java.exe</c>: a console program that exits on
/// CTRL+C, present on every Windows machine. Started exactly as the worker starts the agent (CreateNoWindow,
/// redirected output), so the console arrangement the signal depends on is the real one.
/// </summary>
public sealed class GracefulStopProcessTests
{
    private static readonly TimeSpan Generous = TimeSpan.FromSeconds(15);

    [Fact]
    public async Task CtrlCStopsAConsoleChildStartedLikeTheAgent()
    {
        var (agent, ready) = StartWithReadiness("ping", "-t", "127.0.0.1");
        using var disposeAgent = agent;
        try
        {
            await ready; // it printed its first reply, so it is in its loop

            agent.RequestGracefulExit(out var failure).Should().BeTrue(failure);

            (await agent.WaitForTreeExitAsync(Generous, CancellationToken.None))
                .Should().BeTrue("ping exits on CTRL+C, so the tree drains without a kill");
            agent.HasExited.Should().BeTrue();
        }
        finally
        {
            agent.KillAll(); // a failed assertion must not leave `ping -t` running
        }
    }

    [Fact]
    public async Task ExitedCompletesOnlyAfterTheLastOutputLineIsDelivered()
    {
        // Process.Exited fires on the process handle, not at the end of the pipes. The worker counts SEVERE lines and
        // disposes the process (cancelling the readers) as soon as Exited completes, so output still in flight - the
        // agent's dying words - was lost or uncounted. Here the last line is written by a child a second after the
        // parent has exited, which makes that window deterministic on every OS.
        var received = new System.Collections.Concurrent.ConcurrentQueue<string>();
        using var agent = OperatingSystem.IsWindows()
            ? Start("cmd.exe", ["/c", "start", "/b", "cmd", "/c", "ping -n 2 127.0.0.1 >nul & echo last"], received.Enqueue)
            : Start("sh", ["-c", "(sleep 1; echo last) & exit 0"], received.Enqueue);

        await agent.Exited.WaitAsync(Generous, TestContext.Current.CancellationToken);

        received.Should().Contain("last");
    }

    [Fact]
    public async Task ExitedIsNotHeldUpByAChildThatKeepsTheOutputPipeOpen()
    {
        // A build step that outlives the agent inherits its stdout and keeps the pipe open: the drain is bounded.
        using var agent = OperatingSystem.IsWindows()
            ? Start("cmd", ["/c", "start /b ping -n 30 127.0.0.1 >nul & echo started"], _ => { })
            : Start("sh", ["-c", "(sleep 15 >/dev/null &); echo started"], _ => { });
        try
        {
            var clock = Stopwatch.StartNew();
            await agent.Exited.WaitAsync(Generous, TestContext.Current.CancellationToken);
            clock.Elapsed.Should().BeLessThan(AgentProcessLauncher.OutputDrainTimeout + TimeSpan.FromSeconds(5));
        }
        finally
        {
            agent.KillAll();
        }
    }

    [Fact]
    public async Task SignallingDoesNotStopThisProcess()
    {
        // The event reaches every process on the target's console, the sender included while attached. Reaching
        // the assertions at all is the test: the default handler would have ended the test host.
        var (agent, ready) = StartWithReadiness("ping", "-t", "127.0.0.1");
        using var disposeAgent = agent;
        try
        {
            await ready;

            agent.RequestGracefulExit(out _).Should().BeTrue();
            agent.RequestGracefulExit(out _).Should().BeTrue("a second request is harmless");
            await agent.WaitForTreeExitAsync(Generous, CancellationToken.None);

            Environment.HasShutdownStarted.Should().BeFalse();
        }
        finally
        {
            agent.KillAll();
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)] // a temp path with a space, e.g. under C:\Users\Jane Doe: CI's own temp path has none
    public async Task TheJobSeesAndKillsAProcessLeftBehindWhenItsParentExits(bool directoryWithSpace)
    {
        // cmd starts ping and is then killed on its own (not as a tree): ping is the orphan a build step becomes
        // when java.exe exits on the stop signal. A parent-PID walk from cmd can no longer find it; the job can.
        var directory = Path.GetTempPath();
        if (directoryWithSpace)
        {
            directory = Path.Join(directory, $"jas spaced {Guid.NewGuid():N}");
            Directory.CreateDirectory(directory);
        }

        try
        {
            await OrphanIsSeenAndKilled(directory);
        }
        finally
        {
            if (directoryWithSpace)
            {
                await DeleteWhenReleased(directory);
            }
        }
    }

    // A killed process lets go of its working directory a moment after it is reported gone; until then Windows
    // refuses to delete the folder ("used by another process").
    private static async Task DeleteWhenReleased(string directory)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                Directory.Delete(directory, recursive: true);
                return;
            }
            catch (IOException) when (attempt < 50)
            {
                await Task.Delay(100);
            }
        }
    }

    private static async Task OrphanIsSeenAndKilled(string directory)
    {
        using var agent = await StartParentWithLongChild(directory);

        using (var cmd = Process.GetProcessById(agent.Id))
        {
            cmd.Kill(entireProcessTree: false);
            await cmd.WaitForExitAsync(TestContext.Current.CancellationToken);
        }

        agent.HasExited.Should().BeTrue();
        (await agent.WaitForTreeExitAsync(TimeSpan.FromMilliseconds(300), CancellationToken.None))
            .Should().BeFalse("the orphaned ping is still running");
        agent.RunningProcesses().Should().ContainSingle(p => p.StartsWith("PING", StringComparison.OrdinalIgnoreCase),
            "the stop log names what it is about to cut off");

        agent.KillAll();

        (await agent.WaitForTreeExitAsync(Generous, CancellationToken.None))
            .Should().BeTrue("KillAll terminates the job, orphans included");
    }

    [Fact]
    public async Task KillAloneLeavesAnOrphanRunningAsBefore()
    {
        // The crash path's Kill must not take build steps that outlived their agent: only a deliberate stop does.
        using var agent = await StartParentWithLongChild();
        var pingId = OrphanId(agent);

        using (var cmd = Process.GetProcessById(agent.Id))
        {
            cmd.Kill(entireProcessTree: false);
            await cmd.WaitForExitAsync(TestContext.Current.CancellationToken);
        }

        agent.Kill();

        using var ping = Process.GetProcessById(pingId);
        try
        {
            ping.HasExited.Should().BeFalse();
        }
        finally
        {
            ping.Kill();
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OnlyAProcessStartedToEndWithTheServiceDiesWhenItsJobIsClosed(bool endWithService)
    {
        // Windows closes the job handle of a service that died; disposing closes it the same way.
        var startInfo = new ProcessStartInfo("ping")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        startInfo.ArgumentList.Add("-t");
        startInfo.ArgumentList.Add("127.0.0.1");
        var child = new AgentProcessLauncher().Start(startInfo, _ => { },
            AgentJobLimits.None with { EndWithService = endWithService });
        using var ping = Process.GetProcessById(child.Id);
        try
        {
            child.Dispose();

            ping.WaitForExit(endWithService ? Generous : TimeSpan.FromSeconds(1)).Should().Be(endWithService);
        }
        finally
        {
            if (!ping.HasExited)
            {
                ping.Kill();
            }

            await ping.WaitForExitAsync(TestContext.Current.CancellationToken);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ABuildOfACrashedAgentOutlivesItsJobOnlyWhenLetRun(bool letRun)
    {
        // The agent's job has every limit set, so clearing kill-on-close is shown to work beside them.
        var agent = await StartParentWithLongChild(
            limits: new AgentJobLimits(AgentPriority.BelowNormal, 512, 0) { EndWithService = true });
        using var ping = Process.GetProcessById(OrphanId(agent));
        try
        {
            using (var cmd = Process.GetProcessById(agent.Id))
            {
                cmd.Kill(entireProcessTree: false);
                await cmd.WaitForExitAsync(TestContext.Current.CancellationToken);
            }

            agent.Kill();
            if (letRun)
            {
                agent.TryLetSurvivorsRun(out var failure).Should().BeTrue(failure);
            }

            agent.Dispose();

            ping.WaitForExit(letRun ? TimeSpan.FromSeconds(1) : Generous).Should().Be(!letRun);
        }
        finally
        {
            agent.Dispose();
            if (!ping.HasExited)
            {
                ping.Kill();
            }
        }
    }

    [Fact]
    public async Task SignallingAProcessThatHasExitedReportsSuccessWithoutSending()
    {
        using var agent = Start("cmd.exe", "/c", "exit 0");
        await agent.Exited.WaitAsync(Generous, TestContext.Current.CancellationToken);

        agent.RequestGracefulExit(out var failure).Should().BeTrue();
        failure.Should().BeNull();
    }

    [Fact]
    public async Task ADisposedProcessReportsAnEmptyTreeInsteadOfThrowing()
    {
        var agent = Start("cmd.exe", "/c", "exit 0");
        // Bounded but non-throwing, as before: the assertions below are about disposal, and Dispose must run.
        await Task.WhenAny(agent.Exited, Task.Delay(Generous, TestContext.Current.CancellationToken));
        agent.Dispose();

        agent.RunningProcesses().Should().BeEmpty();
        (await agent.WaitForTreeExitAsync(TimeSpan.Zero, CancellationToken.None)).Should().BeTrue();
        agent.RequestGracefulExit(out _).Should().BeTrue();
    }

    // The agent plus a task that completes once it has written a line to stdout - an observed signal that it
    // is running its loop, in place of a fixed delay. Faults (rather than hangs) after Generous.
    [Fact]
    public void KillAbsorbsATreeKillThatCouldNotTerminateEveryProcess()
    {
        // Process.Kill(entireProcessTree: true) wraps each per-process failure (access denied, an exit race) in an
        // AggregateException; IAgentProcess.Kill must not let it reach the worker, whose stop and crash paths
        // dispose the handle and delete the launch files only after Kill returns.
        var partial = new AggregateException("Not all processes in the process tree could be terminated.",
            new System.ComponentModel.Win32Exception(5), new System.ComponentModel.Win32Exception(5));

        var kill = () => AgentProcessLauncher.KillQuietly(() => throw partial);

        kill.Should().NotThrow();
    }

    [Fact]
    public void KillStillAbsorbsABareWin32OrAlreadyExitedFailure()
    {
        ((Action)(() => AgentProcessLauncher.KillQuietly(() => throw new System.ComponentModel.Win32Exception(5))))
            .Should().NotThrow();
        ((Action)(() => AgentProcessLauncher.KillQuietly(() => throw new InvalidOperationException())))
            .Should().NotThrow();
    }

    [Fact]
    public void KillDoesNotHideAnUnrelatedFailure()
    {
        var kill = () => AgentProcessLauncher.KillQuietly(() =>
            throw new AggregateException(new TimeoutException()));

        kill.Should().Throw<AggregateException>();
    }

    [Fact]
    public void KillAfterDisposeDoesNotThrow()
    {
        var agent = OperatingSystem.IsWindows() ? Start("cmd.exe", "/c", "exit 0") : Start("sh", "-c", "exit 0");
        agent.Dispose();

        agent.Invoking(a => a.Kill()).Should().NotThrow();
        agent.Invoking(a => a.KillAll()).Should().NotThrow();
    }

    private static (IAgentProcess Agent, Task Ready) StartWithReadiness(string fileName, params string[] arguments) =>
        StartWithReadinessIn(null, null, fileName, arguments);

    private static (IAgentProcess Agent, Task Ready) StartWithReadinessIn(
        string? workingDirectory, AgentJobLimits? limits, string fileName, params string[] arguments)
    {
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var agent = Start(fileName, arguments, _ => ready.TrySetResult(), workingDirectory, limits);
        return (agent, ready.Task.WaitAsync(Generous));
    }

    private static IAgentProcess Start(string fileName, params string[] arguments) =>
        Start(fileName, arguments, _ => { });

    private static IAgentProcess Start(
        string fileName, string[] arguments, Action<string> onOutput, string? workingDirectory = null,
        AgentJobLimits? limits = null)
    {
        var psi = new ProcessStartInfo(fileName)
        {
            WorkingDirectory = workingDirectory ?? "",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var argument in arguments)
        {
            psi.ArgumentList.Add(argument);
        }

        return new AgentProcessLauncher().Start(psi, onOutput, limits);
    }

    // cmd that starts a long-running ping only once the test says the job is assigned. AgentProcessLauncher.Start
    // assigns the job just after creating the parent (see AgentJobObject), not suspended, so a child created
    // before then is outside it; a fixed pause only makes that unlikely. cmd instead polls for a marker file the
    // test writes after Start has returned, which is after the assignment.
    private static async Task<IAgentProcess> StartParentWithLongChild(
        string? directory = null, AgentJobLimits? limits = null)
    {
        // cmd runs in the temp directory and checks a bare file name, so a temp path with spaces (a profile
        // such as C:\Users\Jane Doe) never reaches its command line: quoting it there would not survive
        // ArgumentList's escaping, which cmd does not parse.
        directory ??= Path.GetTempPath();
        var markerName = $"jas-job-ready-{Guid.NewGuid():N}";
        var marker = Path.Join(directory, markerName);

        // Up to ~60 one-second polls; once the marker exists the remaining iterations are no-ops. The polls' output
        // goes to nul, so the first line on stdout is the long ping's: it is running, inside the job. The loop is
        // parenthesised because cmd otherwise reads the trailing "& ping" as part of the if/for body.
        var (agent, ready) = StartWithReadinessIn(directory, limits, "cmd.exe", "/c",
            $"(for /l %i in (1,1,60) do @if not exist {markerName} ping -n 2 127.0.0.1 >nul)"
            + " & ping -n 60 127.0.0.1");
        try
        {
            await File.WriteAllTextAsync(marker, "");
            await ready;
        }
        catch
        {
            agent.KillAll();
            agent.Dispose();
            throw;
        }
        finally
        {
            File.Delete(marker);
        }

        return agent;
    }

    private static int OrphanId(IAgentProcess agent)
    {
        var entry = agent.RunningProcesses().First(p => p.StartsWith("PING", StringComparison.OrdinalIgnoreCase));
        return int.Parse(entry[(entry.LastIndexOf('(') + 1)..^1], System.Globalization.CultureInfo.InvariantCulture);
    }
}
