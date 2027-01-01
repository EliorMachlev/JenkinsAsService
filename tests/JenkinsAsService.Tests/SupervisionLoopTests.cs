// Copyright (c) 2024 All rights reserved

using System.Diagnostics;
using FluentAssertions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NSubstitute;

namespace JenkinsAsService.Tests;

/// <summary>
/// Drives <see cref="JenkinsAgentWorker"/>'s supervision loop end-to-end with a fake process launcher and
/// millisecond timing, covering the crash/restart/give-up/unreachable behavior that used to be untestable.
/// </summary>
public sealed class SupervisionLoopTests : IDisposable
{
    private const int WaitTimeoutMs = 5000;

    private readonly string _dataDir;
    private readonly string _javaDir;
    private readonly FakeAgentProcessLauncher _launcher = new();
    private readonly IJarDownloader _downloader = Substitute.For<IJarDownloader>();
    private readonly IConnectivityChecker _connectivity = Substitute.For<IConnectivityChecker>();
    private readonly ISecretResolver _secretResolver = Substitute.For<ISecretResolver>();
    private readonly IHostApplicationLifetime _lifetime = Substitute.For<IHostApplicationLifetime>();
    private readonly ServiceExitStatus _exitStatus = new();

    public SupervisionLoopTests()
    {
        _dataDir = NewTempDir("JAS_Sup_Data_");
        _javaDir = NewTempDir("JAS_Sup_Java_");
        File.WriteAllText(Path.Combine(_javaDir, "java.exe"), "stub"); // JavaPathResolver only checks existence
        _secretResolver.Resolve(Arg.Any<ServiceSettings>()).Returns("resolved-secret");
    }

    public void Dispose()
    {
        TryDeleteDir(_dataDir);
        TryDeleteDir(_javaDir);
    }

    [Fact]
    public async Task AgentThatCrashesIsRestarted()
    {
        var first = new FakeAgentProcess();
        var second = new FakeAgentProcess();
        _launcher.Enqueue(first, second);

        var worker = CreateWorker(maxRetries: 0);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        first.SignalExit(exitCode: 1);

        await WaitUntil(() => _launcher.StartCount == 2);
        first.WasKilled.Should().BeTrue("the crashed process must be reaped");
        first.WasDisposed.Should().BeTrue();
        first.LetSurvivorsRunCount.Should().Be(1, "Jenkins can reattach to a step that outlived the agent");
        _launcher.LastLimits!.EndWithService.Should().BeTrue("the agent must not outlive a crash of the service");
        _lifetime.DidNotReceive().StopApplication();

        await StopQuietly(worker);
        second.LetSurvivorsRunCount.Should().Be(0, "a stop leaves nothing running");
        _exitStatus.Failed.Should().BeFalse("a requested stop exits 0, or SCM recovery would restart a stopped service");
    }

    private const string StepCommandLine = @"cmd /c ""C:\ws\job@tmp\durable-0a1b2c3d\jenkins-wrap.bat""";

    [Fact]
    public async Task AfterAnAgentCrashOnlyThePipelineStepRunsOnUntilTheServiceStops()
    {
        var started = DateTime.UtcNow.AddMinutes(-1);
        var left = new FakeSurvivors(
            new SurvivingProcess(11, "cmd", started, 500, StepCommandLine),
            new SurvivingProcess(12, "orphan", started, 500, "orphan.exe"));
        var first = new FakeAgentProcess { FixedId = 500, LeftBehind = left };
        _launcher.Enqueue(first, new FakeAgentProcess());

        // No stop timeout: the stop does not wait for the step.
        var worker = CreateWorker(maxRetries: 0, stopTimeoutSeconds: 0);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);
        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);
        first.SignalExit(exitCode: 1);
        await WaitUntil(() => _launcher.StartCount == 2);

        left.Ended.Should().Equal(12);
        left.AllEnded.Should().BeFalse("Jenkins can reattach to the step");
        first.LetSurvivorsRunCount.Should().Be(0, "the service keeps hold of them");

        await StopQuietly(worker);
        left.AllEnded.Should().BeTrue("no agent will come back for the step");
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)] // its log leaves the line out, and its connection is still too new to tell
    [InlineData(false, true)] // and the time to come back is over when the stop comes
    public async Task AStopWaitsForTheStepTheNewAgentTookOver(bool logsConnected, bool pastTheLimit)
    {
        var left = new FakeSurvivors(
            new SurvivingProcess(11, "cmd", DateTime.UtcNow.AddMinutes(-1), 500, StepCommandLine));
        var first = new FakeAgentProcess { FixedId = 500, LeftBehind = left };
        var second = new FakeAgentProcess { OpenPorts = [1] };
        _launcher.Enqueue(first, second);

        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, stopTimeoutSeconds: 60,
            configure: s => s.OrphanCleanup.After = pastTheLimit ? new Duration(TimeSpan.FromSeconds(3)) : s.OrphanCleanup.After);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);
        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);
        first.SignalExit(exitCode: 1);
        // Logged once the worker holds the new agent; the launch itself is counted before that.
        await WaitUntil(() => logger.Messages.Count(m => m.StartsWith("Jenkins Agent started", StringComparison.Ordinal)) == 2);
        if (logsConnected)
        {
            worker.ParseAgentOutput("INFO: Connected");
        }

        if (pastTheLimit)
        {
            await Task.Delay(3_200, TestContext.Current.CancellationToken);
        }

        var stop = StopQuietly(worker);
        await WaitUntil(() => second.HasExited);
        await Task.Delay(1_000, TestContext.Current.CancellationToken);
        stop.IsCompleted.Should().BeFalse("the step is a build of the agent that took it over");
        left.AllEnded.Should().BeFalse();

        left.Exit(11);
        await stop.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);
        left.AllEnded.Should().BeFalse("it ended by itself");
    }

    [Fact]
    public async Task WithTheOrphanCleanupOffEverythingACrashedAgentLeftRunsOn()
    {
        var left = new FakeSurvivors(new SurvivingProcess(12, "orphan", DateTime.UtcNow.AddMinutes(-1), 500, "orphan.exe"));
        var first = new FakeAgentProcess { FixedId = 500, LeftBehind = left };
        _launcher.Enqueue(first, new FakeAgentProcess());

        var worker = CreateWorker(maxRetries: 0, configure: s => s.OrphanCleanup.Enabled = false);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);
        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);
        first.SignalExit(exitCode: 1);
        await WaitUntil(() => _launcher.StartCount == 2);
        await StopQuietly(worker);

        first.LetSurvivorsRunCount.Should().Be(1);
        left.Ended.Should().BeEmpty();
        left.AllEnded.Should().BeFalse();
    }

    [Fact]
    public async Task GivingUpEndsWhatTheCrashedAgentsLeftRunning()
    {
        var left = new FakeSurvivors(
            new SurvivingProcess(11, "cmd", DateTime.UtcNow.AddMinutes(-1), 500, StepCommandLine));
        var first = new FakeAgentProcess { FixedId = 500, LeftBehind = left };
        first.SignalExit(exitCode: 1);
        _launcher.Enqueue(first, ExitedProcess());

        var worker = CreateWorker(maxRetries: 1);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);
        await worker.StartAsync(CancellationToken.None);

        await WaitUntil(() => left.AllEnded);
        await StopQuietly(worker);
        _exitStatus.Failed.Should().BeTrue();
    }

    [Fact]
    public async Task AgentThatCrashesBeforeStabilityIsRestartedOnlyAfterABackoff()
    {
        var first = new FakeAgentProcess();
        var second = new FakeAgentProcess();
        _launcher.Enqueue(first, second);
        var logger = new CapturingLogger<JenkinsAgentWorker>();

        var worker = CreateWorker(maxRetries: 0, logger: logger);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 1, backoffMaxSec: 1);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        var sw = Stopwatch.StartNew();
        first.SignalExit(exitCode: 1);
        await WaitUntil(() => _launcher.StartCount == 2);

        sw.Elapsed.Should().BeGreaterThanOrEqualTo(TimeSpan.FromMilliseconds(800),
            "an agent that dies before the stability window must not be relaunched in a tight loop");
        logger.Messages.Should().Contain(m => m.Contains("waiting 1s before restarting the agent"));

        await StopQuietly(worker);
    }

    [Fact]
    public async Task AgentThatCrashesAfterStabilityIsRestartedAtOnce()
    {
        var first = new FakeAgentProcess();
        var second = new FakeAgentProcess();
        _launcher.Enqueue(first, second);
        var logger = new CapturingLogger<JenkinsAgentWorker>();

        var worker = CreateWorker(maxRetries: 0, logger: logger);
        worker.UseFastTimingForTests(stabilityMs: 50, backoffBaseSec: 1, backoffMaxSec: 1);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);
        await WaitUntil(() => worker.CurrentRunReachedStabilityForTests);

        first.SignalExit(exitCode: 1);
        await WaitUntil(() => _launcher.StartCount == 2);

        logger.Messages.Should().NotContain(m => m.Contains("before restarting the agent"),
            "a crash after a stable run is an isolated failure, restarted without a wait");

        await StopQuietly(worker);
    }

    [Fact]
    public async Task ServiceStopsAfterConsecutiveCrashesExceedMaxRetries()
    {
        // Pre-exited processes: each "start" immediately observes a dead agent → a counted crash.
        _launcher.Enqueue(ExitedProcess(), ExitedProcess(), ExitedProcess());

        var worker = CreateWorker(maxRetries: 2);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);

        // crash 1, 2, then crash 3 > MaxRetries(2) → give up and stop the host.
        await WaitUntil(() => _lifetime.ReceivedCalls().Any(c => c.GetMethodInfo().Name == nameof(IHostApplicationLifetime.StopApplication)));
        _launcher.StartCount.Should().Be(3, "three crashes are needed to exceed a MaxRetries of 2");
        _exitStatus.ExitCode.Should().Be(ServiceExitStatus.FailureExitCode, "SCM recovery acts only on a non-zero exit code");

        await StopQuietly(worker);
    }

    [Fact]
    public async Task UnreachableControllerIsRetriedForeverAndNeverTripsGiveUp()
    {
        var attempts = 0;
        _connectivity
            .When(c => c.Check(Arg.Any<string>(), Arg.Any<int>(), Arg.Any<int>(), Arg.Any<CancellationToken>()))
            .Do(_ =>
            {
                Interlocked.Increment(ref attempts);
                throw new InvalidOperationException("controller unreachable");
            });

        var worker = CreateWorker(maxRetries: 1);
        worker.UseFastTimingForTests(stabilityMs: 50, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);

        // Many connectivity attempts prove it keeps retrying...
        await WaitUntil(() => Volatile.Read(ref attempts) >= 3);
        // ...yet it never started an agent and never gave up despite MaxRetries=1.
        _launcher.StartCount.Should().Be(0);
        _lifetime.DidNotReceive().StopApplication();

        await StopQuietly(worker);
    }

    [Fact]
    public async Task StopDuringBringUpKillsAnAgentStartedAfterTheStopRequest()
    {
        // Connectivity blocks (ignoring the token) so we can stop the service mid-bring-up.
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _connectivity.Check(Arg.Any<string>(), Arg.Any<int>(), Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns(_ => gate.Task);

        var started = new FakeAgentProcess();
        _launcher.Enqueue(started);

        var worker = CreateWorker(maxRetries: 0);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _connectivity.ReceivedCalls().Any());

        // StopAsync sets _stopping and cancels the token, then awaits the (still blocked) loop.
        var stopTask = worker.StopAsync(CancellationToken.None);
        // Connectivity now "succeeds" — bring-up proceeds and starts an agent AFTER the stop request.
        gate.TrySetResult();
        await stopTask;

        // The late-started agent must be reaped on the way out, not orphaned past service shutdown.
        started.WasKilled.Should().BeTrue("an agent started after the stop request must not outlive the service");
        started.WasDisposed.Should().BeTrue();
    }

    [Fact]
    public async Task SecretFilesWrittenByABringUpAfterTheStopRequestAreDeleted()
    {
        // StopAsync's own delete runs while the late bring-up has not written the files yet; the worker's exit
        // path is the last point anything can write them, so that is where they must go.
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _connectivity.Check(Arg.Any<string>(), Arg.Any<int>(), Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns(_ => gate.Task);
        _secretResolver.ResolveProtected(Arg.Any<ServiceSettings>(), ProtectedSetting.ProxyPassword).Returns("S3ntinel-Pr0xy-Pa55");
        _launcher.Enqueue(new FakeAgentProcess());

        var worker = CreateWorker(maxRetries: 0, configure: s =>
        {
            s.Inbound.SecretViaFile = true;
            s.Proxy.Url = "proxy:3128";
            s.Proxy.Username = "svc";
            s.Proxy.Password = "stored";
            s.Proxy.ForAgent = true;
            s.Proxy.PassCredentials = true;
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _connectivity.ReceivedCalls().Any());

        var stopTask = worker.StopAsync(CancellationToken.None);
        gate.TrySetResult();
        await stopTask;

        _launcher.StartCount.Should().Be(1, "the bring-up must have written both files for this test to mean anything");
        File.Exists(Path.Join(_dataDir, AgentSecretFile.FileName)).Should().BeFalse();
        File.Exists(Path.Join(_dataDir, AgentSecretFile.ProxyCredentialsFileName)).Should().BeFalse();
    }

    [Theory]
    [InlineData("proxy.corp:3128", "", "proxy.corp", 3128)]
    [InlineData("direct", "", "jenkins.corp", 8443)]
    [InlineData("proxy.corp:3128", "*.corp", "jenkins.corp", 8443)]
    public async Task TheConnectivityProbeGoesWhereTheDownloadGoes(string proxy, string bypass, string host, int port)
    {
        // A proxy-only network has no direct route to the controller; probing it directly would keep a working
        // configuration in bring-up forever. (A dotted host: the download bypasses the proxy for a dotless one.)
        _launcher.Enqueue(new FakeAgentProcess());
        var worker = CreateWorker(maxRetries: 0, configure: s =>
        {
            s.Url = "https://jenkins.corp:8443";
            s.Proxy.Url = proxy;
            s.Proxy.Bypass = bypass.Length == 0 ? [] : [bypass];
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        await _connectivity.Received().Check(host, port, Arg.Any<int>(), Arg.Any<CancellationToken>());
        await StopQuietly(worker);
    }

    [Fact]
    public async Task ConcurrentStopsReapTheAgentExactlyOnce()
    {
        // KillAgent runs on both the host thread (StopAsync) and the worker thread (supervision loop). It has
        // to take the agent atomically: reading the field more than once lets one caller null it between
        // another's null-check and its first dereference (NRE out of StopAsync), and lets two callers get past
        // the check and drive the same process through Kill/Dispose twice.
        var agent = new FakeAgentProcess();
        _launcher.Enqueue(agent);

        var worker = CreateWorker(maxRetries: 0);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        var stops = Enumerable.Range(0, 8)
            .Select(_ => Task.Run(() => worker.StopAsync(CancellationToken.None)))
            .ToArray();
        await Task.WhenAll(stops); // an unsynchronised KillAgent surfaces here as an NRE

        agent.KillCount.Should().Be(1, "the agent must be taken by exactly one caller");
        agent.DisposeCount.Should().Be(1, "double-dispose would double-close the underlying handles");
    }

    [Fact]
    public async Task AutoModeLaunchesTheAgentWithNoReconnectSoTheWatchdogOwnsReconnection()
    {
        var worker = CreateWorker(maxRetries: 0, method: ConnectionMethod.Auto);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        _launcher.LastStartInfo!.ArgumentList.Should().Contain("-noReconnect",
            "Auto must let the agent exit on a failed handshake so the transport fallback can fire");

        await StopQuietly(worker);
    }

    [Fact]
    public async Task FixedTransportKeepsTheAgentsOwnInternalReconnect()
    {
        var worker = CreateWorker(maxRetries: 0, method: ConnectionMethod.WebSocket);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        _launcher.LastStartInfo!.ArgumentList.Should().NotContain("-noReconnect",
            "a pinned transport has nothing to fall back to, so the agent's faster internal reconnect stays");

        await StopQuietly(worker);
    }

    [Fact]
    public async Task JvmArgumentsPrecedeJarAndCustomArgumentsFollowIt()
    {
        var worker = CreateWorker(maxRetries: 0, jvmArgs: "-Dhttps.proxyHost=proxy -Xmx256m", customArgs: "-noKeepAlive");
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        var args = _launcher.LastStartInfo!.ArgumentList.ToList();
        var jar = args.IndexOf("-jar");
        args.IndexOf("-Dhttps.proxyHost=proxy").Should().BeInRange(0, jar - 1, "JVM options after -jar become agent arguments");
        args.IndexOf("-Xmx256m").Should().BeInRange(0, jar - 1);
        args.IndexOf("-noKeepAlive").Should().BeGreaterThan(jar);

        await StopQuietly(worker);
    }

    // ─── Graceful stop (Service:StopTimeout) ─────────────────────────────

    [Fact]
    public async Task StopSignalsTheAgentAndCutsNothingOffWhenItExitsInTime()
    {
        var agent = new FakeAgentProcess(); // exits on the signal
        _launcher.Enqueue(agent);
        var logger = new CapturingLogger<JenkinsAgentWorker>();

        var worker = CreateWorker(maxRetries: 0, logger: logger);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);
        // Logged once the worker holds the agent: a stop before that has nothing to signal, and kills instead.
        await WaitUntil(() => logger.Messages.Any(m => m.Contains("Jenkins Agent started")));

        var sw = Stopwatch.StartNew();
        await StopQuietly(worker);

        agent.GracefulExitRequests.Should().Be(1);
        sw.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(5), "an agent that exits on the signal is not waited for");
        agent.KillAllCount.Should().Be(1, "the stop still reaps the tree, which is a no-op once it has exited");
        agent.DisposeCount.Should().Be(1);
        logger.Messages.Should().Contain(m => m.Contains("exited within the stop timeout"));
        logger.Messages.Should().NotContain(m => m.Contains("still running"));
        _launcher.StartCount.Should().Be(1, "the signal-induced exit is a stop, not a crash to recover from");
    }

    [Fact]
    public async Task StopKillsWhatIsStillRunningWhenTheStopTimeoutRunsOutAndNamesIt()
    {
        var agent = new FakeAgentProcess { OnGracefulExit = GracefulExit.Ignores, Survivors = ["java (41)", "msbuild (42)"] };
        _launcher.Enqueue(agent);
        var logger = new CapturingLogger<JenkinsAgentWorker>();

        var worker = CreateWorker(maxRetries: 0, logger: logger);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);
        worker.UseStopTimeoutForTests(TimeSpan.FromMilliseconds(300));

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);
        // Logged once the worker holds the agent: a stop before that has nothing to signal, and kills instead.
        await WaitUntil(() => logger.Messages.Any(m => m.Contains("Jenkins Agent started")));

        var sw = Stopwatch.StartNew();
        await StopQuietly(worker);

        sw.Elapsed.Should().BeGreaterThanOrEqualTo(TimeSpan.FromMilliseconds(250), "the stop waits out the timeout first");
        agent.KillAllCount.Should().Be(1, "what is left after the timeout is killed");
        agent.DisposeCount.Should().Be(1);
        logger.Messages.Should().Contain(m => m.Contains("still running") && m.Contains("msbuild (42)"),
            "the log must say what the stop cut off");
        _launcher.StartCount.Should().Be(1);
    }

    [Fact]
    public async Task StopTimeoutOfZeroKillsAtOnceWithoutASignal()
    {
        var agent = new FakeAgentProcess { OnGracefulExit = GracefulExit.Ignores };
        _launcher.Enqueue(agent);

        var worker = CreateWorker(maxRetries: 0, stopTimeoutSeconds: 0);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);
        await StopQuietly(worker);

        agent.GracefulExitRequests.Should().Be(0, "0 means kill immediately, without a stop signal");
        agent.KillAllCount.Should().Be(1);
    }

    [Fact]
    public async Task StopKillsAtOnceWhenTheSignalCannotBeDelivered()
    {
        var agent = new FakeAgentProcess { OnGracefulExit = GracefulExit.CannotSignal };
        _launcher.Enqueue(agent);
        var logger = new CapturingLogger<JenkinsAgentWorker>();

        var worker = CreateWorker(maxRetries: 0, logger: logger);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        // Started as the worker's agent, not only by the launcher: a stop before that has no agent to signal.
        await WaitUntil(() => logger.Messages.Any(m => m.Contains("Jenkins Agent started")));

        var sw = Stopwatch.StartNew();
        await StopQuietly(worker);

        sw.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(5),
            "nothing will exit on its own without the signal, so the 10 s timeout is not waited out");
        agent.KillAllCount.Should().Be(1);
        logger.Messages.Should().Contain(m => m.Contains("Could not send the stop signal"));
    }

    [Fact]
    public async Task HostDeadlineDuringTheStopWaitKillsAtOnce()
    {
        var agent = new FakeAgentProcess { OnGracefulExit = GracefulExit.Ignores };
        _launcher.Enqueue(agent);

        var worker = CreateWorker(maxRetries: 0, stopTimeoutSeconds: ServiceLifecycle.MaxStopTimeoutSeconds);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        using var deadline = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        var sw = Stopwatch.StartNew();
        try
        {
            await worker.StopAsync(deadline.Token);
        }
        catch (OperationCanceledException)
        {
            // base.StopAsync observes the same cancelled token.
        }

        sw.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(5), "the host's deadline overrides the stop timeout");
        agent.KillAllCount.Should().Be(1, "a cut-short wait must still reap the tree");
    }

    [Fact]
    public async Task ConcurrentStopsSignalTheAgentOnce()
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var agent = new FakeAgentProcess { OnGracefulExit = GracefulExit.Ignores, HoldWaitUntil = gate.Task };
        _launcher.Enqueue(agent);

        var worker = CreateWorker(maxRetries: 0);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        var first = worker.StopAsync(CancellationToken.None);
        await agent.WaitEntered.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        var later = Enumerable.Range(0, 7).Select(_ => worker.StopAsync(CancellationToken.None)).ToList();

        // The wait is held open: every caller must still be waiting on it, and nothing may have been killed.
        first.IsCompleted.Should().BeFalse("the first stop is inside the held wait");
        later.Should().OnlyContain(t => !t.IsCompleted, "later stops await the first one's wait instead of killing at once");
        agent.KillCount.Should().Be(0, "nothing is killed while the graceful wait is open");

        gate.SetResult();
        await Task.WhenAll(later.Prepend(first)).WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        agent.GracefulExitRequests.Should().Be(1, "later stop calls await the first one's wait instead of starting another");
        agent.KillCount.Should().Be(1);
        agent.DisposeCount.Should().Be(1);
    }

    [Fact]
    public async Task TheShutdownGateLeavesTheAgentAGracefulStopIsWaitingOn()
    {
        // The loop can reach its top gate after _stopping is set (a stop arriving just after a bring-up or a
        // stability check). Run the gate directly while the graceful wait is held open: timing cannot reach it.
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var agent = new FakeAgentProcess { OnGracefulExit = GracefulExit.Ignores, HoldWaitUntil = gate.Task };
        _launcher.Enqueue(agent);

        var worker = CreateWorker(maxRetries: 0);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        var stop = worker.StopAsync(CancellationToken.None);
        await agent.WaitEntered.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        worker.KillAgentNotOwnedByGracefulStop();

        agent.KillCount.Should().Be(0, "the gate must not cut the graceful wait short");
        agent.DisposeCount.Should().Be(0);

        gate.SetResult();
        await stop.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        agent.KillAllCount.Should().Be(1, "StopAsync kills what is left once its wait ends");
        agent.DisposeCount.Should().Be(1);
    }

    [Fact]
    public async Task TheShutdownGateCannotSeeStoppingBeforeTheGracefulStopOwnsTheAgent()
    {
        // The interval CodeRabbit flagged: _stopping visible, owner not yet published. Run the gate on another
        // thread the instant _stopping is set; it must not take the agent the stop is about to wait on.
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var agent = new FakeAgentProcess { OnGracefulExit = GracefulExit.Ignores, HoldWaitUntil = gate.Task };
        _launcher.Enqueue(agent);

        var worker = CreateWorker(maxRetries: 0);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        Task? racingGate = null;
        worker.OnStopSignalledForTests = () => racingGate = Task.Run(worker.KillAgentNotOwnedByGracefulStop);

        var stop = worker.StopAsync(CancellationToken.None);
        await agent.WaitEntered.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        await racingGate!.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        agent.KillCount.Should().Be(0, "the gate ran as soon as it could see _stopping, and the stop already owned the agent");
        agent.KillAllCount.Should().Be(0);
        agent.GracefulExitRequests.Should().Be(1, "the agent got its CTRL+C");

        gate.SetResult();
        await stop.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        agent.KillAllCount.Should().Be(1);
    }

    [Fact]
    public async Task ASecondStopCannotExposeStoppingBeforeTheFirstStopOwnsTheAgent()
    {
        // Two stops: the first claims the graceful stop and pauses before publishing its owner; the second
        // arrives in that pause. The gate must not be able to see _stopping yet, or it would kill the agent
        // before the first stop sends CTRL+C.
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var agent = new FakeAgentProcess { OnGracefulExit = GracefulExit.Ignores, HoldWaitUntil = gate.Task };
        _launcher.Enqueue(agent);

        var worker = CreateWorker(maxRetries: 0);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        Task? second = null;
        var stoppingVisibleBeforeOwner = false;
        worker.OnGracefulStopClaimedForTests = () =>
        {
            second = worker.StopAsync(CancellationToken.None);
            stoppingVisibleBeforeOwner = worker.IsStoppingForTests;
            if (stoppingVisibleBeforeOwner)
            {
                worker.KillAgentNotOwnedByGracefulStop(); // what the loop's gate would do now
            }
        };

        var first = worker.StopAsync(CancellationToken.None);
        await agent.WaitEntered.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        stoppingVisibleBeforeOwner.Should().BeFalse("only the stop that owns the agent may publish _stopping");
        agent.KillCount.Should().Be(0);
        agent.GracefulExitRequests.Should().Be(1, "the first stop sent CTRL+C");

        gate.SetResult();
        await first.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        await second!.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        agent.KillAllCount.Should().Be(1);
    }

    [Fact]
    public async Task ACancelledSecondStopStillReapsTheWholeTreeBeforeStoppingIsPublished()
    {
        // The second stop's token is already cancelled, so it kills at once, while the first stop is paused
        // before publishing _stopping. That kill is still a deliberate stop: KillAll, not the crash path's Kill.
        var agent = new FakeAgentProcess { OnGracefulExit = GracefulExit.Ignores };
        _launcher.Enqueue(agent);

        var worker = CreateWorker(maxRetries: 0);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        // Record, don't assert, inside the hook: StopAsync catches what the hook throws.
        Task? second = null;
        bool? stoppingBeforeSecond = null;
        worker.OnGracefulStopClaimedForTests = () =>
        {
            stoppingBeforeSecond = worker.IsStoppingForTests;
            second = worker.StopAsync(new CancellationToken(canceled: true));
        };

        var first = worker.StopAsync(CancellationToken.None);
        await second!.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        stoppingBeforeSecond.Should().Be(false, "the first stop had not published _stopping when the second killed");

        agent.KillAllCount.Should().Be(1,
            "a cancelled stop is still a deliberate stop; the crash path's Kill would leave orphaned build processes");

        await first.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task ACancelledSecondStopKillIsNotTreatedAsACrash()
    {
        // The first stop is held before it publishes _stopping; a second, already-cancelled stop kills the agent
        // in that interval. The loop sees the exit and must classify it as the stop, not recover from a crash.
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var agent = new FakeAgentProcess { OnGracefulExit = GracefulExit.Ignores };
        var replacement = new FakeAgentProcess();
        _launcher.Enqueue(agent, replacement);

        var worker = CreateWorker(maxRetries: 5, logger: logger);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        var release = new ManualResetEventSlim();
        Task? second = null;
        worker.OnGracefulStopClaimedForTests = () =>
        {
            second = Task.Run(() => worker.StopAsync(new CancellationToken(canceled: true)));
            release.Wait(TimeSpan.FromSeconds(10)); // hold the first stop before ownership publication
        };

        // Keep the loop's token uncancelled until the loop has classified the kill: base.StopAsync cancels it,
        // and a cancelled loop would exit without ever reaching the crash/stop decision. Without the fix the
        // loop restarts the agent instead of exiting, so this wait times out and the assertions below fail.
        var loopExitedBeforeCancel = false;
        worker.OnStopKilledForTests = () =>
            loopExitedBeforeCancel |= SpinWait.SpinUntil(() => worker.ExecuteTask!.IsCompleted, TimeSpan.FromSeconds(3));

        var first = Task.Run(() => worker.StopAsync(CancellationToken.None), TestContext.Current.CancellationToken);
        await WaitUntil(() => second is not null);
        await second!.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        loopExitedBeforeCancel.Should().BeTrue("the loop saw the kill as the stop and returned before cancellation");

        logger.Messages.Should().NotContain(m => m.Contains("Crash"), "the kill was the stop");
        _launcher.StartCount.Should().Be(1, "no recovery start after a deliberate stop");
        agent.KillAllCount.Should().Be(1);

        release.Set();
        await first.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task AStopThatDisposesTheAgentWhileItsExitIsReadIsNotAFailure()
    {
        // The agent exits on its own; the loop passes its _stopping check, and while it reads the exit code a stop
        // begins and kills and disposes the agent. The read must not throw (which logged "Service failed") and the
        // exit must be classified as the stop, not counted as a crash.
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var agent = new FakeAgentProcess();
        _launcher.Enqueue(agent, new FakeAgentProcess());

        var worker = CreateWorker(maxRetries: 5, logger: logger);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        Task? stop = null;
        var disposedInWindow = false;
        agent.OnExitCodeRead = () =>
        {
            agent.OnExitCodeRead = null;
            stop = Task.Run(() => worker.StopAsync(CancellationToken.None), TestContext.Current.CancellationToken);
            disposedInWindow = SpinWait.SpinUntil(() => agent.WasDisposed, TimeSpan.FromSeconds(5));
        };

        agent.SignalExit(exitCode: 1);
        await WaitUntil(() => stop is not null);
        await stop!.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        disposedInWindow.Should().BeTrue("the stop disposed the agent while the loop was reading its exit");
        logger.Messages.Should().NotContain(m => m.Contains("Service failed"), "a disposed agent's exit is not a fault");
        logger.Messages.Should().NotContain(m => m.Contains("Crash"), "the exit was the stop");
        _launcher.StartCount.Should().Be(1, "no recovery start after a deliberate stop");
        _exitStatus.Failed.Should().BeFalse();
    }

    [Fact]
    public void AnExitCodeThatCannotBeReadIsReportedAsUnknown()
    {
        var agent = new FakeAgentProcess();
        agent.SignalExit(exitCode: 3);
        agent.Dispose();

        JenkinsAgentWorker.ReadExitCode(agent).Should().Be(-1);
    }

    [Fact]
    public async Task DerivedAgentFlagsAndTheProxyArgumentFilePrecedeTheOperatorsJvmArguments()
    {
        const string sentinel = "S3ntinel-Pr0xy-Pa55";
        _secretResolver.ResolveProtected(Arg.Any<ServiceSettings>(), ProtectedSetting.ProxyPassword).Returns(sentinel);
        var worker = CreateWorker(maxRetries: 0, jvmArgs: "-Xmx256m", configure: s =>
        {
            s.Proxy.Url = "proxy:3128";
            s.Proxy.Username = "svc";
            s.Proxy.Password = "stored";
            s.TrustStore.Type = TrustStoreSettings.Version1On;
            s.Proxy.ForAgent = true;
            s.Proxy.PassCredentials = true;
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        var args = _launcher.LastStartInfo!.ArgumentList.ToList();
        var jar = args.IndexOf("-jar");
        var trustStore = args.IndexOf("-Djavax.net.ssl.trustStoreType=Windows-ROOT");
        var proxyHost = args.IndexOf("-Dhttps.proxyHost=proxy");
        var argFile = args.FindIndex(a => a.StartsWith('@') && a.EndsWith(AgentSecretFile.ProxyCredentialsFileName, StringComparison.Ordinal));
        var user = args.IndexOf("-Xmx256m");

        trustStore.Should().BeInRange(0, jar - 1);
        proxyHost.Should().BeGreaterThan(trustStore);
        argFile.Should().BeGreaterThan(proxyHost, "the credentials travel in an argument file");
        user.Should().BeInRange(argFile + 1, jar - 1, "the operator's own JVM arguments come last and win");
        args.Should().NotContain(a => a.Contains(sentinel, StringComparison.Ordinal), "the password never reaches the process table");

        var file = args[argFile][1..];
        File.ReadAllText(file).Should().Contain("-DproxyCredentials=svc:" + sentinel);

        await StopQuietly(worker);
        File.Exists(file).Should().BeFalse("the argument file is deleted at shutdown");
    }

    [Fact]
    public async Task TheTrustStorePasswordReachesTheAgentOnlyInAnArgumentFile()
    {
        const string sentinel = "S3ntinel-Tru5t-Pa55";
        _secretResolver.ResolveProtected(Arg.Any<ServiceSettings>(), ProtectedSetting.TrustStorePassword).Returns(sentinel);
        File.WriteAllText(Path.Join(_dataDir, "ca.p12"), "store");
        var worker = CreateWorker(maxRetries: 0, configure: s =>
            s.TrustStore = new() { Type = "PKCS12", Path = "ca.p12", Password = "stored" });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        var args = _launcher.LastStartInfo!.ArgumentList.ToList();
        var argFile = args.FindIndex(a => a.StartsWith('@') && a.EndsWith(AgentSecretFile.TrustStoreArgsFileName, StringComparison.Ordinal));
        argFile.Should().BeInRange(0, args.IndexOf("-jar") - 1);
        args.Should().NotContain(a => a.Contains(sentinel, StringComparison.Ordinal), "the password never reaches the process table");
        var file = args[argFile][1..];
        File.ReadAllText(file).Should().Contain("-Djavax.net.ssl.trustStorePassword=" + sentinel);

        await StopQuietly(worker);
        File.Exists(file).Should().BeFalse("the argument file is deleted at shutdown");
    }

    [Fact]
    public async Task AMissingTrustStoreFileStopsTheStart()
    {
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s =>
            s.TrustStore = new() { Type = "JKS", Path = "missing.jks" });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _lifetime.ReceivedCalls().Any());

        _launcher.StartCount.Should().Be(0, "Java would trust its own cacerts instead, without an error");
        await StopQuietly(worker);
    }

    [Fact]
    public async Task WithoutTheOptInNoProxyCredentialsReachTheAgentCommandLine()
    {
        _secretResolver.ResolveProtected(Arg.Any<ServiceSettings>(), ProtectedSetting.ProxyPassword).Returns("S3ntinel-Pr0xy-Pa55");
        var worker = CreateWorker(maxRetries: 0, configure: s =>
        {
            s.Proxy.Url = "proxy:3128";
            s.Proxy.Username = "svc";
            s.Proxy.Password = "stored";
            s.Proxy.ForAgent = true;
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        var args = _launcher.LastStartInfo!.ArgumentList.ToList();
        args.Should().Contain("-Dhttps.proxyHost=proxy", "the proxy flags do not depend on the opt-in");
        args.Should().NotContain(a => a.EndsWith(AgentSecretFile.ProxyCredentialsFileName, StringComparison.Ordinal));
        args.Should().NotContain(a => a.Contains("proxyCredentials", StringComparison.Ordinal));
        File.Exists(Path.Combine(_dataDir, AgentSecretFile.ProxyCredentialsFileName)).Should().BeFalse();

        await StopQuietly(worker);
    }

    [Fact]
    public async Task NativeJvmSettingsPrecedeJvmArgumentsWhichWinASharedKey()
    {
        // java.exe sits in <temp>\bin with a JDK 17 release file one level up, as in a real JDK.
        File.WriteAllText(Path.Combine(_javaDir, "release"), "JAVA_VERSION=\"17.0.9\"\n");
        var bin = Directory.CreateDirectory(Path.Combine(_javaDir, "bin")).FullName;
        File.WriteAllText(Path.Combine(bin, "java.exe"), "stub");

        var worker = CreateWorker(maxRetries: 0, jvmArgs: "-Xmx4g -Dhttps.proxyHost=proxy", configure: s =>
        {
            s.Jvm.Path = bin;
            s.Jvm.MaxHeap = "1g";
            s.Jvm.OnOutOfMemory = OutOfMemoryAction.Both;
            s.Jvm.Encoding = "UTF-8";
            s.TrustStore.Type = SettingValues.Off;
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        var psi = _launcher.LastStartInfo!;
        var args = psi.ArgumentList.ToList();
        var dumpDir = Path.Combine(_dataDir, DataPaths.HeapDumpFolderName);
        args.TakeWhile(a => a != "-jar").Should().Equal(
            "-XX:+ExitOnOutOfMemoryError",
            "-XX:+HeapDumpOnOutOfMemoryError",
            "-XX:HeapDumpPath=" + dumpDir,
            "-Dfile.encoding=UTF-8", // JDK 17: no sun.jnu.encoding (ignored since 11), no stdout.encoding (19+)
            "-Xmx4g",                // the operator's -Xmx replaced Jvm:MaxHeap's
            "-Dhttps.proxyHost=proxy");
        Directory.Exists(dumpDir).Should().BeTrue("the JVM writes a dump only into a folder that already exists");
        psi.StandardOutputEncoding!.WebName.Should().Be("utf-8", "the agent's output is decoded in the charset it now writes");
        psi.StandardErrorEncoding!.WebName.Should().Be("utf-8");

        await StopQuietly(worker);
    }

    [Fact]
    public async Task ANativeJvmSettingOverriddenByJvmArgumentsIsLoggedOnceAndRenders()
    {
        // A substitute logger never formats, which hid a template with more placeholders than arguments:
        // rendering it threw FormatException. Capture the formatted text instead.
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, jvmArgs: "-Xmx4g", logger: logger,
            configure: s => s.Jvm.MaxHeap = "1g");
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        logger.Messages.Should().ContainSingle(m => m.Contains("is overridden by", StringComparison.Ordinal))
            .Which.Should().Contain("-Xmx").And.Contain(ConfigKeys.Jvm.ArgumentsPath);

        await StopQuietly(worker);
    }

    [Fact]
    public async Task DefaultSettingsLaunchWithTheReleaseDefaultJvmFlags()
    {
        var worker = CreateWorker(maxRetries: 0);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        var psi = _launcher.LastStartInfo!;
        // An empty config launches with the release defaults: Windows-ROOT-Auto (here the account's root store, as
        // the stub java has no release file to tell its version), the system proxy for the agent, and UTF-8. No heap
        // or out-of-memory flags.
        var jvmFlags = psi.ArgumentList.TakeWhile(a => a != "-jar").ToList();
        jvmFlags.Should().StartWith(
            ["-Djavax.net.ssl.trustStoreType=" + TrustStoreSettings.UserRoot, "-Djavax.net.ssl.trustStore=NONE"]);
        jvmFlags.Should().Contain("-D" + AgentProxyJvmOptions.UseSystemProxiesName + "=true")
            .And.Contain("-Dfile.encoding=" + JvmSettings.DefaultEncoding)
            .And.NotContain(a => a.StartsWith("-Xmx", StringComparison.Ordinal) || a.StartsWith("-XX:", StringComparison.Ordinal));
        Directory.Exists(Path.Combine(_dataDir, DataPaths.HeapDumpFolderName)).Should().BeFalse();

        await StopQuietly(worker);
    }

    // ─── Native remoting settings (#116/#117/#118/#123/#124/#132) ─────────────

    [Fact]
    public async Task RemotingSettingsReachTheAgentCommandLineAndEnvironment()
    {
        var worker = CreateWorker(maxRetries: 0, method: ConnectionMethod.Https, configure: s =>
        {
            s.Inbound.Tunnel = " tunnel:50000 ";
            s.Folders.Internal = "meta";
            s.Remoting.FailIfWorkDirIsMissing = true;
            s.Remoting.NoReconnectAfter = "10m";
            s.Folders.JarCache = "jar-cache";
            s.Folders.Temp = "temp";
            s.Folders.Home = "home";
        });
        Directory.CreateDirectory(Path.Combine(_dataDir, DataPaths.WorkFolderName, "meta"));
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        var psi = _launcher.LastStartInfo!;
        var args = psi.ArgumentList.ToList();
        var temp = Path.GetFullPath(Path.Join(_dataDir, "temp"));
        var jarCache = Path.GetFullPath(Path.Join(_dataDir, "jar-cache"));
        var home = Path.GetFullPath(Path.Join(_dataDir, "home"));
        HasPair(args, "-internalDir", "meta").Should().BeTrue();
        args.Should().Contain("-failIfWorkDirIsMissing");
        HasPair(args, "-noReconnectAfter", "10m").Should().BeTrue("a fixed transport keeps remoting's reconnect loop");
        HasPair(args, "-jar-cache", jarCache).Should().BeTrue();
        HasPair(args, "-tunnel", "tunnel:50000").Should().BeTrue("trimmed, as remoting itself does");
        args.Should().NotContain("-noReconnect");
        args.Should().Contain($"-Djava.io.tmpdir={temp}").And.Contain($"-Duser.home={home}");
        args.IndexOf($"-Djava.io.tmpdir={temp}").Should().BeLessThan(args.IndexOf("-jar"), "a JVM option");
        psi.Environment["TEMP"].Should().Be(temp);
        psi.Environment["TMP"].Should().Be(temp);
        Directory.Exists(temp).Should().BeTrue();
        Directory.Exists(jarCache).Should().BeTrue();
        Directory.Exists(home).Should().BeTrue();

        await StopQuietly(worker);
    }

    [Fact]
    public async Task AutoModeKeepsTheTunnelOffWebsocketAttemptsAndIgnoresNoReconnectAfter()
    {
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, method: ConnectionMethod.Auto, logger: logger, configure: s =>
        {
            s.Inbound.Tunnel = "tunnel:50000";
            s.Remoting.NoReconnectAfter = "10m";
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        var args = _launcher.LastStartInfo!.ArgumentList.ToList();
        args.Should().Contain("-webSocket", "Auto starts on WebSocket").And.Contain("-noReconnect");
        args.Should().NotContain("-tunnel", "remoting refuses -tunnel with -webSocket");
        args.Should().NotContain("-noReconnectAfter", "remoting refuses it with -noReconnect");
        logger.Messages.Should().ContainSingle(m => m.Contains(ConfigKeys.Remoting.NoReconnectAfterPath, StringComparison.Ordinal));

        await StopQuietly(worker);
    }

    [Fact]
    public async Task AutoModePassesTheTunnelOnADirectTcpAttempt()
    {
        _launcher.Enqueue(ExitedProcess()); // A fast WebSocket crash: Auto falls back to direct TCP.
        var worker = CreateWorker(maxRetries: 0, method: ConnectionMethod.Auto,
            configure: s => s.Inbound.Tunnel = "tunnel:50000");
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 2);

        var args = _launcher.LastStartInfo!.ArgumentList.ToList();
        args.Should().NotContain("-webSocket");
        HasPair(args, "-tunnel", "tunnel:50000").Should().BeTrue();

        await StopQuietly(worker);
    }

    [Fact]
    public async Task AMissingWorkDirectoryWithFailIfWorkDirIsMissingStopsTheServiceWithoutStartingTheAgent()
    {
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s => s.Remoting.FailIfWorkDirIsMissing = true);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _lifetime.ReceivedCalls().Any(c => c.GetMethodInfo().Name == nameof(IHostApplicationLifetime.StopApplication)));

        _launcher.StartCount.Should().Be(0, "retrying cannot bring a missing volume back");
        Directory.Exists(Path.Combine(_dataDir, DataPaths.WorkFolderName)).Should().BeFalse("the service must not paper over it");
        _exitStatus.Failed.Should().BeTrue("a restart by SCM recovery re-checks for the volume");
        logger.Messages.Should().Contain(m => m.Contains(ConfigKeys.Remoting.FailIfWorkDirIsMissingPath, StringComparison.Ordinal));

        await StopQuietly(worker);
    }

    [Fact]
    public async Task ATempFolderInsideAMissingWorkDirectoryDoesNotReCreateIt()
    {
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s =>
        {
            s.Remoting.FailIfWorkDirIsMissing = true;
            s.Folders.Temp = DataPaths.WorkFolderName + "/temp";
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _lifetime.ReceivedCalls().Any(c => c.GetMethodInfo().Name == nameof(IHostApplicationLifetime.StopApplication)));

        _launcher.StartCount.Should().Be(0);
        Directory.Exists(Path.Combine(_dataDir, DataPaths.WorkFolderName))
            .Should().BeFalse("preparing the temp folder must not create the missing work folder");
        logger.Messages.Should().Contain(m => m.Contains(ConfigKeys.Remoting.FailIfWorkDirIsMissingPath, StringComparison.Ordinal));

        await StopQuietly(worker);
    }

    [Fact]
    public async Task ALostInternalFolderWithFailIfWorkDirIsMissingStopsTheServiceNamingIt()
    {
        Directory.CreateDirectory(Path.Combine(_dataDir, DataPaths.WorkFolderName));
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s =>
        {
            s.Remoting.FailIfWorkDirIsMissing = true;
            s.Folders.Internal = "meta";
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _lifetime.ReceivedCalls().Any(c => c.GetMethodInfo().Name == nameof(IHostApplicationLifetime.StopApplication)));

        _launcher.StartCount.Should().Be(0, "remoting would fail on the missing internal folder at every relaunch");
        logger.Messages.Should().Contain(m => m.Contains(ConfigKeys.Folders.InternalPath, StringComparison.Ordinal)
            && m.Contains(Path.Join(DataPaths.WorkFolderName, "meta"), StringComparison.Ordinal));

        await StopQuietly(worker);
    }

    [Fact]
    public async Task AWorkDirectoryLostWhileTheControllerIsUnreachableStillStopsTheService()
    {
        var work = Path.Combine(_dataDir, DataPaths.WorkFolderName);
        Directory.CreateDirectory(Path.Join(work, AgentRemotingOptions.DefaultInternalDir));
        var attempts = 0;
        _connectivity
            .When(c => c.Check(Arg.Any<string>(), Arg.Any<int>(), Arg.Any<int>(), Arg.Any<CancellationToken>()))
            .Do(_ =>
            {
                if (Interlocked.Increment(ref attempts) == 2)
                {
                    Directory.Delete(work, recursive: true);
                }

                throw new InvalidOperationException("controller unreachable");
            });
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s => s.Remoting.FailIfWorkDirIsMissing = true);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _lifetime.ReceivedCalls().Any(c => c.GetMethodInfo().Name == nameof(IHostApplicationLifetime.StopApplication)));

        attempts.Should().Be(2, "the next bring-up reports the missing folder before trying the network again");
        _launcher.StartCount.Should().Be(0);
        logger.Messages.Should().Contain(m => m.Contains(ConfigKeys.Remoting.FailIfWorkDirIsMissingPath, StringComparison.Ordinal));

        await StopQuietly(worker);
    }

    [Theory]
    [InlineData("")]
    [InlineData("meta")]
    public async Task ATempFolderSetToTheRemotingInternalFolderIsNeverEmptied(string internalDir)
    {
        var effective = internalDir.Length == 0 ? AgentRemotingOptions.DefaultInternalDir : internalDir;
        var remoting = Path.Combine(_dataDir, DataPaths.WorkFolderName, effective);
        Directory.CreateDirectory(Path.Combine(remoting, "logs"));
        File.WriteAllText(Path.Combine(remoting, "logs", "remoting.log"), "x");
        var worker = CreateWorker(maxRetries: 0, configure: s =>
        {
            s.Folders.Internal = internalDir;
            s.Folders.Temp = DataPaths.WorkFolderName + "/" + effective;
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        File.Exists(Path.Combine(remoting, "logs", "remoting.log")).Should().BeTrue("remoting's own logs and cache live there");

        await StopQuietly(worker);
    }

    [Fact]
    public async Task TheTempFolderIsEmptiedAtServiceStart()
    {
        var temp = Path.Combine(_dataDir, "temp");
        Directory.CreateDirectory(Path.Combine(temp, "old-build"));
        File.WriteAllText(Path.Combine(temp, "old-build", "left.tmp"), "x");
        var worker = CreateWorker(maxRetries: 0, configure: s => s.Folders.Temp = "temp");
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        Directory.Exists(temp).Should().BeTrue();
        Directory.EnumerateFileSystemEntries(temp).Should().BeEmpty();

        await StopQuietly(worker);
    }

    [Fact]
    public async Task ATempFolderHoldingTheRemotingLogIsNeverEmptied()
    {
        var temp = Path.Combine(_dataDir, "temp");
        Directory.CreateDirectory(temp);
        var backup = Path.Combine(temp, "remoting.1.log");
        File.WriteAllText(backup, "previous run");
        var worker = CreateWorker(maxRetries: 0, configure: s =>
        {
            s.Folders.Temp = "temp";
            s.Remoting.LogFile = "temp/remoting.log";
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        File.Exists(backup).Should().BeTrue("the log's backups sit beside it");

        await StopQuietly(worker);
    }

    [Fact]
    public async Task ARunThePreFlightAlreadyFailedStartsNothingAndStopsTheHost()
    {
        // Program marks the failure and still runs the host under SCM (a process that exits before connecting is a
        // start failure, which SCM never recovers from); the worker must then only stop, and log nothing more.
        _exitStatus.MarkFailed();
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _lifetime.ReceivedCalls().Any(c => c.GetMethodInfo().Name == nameof(IHostApplicationLifetime.StopApplication)));

        _launcher.StartCount.Should().Be(0);
        _connectivity.ReceivedCalls().Should().BeEmpty("no bring-up runs on a configuration the pre-flight refused");
        _exitStatus.Failed.Should().BeTrue();
        logger.Exceptions.Should().BeEmpty("the pre-flight already logged the reason");

        await StopQuietly(worker);
    }

    [Theory]
    [InlineData(ConfigKeys.Remoting.LoggingConfigPath, AgentSecretFile.WebSocketHeadersFileName)]
    [InlineData(ConfigKeys.CaCertificate, AgentSecretFile.CertificateArgsFileName)]
    [InlineData(ConfigKeys.CaCertificate, JavaReport.FileName)]
    public async Task AnInputNamingALaunchFileStopsTheServiceBeforeItIsDeleted(string setting, string launchFile)
    {
        var path = Path.Combine(_dataDir, launchFile);
        TestCertificates.WritePem(path);
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s =>
        {
            if (setting == ConfigKeys.Remoting.LoggingConfigPath)
            {
                s.Remoting.LoggingConfig = launchFile;
            }
            else
            {
                s.CaCertificate = launchFile;
            }
        });

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _lifetime.ReceivedCalls().Any(c => c.GetMethodInfo().Name == nameof(IHostApplicationLifetime.StopApplication)));

        _launcher.StartCount.Should().Be(0);
        _exitStatus.Failed.Should().BeTrue("a non-transient failure stops the service with a failure exit code");
        File.Exists(path).Should().BeTrue("the launch-file clean-up must not run over a configured input");
        logger.Exceptions.Should().Contain(e => e.Message.Contains(setting, StringComparison.Ordinal) && e.Message.Contains(launchFile, StringComparison.Ordinal));

        await StopQuietly(worker);
    }

    [Theory]
    [InlineData(ConfigKeys.Remoting.LoggingConfigPath, AgentPidFile.FileName)]
    [InlineData(ConfigKeys.CaCertificate, "ca.pem")]
    public async Task AnInputInsideTheServiceOnlyFolderStopsTheService(string setting, string name)
    {
        // agent.pid lives there and start-up deletes it; nothing an operator configures belongs among it.
        var relative = Path.Join(DataPaths.ServiceFolderName, name);
        var path = Path.Join(_dataDir, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        TestCertificates.WritePem(path);
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s =>
        {
            if (setting == ConfigKeys.Remoting.LoggingConfigPath)
            {
                s.Remoting.LoggingConfig = relative;
            }
            else
            {
                s.CaCertificate = relative;
            }
        });

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _lifetime.ReceivedCalls().Any(c => c.GetMethodInfo().Name == nameof(IHostApplicationLifetime.StopApplication)));

        _launcher.StartCount.Should().Be(0);
        _exitStatus.Failed.Should().BeTrue("a non-transient failure stops the service with a failure exit code");
        File.Exists(path).Should().BeTrue();
        logger.Exceptions.Should().Contain(e => e.Message.Contains(setting, StringComparison.Ordinal)
            && e.Message.Contains("keeps to itself", StringComparison.Ordinal));

        await StopQuietly(worker);
    }

    [Fact]
    public async Task DebugModeNeverOverwritesACaCertificateAtTheGeneratedConfigPath()
    {
        var path = Path.Combine(_dataDir, RemotingLog.DebugConfigFileName);
        TestCertificates.WritePem(path);
        var before = File.ReadAllText(path);
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s =>
        {
            s.Logging.Level = ServiceLogLevel.Debug;
            s.CaCertificate = RemotingLog.DebugConfigFileName;
        });

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _lifetime.ReceivedCalls().Any(c => c.GetMethodInfo().Name == nameof(IHostApplicationLifetime.StopApplication)));

        _launcher.StartCount.Should().Be(0);
        File.ReadAllText(path).Should().Be(before);
        logger.Exceptions.Should().Contain(e => e.Message.Contains(ConfigKeys.Logging.LevelPath, StringComparison.Ordinal));

        await StopQuietly(worker);
    }

    [Theory]
    [InlineData("direct", "agents.corp", 50000)]
    [InlineData("jnlp", "legacy.corp", 9443)]
    public async Task BringUpAlsoProbesTheAgentsOwnEndpoint(string endpoint, string host, int port)
    {
        var worker = CreateWorker(maxRetries: 0, configure: s =>
        {
            if (endpoint == "direct")
            {
                s.Inbound.Direct = host + ":" + port;
                s.Inbound.InstanceIdentity = AgentConnectionOptionsTests.RsaIdentity();
            }
            else
            {
                s.Inbound.JnlpUrl = $"https://{host}:{port}/computer/a/jenkins-agent.jnlp";
            }
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        await _connectivity.Received().Check("jenkins", 8443, Arg.Any<int>(), Arg.Any<CancellationToken>());
        await _connectivity.Received().Check(host, port, Arg.Any<int>(), Arg.Any<CancellationToken>());

        await StopQuietly(worker);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ADirectEndpointIsProbedThroughTheProxyTheAgentIsGiven(bool forAgent)
    {
        var worker = CreateWorker(maxRetries: 0, configure: s =>
        {
            s.Inbound.Direct = "agents.corp:50000";
            s.Inbound.InstanceIdentity = AgentConnectionOptionsTests.RsaIdentity();
            s.Proxy.Url = "http://proxy.corp:3128";
            s.Proxy.ForAgent = forAgent;
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        await _connectivity.Received(forAgent ? 0 : 1)
            .Check("agents.corp", 50000, Arg.Any<int>(), Arg.Any<CancellationToken>());
        await _connectivity.Received(forAgent ? 1 : 0).CheckThroughProxy("proxy.corp", 3128, null, "agents.corp", 50000,
            Arg.Any<int>(), Arg.Any<int>(), Arg.Any<CancellationToken>());

        await StopQuietly(worker);
    }

    private static void UseDirect(ServiceSettings s, DirectProbe probe)
    {
        s.Inbound.Direct = "agents.corp:50000";
        s.Inbound.InstanceIdentity = AgentConnectionOptionsTests.RsaIdentity();
        s.Inbound.DirectProbe = probe;
    }

    [Theory]
    [InlineData(DirectProbe.NativeThenAgent, "did not pass the check: endpoint down")]
    [InlineData(DirectProbe.Native, "Jenkins unreachable")]
    public async Task AFailedDirectProbeHoldsTheAgentBackOnlyWhenNative(DirectProbe probe, string expected)
    {
        _connectivity.Check("agents.corp", 50000, Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromException(new InvalidOperationException("endpoint down")));
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s => UseDirect(s, probe));
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => logger.Messages.Count(m => m.Contains(expected, StringComparison.Ordinal))
            >= (probe == DirectProbe.Native ? 2 : 1));
        if (probe == DirectProbe.NativeThenAgent)
        {
            await WaitUntil(() => _launcher.StartCount == 1);
        }

        _launcher.StartCount.Should().Be(probe == DirectProbe.Native ? 0 : 1);
        await StopQuietly(worker);
    }

    [Theory]
    [InlineData(DirectProbe.Native)]
    [InlineData(DirectProbe.NativeThenAgent)]
    [InlineData(DirectProbe.NativeThenJvm)]
    public async Task ARouteTheServiceCannotTellDoesNotHoldTheAgentBack(DirectProbe probe)
    {
        var asksJvm = probe == DirectProbe.NativeThenJvm;
        _launcher.OutputFor = psi => psi.ArgumentList.Contains(AgentProbe.ProbeAgentName)
            ? ["INFO: Remote identity confirmed: 5f:a4"]
            : [];
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s =>
        {
            UseDirect(s, probe);
            s.Jvm.Arguments = ["-Djava.net.useSystemProxies=true"];
        });
        worker.MachineProxy = () => null;
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == (asksJvm ? 2 : 1));

        logger.Messages.Should().Contain(m => m.Contains(asksJvm ? "Checking again with the agent's Java" : "was not checked",
            StringComparison.Ordinal));
        _launcher.LastStartInfo!.ArgumentList.Should().NotContain(AgentProbe.ProbeAgentName);
        await StopQuietly(worker);
    }

    [Fact]
    public async Task TheJvmProbeGetsNonAsciiCredentialsInTheAgentsCharset()
    {
        var own = Path.Join(_dataDir, "own.args");
        await File.WriteAllLinesAsync(own, ["-proxyCredentials", "u:caf\u00e9"], System.Text.Encoding.Latin1, TestContext.Current.CancellationToken);
        byte[]? given = null;
        _launcher.OutputFor = psi =>
        {
            if (!psi.ArgumentList.Contains(AgentProbe.ProbeAgentName))
            {
                return [];
            }

            given = File.ReadAllBytes(Path.Join(_dataDir, AgentSecretFile.ProbeCredentialsFileName));
            return ["INFO: Remote identity confirmed: 5f:a4"];
        };
        var worker = CreateWorker(maxRetries: 0, configure: s =>
        {
            UseDirect(s, DirectProbe.Jvm);
            s.Jvm.Encoding = "ISO-8859-1";
            s.Remoting.Arguments = ["@" + own];
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 2);

        given.Should().Equal(System.Text.Encoding.Latin1.GetBytes("-proxyCredentials\nu:caf\u00e9"));
        await StopQuietly(worker);
    }

    [Fact]
    public async Task TheJvmProbeRunsBeforeTheAgent()
    {
        var probe = ExitedProcess(); // shows nothing: a warning, and the agent starts
        _launcher.Enqueue(probe, new FakeAgentProcess());
        var worker = CreateWorker(maxRetries: 0, configure: s => UseDirect(s, DirectProbe.Jvm));
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 2);

        probe.WasDisposed.Should().BeTrue();
        _launcher.LastStartInfo!.ArgumentList.Should().NotContain(AgentProbe.ProbeAgentName);
        await _connectivity.DidNotReceive().Check("agents.corp", 50000, Arg.Any<int>(), Arg.Any<CancellationToken>());
        await StopQuietly(worker);
    }

    [Fact]
    public void TheDirectProbeIsNativeThenJvmByDefault() =>
        new InboundSettings().DirectProbe.Should().Be(DirectProbe.NativeThenJvm);

    [Fact]
    public async Task NativeThenJvmStartsTheAgentAtOnceWhenTheNativeCheckPasses()
    {
        var worker = CreateWorker(maxRetries: 0, configure: s => UseDirect(s, DirectProbe.NativeThenJvm));
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        _launcher.LastStartInfo!.ArgumentList.Should().NotContain(AgentProbe.ProbeAgentName);
        await StopQuietly(worker);
    }

    [Fact]
    public async Task NativeThenJvmAsksTheAgentsJavaWhenTheNativeCheckFails()
    {
        _connectivity.Check("agents.corp", 50000, Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromException(new InvalidOperationException("endpoint down")));
        _launcher.Enqueue(ExitedProcess(), new FakeAgentProcess()); // the probe shows nothing: a warning
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s => UseDirect(s, DirectProbe.NativeThenJvm));
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 2);

        logger.Messages.Should().Contain(m => m.Contains("endpoint down. Checking again with the agent's Java", StringComparison.Ordinal));
        logger.Messages.Should().Contain(m => m.Contains("gave no result", StringComparison.Ordinal));
        _launcher.LastStartInfo!.ArgumentList.Should().NotContain(AgentProbe.ProbeAgentName);
        await StopQuietly(worker);
    }

    [Fact]
    public async Task NativeThenJvmStartsTheAgentWhenItsJavaConnects()
    {
        _connectivity.Check("agents.corp", 50000, Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromException(new InvalidOperationException("endpoint down")));
        _launcher.OutputFor = psi => psi.ArgumentList.Contains(AgentProbe.ProbeAgentName)
            ? ["INFO: Remote identity confirmed: 5f:a4"]
            : [];
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s => UseDirect(s, DirectProbe.NativeThenJvm));
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 2);

        logger.Messages.Should().NotContain(m => m.Contains("gave no result", StringComparison.Ordinal));
        _launcher.LastStartInfo!.ArgumentList.Should().NotContain(AgentProbe.ProbeAgentName);
        await StopQuietly(worker);
    }

    [Fact]
    public async Task TheJvmProbeGetsProxyCredentialsThatAreOnlyInAnArgumentFile()
    {
        var own = Path.Join(_dataDir, "own.args");
        await File.WriteAllLinesAsync(own, ["-name", "node", "-proxyCredentials", "u:PLANTED"], TestContext.Current.CancellationToken);
        var probeFile = Path.Join(_dataDir, AgentSecretFile.ProbeCredentialsFileName);
        string[]? given = null;
        ProcessStartInfo? probe = null;
        _launcher.OutputFor = psi =>
        {
            if (!psi.ArgumentList.Contains(AgentProbe.ProbeAgentName))
            {
                return [];
            }

            probe = psi;
            given = File.ReadAllLines(probeFile);
            return ["INFO: Remote identity confirmed: 5f:a4"];
        };
        var worker = CreateWorker(maxRetries: 0, configure: s =>
        {
            UseDirect(s, DirectProbe.Jvm);
            s.Remoting.Arguments = ["@" + own];
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 2);

        given.Should().Equal("-proxyCredentials", "u:PLANTED");
        probe!.ArgumentList.Should().Contain("@" + probeFile).And.NotContain(a => a.Contains("PLANTED", StringComparison.Ordinal));
        File.Exists(probeFile).Should().BeFalse("it is needed only while the check runs");
        _launcher.LastStartInfo!.ArgumentList.Should().Contain("@" + own);
        await StopQuietly(worker);
    }

    [Fact]
    public async Task NativeThenJvmHoldsTheAgentBackWhenTheAgentsJavaCannotConnectEither()
    {
        _connectivity.Check("agents.corp", 50000, Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromException(new InvalidOperationException("endpoint down")));
        _launcher.OutputFor = psi => psi.ArgumentList.Contains(AgentProbe.ProbeAgentName)
            ? ["java.io.IOException: Failed to connect to agents.corp:50000", "Caused by: java.net.ConnectException: refused"]
            : [];
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s => UseDirect(s, DirectProbe.NativeThenJvm));
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => logger.Messages.Count(m => m.Contains("Jenkins unreachable", StringComparison.Ordinal)) >= 2);

        logger.Messages.Should().NotContain(m => m.Contains("Agent started", StringComparison.OrdinalIgnoreCase));
        _launcher.LastStartInfo!.ArgumentList.Should().Contain(AgentProbe.ProbeAgentName);
        await StopQuietly(worker);
    }

    [Fact]
    public async Task TheAgentsEndpointIsProbedWhileTheControllerProbeIsStillRunning()
    {
        // The controller's probe answers only once the endpoint's has started: run one after the other, the
        // endpoint would never be probed and the agent never started.
        var endpointProbed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _connectivity.Check("jenkins", 8443, Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns(call => endpointProbed.Task.WaitAsync(call.Arg<CancellationToken>()));
        _connectivity.Check("agents.corp", 50000, Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns(_ =>
            {
                endpointProbed.TrySetResult();
                return Task.CompletedTask;
            });
        _launcher.Enqueue(new FakeAgentProcess());
        var worker = CreateWorker(maxRetries: 0, configure: s =>
        {
            s.Inbound.Direct = "agents.corp:50000";
            s.Inbound.InstanceIdentity = AgentConnectionOptionsTests.RsaIdentity();
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        await StopQuietly(worker);
    }

    [Fact]
    public async Task WhenBothProbesFailTheControllersFailureIsReported()
    {
        // The endpoint fails first in time; the controller's failure is still the one named.
        _connectivity.Check("jenkins", 8443, Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns(async _ =>
            {
                await Task.Delay(50);
                throw new InvalidOperationException("controller probe failed");
            });
        _connectivity.Check("agents.corp", 50000, Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromException(new InvalidOperationException("endpoint probe failed")));
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s =>
        {
            s.Inbound.Direct = "agents.corp:50000";
            s.Inbound.InstanceIdentity = AgentConnectionOptionsTests.RsaIdentity();
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => logger.Messages.Any(m => m.Contains("Jenkins unreachable", StringComparison.Ordinal)));

        logger.Messages.First(m => m.Contains("Jenkins unreachable", StringComparison.Ordinal))
            .Should().Contain("controller probe failed");
        _launcher.StartCount.Should().Be(0);

        await StopQuietly(worker);
    }

    [Theory]
    [InlineData("agent.log", "service's own log")]
    [InlineData("agent_002.clef", "service's own log")]
    [InlineData("agent/logs/remoting.log", "agent.jar cache folder")]
    [InlineData("heapdumps/remoting.log", "heap-dump folder")]
    [InlineData("service/remoting.log", "service's own folder")]
    [InlineData("work/remoting/jarCache/remoting.log", "remoting's jar cache")]
    public async Task ARemotingLogAmongFilesTheServiceManagesIsRefused(string log, string named)
    {
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s => s.Remoting.LogFile = log);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _lifetime.ReceivedCalls().Any(c => c.GetMethodInfo().Name == nameof(IHostApplicationLifetime.StopApplication)));

        _launcher.StartCount.Should().Be(0);
        logger.Exceptions.Should().Contain(e =>
            e.Message.Contains(ConfigKeys.Remoting.LogFilePath, StringComparison.Ordinal)
            && e.Message.Contains(named, StringComparison.Ordinal));
        Directory.Exists(Path.Combine(_dataDir, "agent", "logs")).Should().BeFalse("the folder is refused before it is created");

        await StopQuietly(worker);
    }

    [Fact]
    public async Task DebugModeNeverOverwritesARemotingLogAtTheGeneratedConfigPath()
    {
        var path = Path.Combine(_dataDir, RemotingLog.DebugConfigFileName);
        File.WriteAllText(path, "previous run's log");
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s =>
        {
            s.Logging.Level = ServiceLogLevel.Debug;
            s.Remoting.LogFile = RemotingLog.DebugConfigFileName;
        });

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _lifetime.ReceivedCalls().Any(c => c.GetMethodInfo().Name == nameof(IHostApplicationLifetime.StopApplication)));

        _launcher.StartCount.Should().Be(0);
        File.ReadAllText(path).Should().Be("previous run's log");
        logger.Exceptions.Should().Contain(e => e.Message.Contains(ConfigKeys.Remoting.LogFilePath, StringComparison.Ordinal));

        await StopQuietly(worker);
    }

    [Fact]
    public async Task DebugModeCreatesItsLoggingConfigAfreshRatherThanWritingIntoAPlantedOne()
    {
        // A file someone else left at the name keeps their ownership and DACL when written in place, and they could
        // then point a java.util.logging FileHandler anywhere the service account can write.
        var path = Path.Combine(_dataDir, RemotingLog.DebugConfigFileName);
        File.WriteAllText(path, "handlers=java.util.logging.FileHandler\n");
        var worker = CreateWorker(maxRetries: 0, configure: s => s.Logging.Level = ServiceLogLevel.Debug);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        File.ReadAllText(path).Should().Be(RemotingLog.DebugConfig);
        _launcher.LastStartInfo!.ArgumentList.Should().ContainInOrder(RemotingLog.LoggingConfigOption, path);
        if (!OperatingSystem.IsWindows())
        {
            File.GetUnixFileMode(path).Should().Be(UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        await StopQuietly(worker);
    }

    [Theory]
    [InlineData(ServiceLogLevel.Verbose, 1)]
    [InlineData(ServiceLogLevel.Debug, 0)]
    public async Task OnlyVerboseMakesTheJavaReportOncePerRun(ServiceLogLevel level, int reports)
    {
        // At Verbose the report is the first launch; whichever processes are agents, each dies at once.
        _launcher.Enqueue(ExitedProcess(), ExitedProcess(), ExitedProcess());
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s => s.Logging.Level = level);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 4);
        await StopQuietly(worker);

        // The exited stand-in for the report has exit code 1.
        logger.Messages.Count(m => m.StartsWith("The Java report could not be made", StringComparison.Ordinal))
            .Should().Be(reports);
    }

    [Fact]
    public async Task TheAgentStartsOnlyAfterTheJavaReportIsOver()
    {
        var report = new FakeAgentProcess();
        _launcher.Enqueue(report);
        var worker = CreateWorker(maxRetries: 0, configure: s => s.Logging.Level = ServiceLogLevel.Verbose);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);
        await Task.Delay(100, TestContext.Current.CancellationToken);
        _launcher.StartCount.Should().Be(1);
        _launcher.LastStartInfo!.ArgumentList.Should().EndWith("-version");

        report.SignalExit(0);
        await WaitUntil(() => _launcher.StartCount == 2);
        _launcher.LastStartInfo!.ArgumentList.Should().Contain("-jar");

        await StopQuietly(worker);
    }

    [Fact]
    public async Task AStopDuringTheJavaReportKillsItAndStartsNoAgent()
    {
        var report = new FakeAgentProcess();
        _launcher.Enqueue(report);
        var worker = CreateWorker(maxRetries: 0, configure: s => s.Logging.Level = ServiceLogLevel.Verbose);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);
        await StopQuietly(worker);

        report.WasKilled.Should().BeTrue();
        _launcher.StartCount.Should().Be(1);
    }

    [Fact]
    public async Task DebugModeReplacesALinkAtTheGeneratedConfigPathWithoutWritingThroughIt()
    {
        var target = Path.Combine(_dataDir, "elsewhere.properties");
        File.WriteAllText(target, "untouched");
        var path = Path.Combine(_dataDir, RemotingLog.DebugConfigFileName);
        try
        {
            File.CreateSymbolicLink(path, target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // Windows needs Developer Mode or the privilege to create a symbolic link
        }

        var worker = CreateWorker(maxRetries: 0, configure: s => s.Logging.Level = ServiceLogLevel.Debug);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        File.ReadAllText(target).Should().Be("untouched");
        new FileInfo(path).LinkTarget.Should().BeNull();
        File.ReadAllText(path).Should().Be(RemotingLog.DebugConfig);

        await StopQuietly(worker);
    }

    [Fact]
    public async Task ALoggingConfigAnotherUserOwnsStopsTheServiceBeforeTheAgentStarts()
    {
        // A java.util.logging configuration picks the handlers and the files they write, as the service account.
        var path = Path.Combine(_dataDir, "logging.properties");
        File.WriteAllText(path, ".level=INFO\n");
        if (!ForeignOwner.TryGiveToUsers(path))
        {
            return; // handing ownership to another principal needs elevation
        }

        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s => s.Remoting.LoggingConfig = "logging.properties");

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _lifetime.ReceivedCalls().Any(c => c.GetMethodInfo().Name == nameof(IHostApplicationLifetime.StopApplication)));

        _launcher.StartCount.Should().Be(0);
        _exitStatus.Failed.Should().BeTrue("a non-transient failure stops the service with a failure exit code");
        logger.Exceptions.Should().Contain(e =>
            e.Message.Contains(ConfigKeys.Remoting.LoggingConfigPath, StringComparison.Ordinal)
            && e.Message.Contains("not owned by", StringComparison.Ordinal));

        await StopQuietly(worker);
    }

    [Fact]
    public async Task ALoggingConfigTheServiceIdentityOwnsIsAccepted()
    {
        // The refusal side is the test above (it needs an elevated run to hand the file to another owner); this
        // pins that the operator's own file is not caught by ServiceFolderAcl.UntrustedOwnerProblem.
        File.WriteAllText(Path.Combine(_dataDir, "logging.properties"), ".level=INFO\n");
        var worker = CreateWorker(maxRetries: 0, configure: s => s.Remoting.LoggingConfig = "logging.properties");
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        _launcher.LastStartInfo!.ArgumentList.Should()
            .ContainInOrder(RemotingLog.LoggingConfigOption, Path.Combine(_dataDir, "logging.properties"));

        await StopQuietly(worker);
    }

    [Theory]
    [InlineData("caf\u00e9.pem", "Off", false)]
    [InlineData("caf\u00e9.pem", "UTF-8", true)]
    [InlineData("ca.pem", "Off", true)]
    public async Task ACaCertificatePathGoesThroughTheArgumentFileCharsetCheck(string name, string encoding, bool starts)
    {
        File.WriteAllText(Path.Combine(_javaDir, "release"), "JAVA_VERSION=\"17.0.9\"\n");
        TestCertificates.WritePem(Path.Combine(_dataDir, name));
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, configure: s =>
        {
            s.CaCertificate = name;
            s.Jvm.Encoding = encoding;
        });
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        if (starts)
        {
            await WaitUntil(() => _launcher.StartCount == 1);
        }
        else
        {
            await WaitUntil(() => _lifetime.ReceivedCalls().Any(c => c.GetMethodInfo().Name == nameof(IHostApplicationLifetime.StopApplication)));
            _launcher.StartCount.Should().Be(0);
            logger.Exceptions.Should().Contain(e => e.Message.Contains(ConfigKeys.CaCertificate, StringComparison.Ordinal));
        }

        await StopQuietly(worker);
    }

    /// <summary>C9: Program already read and validated the file for the jar download; the worker must not read it again.</summary>
    [Fact]
    public async Task ACaCertificateAlreadyLoadedAtHostBuildIsNotReadAgain()
    {
        File.WriteAllText(Path.Combine(_javaDir, "release"), "JAVA_VERSION=\"17.0.9\"\n");
        var path = Path.Combine(_dataDir, "ca.pem"); // deliberately never written: a second Load would throw
        using var certificate = TestCertificates.SelfSigned("Preloaded CA");
        var worker = CreateWorker(maxRetries: 0, configure: s => s.CaCertificate = "ca.pem",
            preloadedCaCertificate: new LoadedCaCertificate(path, certificate, ExtraCertificates: false));
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        await StopQuietly(worker);
    }

    /// <summary>C3: the old temp tree is moved aside before the agent starts and deleted once it is running.</summary>
    [Fact]
    public async Task TheOldTempTreeIsDeletedInTheBackgroundAfterTheAgentStarts()
    {
        var temp = Path.Combine(_dataDir, "temp");
        Directory.CreateDirectory(Path.Combine(temp, "left-by-an-earlier-run"));
        File.WriteAllText(Path.Combine(temp, "left-by-an-earlier-run", "big.tmp"), "x");
        var worker = CreateWorker(maxRetries: 0, configure: s => s.Folders.Temp = "temp");
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);
        await WaitUntil(() => Directory.GetDirectories(_dataDir, "temp.old-*").Length == 0);

        Directory.GetFileSystemEntries(temp).Should().BeEmpty();

        await StopQuietly(worker);
    }

    [Fact]
    public async Task ATempFolderSharedWithTheWorkDirectoryIsNeverEmptied()
    {
        var work = Path.Combine(_dataDir, DataPaths.WorkFolderName);
        Directory.CreateDirectory(work);
        File.WriteAllText(Path.Combine(work, "workspace.txt"), "x");
        var worker = CreateWorker(maxRetries: 0, configure: s => s.Folders.Temp = DataPaths.WorkFolderName);
        worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);

        File.Exists(Path.Combine(work, "workspace.txt")).Should().BeTrue();

        await StopQuietly(worker);
    }

    private static bool HasPair(List<string> args, string option, string value)
    {
        var at = args.IndexOf(option);
        return at >= 0 && at + 1 < args.Count && args[at + 1] == value;
    }

    [Fact]
    public async Task AnIdleAgentIsRestartedOntoANewJarWithoutCountingACrash()
    {
        var idle = new AgentTreeActivity(ProcessesStarted: 2, BuildProcessesRunning: 0);
        var first = new FakeAgentProcess { Activity = idle };
        var second = new FakeAgentProcess { Activity = idle };
        _launcher.Enqueue(first, second);
        _downloader.IsUpdateAvailable(Arg.Any<Uri>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);

        var start = new DateTimeOffset(2026, 12, 14, 8, 0, 0, TimeSpan.Zero);
        long minutes = 0;
        var worker = CreateWorker(maxRetries: 1);
        worker.NowForJarUpdate = () => start.AddMinutes(Interlocked.Read(ref minutes));
        worker.UseFastTimingForTests(stabilityMs: 20, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);
        await WaitUntil(() => first.SampleCount >= 2); // the tree has been seen idle at minute 0

        Interlocked.Exchange(ref minutes, 31);
        await WaitUntil(() => _launcher.StartCount == 2);

        first.GracefulExitRequests.Should().Be(1, "the agent is stopped as a service stop would, not killed outright");
        first.WasDisposed.Should().BeTrue();
        await _downloader.Received(2).Download(Arg.Any<Uri>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
        _lifetime.DidNotReceive().StopApplication();

        await StopQuietly(worker);
        _exitStatus.Failed.Should().BeFalse();
    }

    [Fact]
    public async Task AnAgentThatSurvivesTheJarUpdateStopIsNotRelaunchedBeside()
    {
        var stuck = new FakeAgentProcess
        {
            Activity = new AgentTreeActivity(ProcessesStarted: 2, BuildProcessesRunning: 0),
            OnGracefulExit = GracefulExit.Ignores,
            Unkillable = true,
        };
        var stuckId = stuck.Id; // the fake, like Process, has no Id once disposed
        _launcher.Enqueue(stuck, new FakeAgentProcess());
        _downloader.IsUpdateAvailable(Arg.Any<Uri>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);

        var start = new DateTimeOffset(2026, 12, 14, 8, 0, 0, TimeSpan.Zero);
        long minutes = 0;
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(maxRetries: 0, logger: logger, stopTimeoutSeconds: 1);
        worker.NowForJarUpdate = () => start.AddMinutes(Interlocked.Read(ref minutes));
        worker.KillConfirmWait = TimeSpan.FromMilliseconds(50);
        worker.UseFastTimingForTests(stabilityMs: 20, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => stuck.SampleCount >= 2);
        Interlocked.Exchange(ref minutes, 31);
        await WaitUntil(() => _lifetime.ReceivedCalls().Any());

        _launcher.StartCount.Should().Be(1, "a second agent must not start while the first may still run");
        stuck.KillAllCount.Should().BeGreaterThan(0);
        _exitStatus.Failed.Should().BeTrue("SCM recovery restarts the service, whose start-up guard tries again");
        logger.Messages.Should().Contain(m => m.Contains($"The agent (PID {stuckId}) did not exit"),
            "the operator is told which process to end, though the agent was disposed by then");

        await StopQuietly(worker);
    }

    [Theory]
    [InlineData(true, false, false)]  // a build process is running
    [InlineData(false, true, false)]  // JarUpdate:Enabled off
    [InlineData(false, false, true)]  // plain http controller (JENKINS-39237)
    public async Task ABusyAgentOrADisabledUpdateIsLeftRunning(bool busy, bool disabled, bool http)
    {
        var first = new FakeAgentProcess
        {
            Activity = new AgentTreeActivity(ProcessesStarted: 3, BuildProcessesRunning: busy ? 1 : 0),
        };
        _launcher.Enqueue(first);
        _downloader.IsUpdateAvailable(Arg.Any<Uri>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);

        var start = new DateTimeOffset(2026, 12, 14, 8, 0, 0, TimeSpan.Zero);
        long minutes = 0;
        var worker = CreateWorker(maxRetries: 0, configure: s =>
        {
            s.JarUpdate.Enabled = !disabled;
            if (http)
            {
                s.Url = "http://jenkins:8080";
            }
        });
        worker.NowForJarUpdate = () => start.AddMinutes(Interlocked.Read(ref minutes));
        worker.UseFastTimingForTests(stabilityMs: 20, backoffBaseSec: 0, backoffMaxSec: 0);

        await worker.StartAsync(CancellationToken.None);
        await WaitUntil(() => _launcher.StartCount == 1);
        if (!disabled && !http)
        {
            await WaitUntil(() => first.SampleCount >= 2);
        }

        var seen = first.SampleCount;
        Interlocked.Exchange(ref minutes, 120);
        if (!disabled && !http)
        {
            await WaitUntil(() => first.SampleCount >= seen + 2); // judged busy at minute 120, more than once
        }
        else
        {
            await Task.Delay(200, TestContext.Current.CancellationToken); // nothing to wait for: proving a negative
        }

        _launcher.StartCount.Should().Be(1);
        first.GracefulExitRequests.Should().Be(0);
        if (disabled || http)
        {
            await _downloader.DidNotReceive().IsUpdateAvailable(Arg.Any<Uri>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
        }

        await StopQuietly(worker);
    }

    private const string PkixFailure =
        "SEVERE: javax.net.ssl.SSLHandshakeException: PKIX path building failed: " +
        "sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target";

    [Fact]
    public async Task AutoTrustStoreFallsBackToTheAccountStoreWhenTheMachineStoreFailsTrust()
    {
        var jdk = NewJdk("21.0.9");
        try
        {
            var first = new FakeAgentProcess();
            var second = new FakeAgentProcess();
            var third = new FakeAgentProcess();
            _launcher.Enqueue(first, second, third);
            var logger = new CapturingLogger<JenkinsAgentWorker>();

            // MaxRetries 1: the fallback relaunch is not a crash, so the next real crash still restarts the agent.
            var worker = CreateWorker(maxRetries: 1, logger: logger, configure: s => s.Jvm.Path = jdk.Bin);
            worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

            await worker.StartAsync(CancellationToken.None);
            await WaitUntil(() => _launcher.StartCount == 1);
            TrustStoreType(_launcher.LastStartInfo!).Should().Be(TrustStoreSettings.MachineRoot,
                "Java 21.0.9 reads the machine store, so Windows-ROOT-Auto tries it first");

            worker.ParseAgentOutput(PkixFailure);
            first.SignalExit(exitCode: 1);
            await WaitUntil(() => _launcher.StartCount == 2);
            TrustStoreType(_launcher.LastStartInfo!).Should().Be(TrustStoreSettings.UserRoot);
            _launcher.LastStartInfo!.ArgumentList.Should().Contain(AgentRemotingOptions.WebSocketOption,
                "a trust failure is not a transport failure: Auto stays on WebSocket");
            logger.Messages.Should().ContainSingle(m => m.Contains("was not trusted with " + TrustStoreSettings.MachineRoot));

            // Sticky: a second trust failure keeps the account's store, and counts as the first crash.
            worker.ParseAgentOutput(PkixFailure);
            second.SignalExit(exitCode: 1);
            await WaitUntil(() => _launcher.StartCount == 3);
            TrustStoreType(_launcher.LastStartInfo!).Should().Be(TrustStoreSettings.UserRoot);
            _lifetime.DidNotReceive().StopApplication();

            await StopQuietly(worker);
        }
        finally
        {
            TryDeleteDir(jdk.Home);
        }
    }

    [Fact]
    public async Task AutoTrustStoreDoesNotFallBackOnACrashWithoutATrustFailure()
    {
        var jdk = NewJdk("21.0.9");
        try
        {
            var first = new FakeAgentProcess();
            var second = new FakeAgentProcess();
            _launcher.Enqueue(first, second);

            var worker = CreateWorker(maxRetries: 0, configure: s => s.Jvm.Path = jdk.Bin);
            worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

            await worker.StartAsync(CancellationToken.None);
            await WaitUntil(() => _launcher.StartCount == 1);
            worker.ParseAgentOutput("SEVERE: java.net.ConnectException: Connection refused");
            first.SignalExit(exitCode: 1);
            await WaitUntil(() => _launcher.StartCount == 2);
            TrustStoreType(_launcher.LastStartInfo!).Should().Be(TrustStoreSettings.MachineRoot);

            await StopQuietly(worker);
        }
        finally
        {
            TryDeleteDir(jdk.Home);
        }
    }

    [Fact]
    public async Task AutoTrustStoreRestartsAFixedTransportAgentThatRetriesAnUntrustedHandshake()
    {
        var jdk = NewJdk("17.0.17");
        try
        {
            var first = new FakeAgentProcess();
            var second = new FakeAgentProcess();
            _launcher.Enqueue(first, second);

            var worker = CreateWorker(maxRetries: 0, method: ConnectionMethod.WebSocket, configure: s => s.Jvm.Path = jdk.Bin);
            // The relaunch happens at the stability check, so the window must elapse; long enough that a slow runner
            // still parses the failure line before it does.
            worker.UseFastTimingForTests(stabilityMs: 1_000, backoffBaseSec: 0, backoffMaxSec: 0);

            await worker.StartAsync(CancellationToken.None);
            await WaitUntil(() => _launcher.StartCount == 1);
            TrustStoreType(_launcher.LastStartInfo!).Should().Be(TrustStoreSettings.MachineRoot);

            // A fixed transport has no -noReconnect: the agent keeps retrying and never exits on its own.
            worker.ParseAgentOutput(PkixFailure);
            await WaitUntil(() => _launcher.StartCount == 2);
            first.WasKilled.Should().BeTrue();
            TrustStoreType(_launcher.LastStartInfo!).Should().Be(TrustStoreSettings.UserRoot);

            await StopQuietly(worker);
        }
        finally
        {
            TryDeleteDir(jdk.Home);
        }
    }

    [Fact]
    public async Task AutoTrustStoreDoesNotFallBackWhenJvmArgumentsSetTheTrustStore()
    {
        var jdk = NewJdk("21.0.9");
        try
        {
            var first = new FakeAgentProcess();
            var second = new FakeAgentProcess();
            _launcher.Enqueue(first, second);
            var logger = new CapturingLogger<JenkinsAgentWorker>();

            var worker = CreateWorker(maxRetries: 1, jvmArgs: "-D" + AgentProxyJvmOptions.TrustStoreTypeName + "=Windows-MY",
                logger: logger, configure: s => s.Jvm.Path = jdk.Bin);
            worker.UseFastTimingForTests(stabilityMs: 10_000, backoffBaseSec: 0, backoffMaxSec: 0);

            await worker.StartAsync(CancellationToken.None);
            await WaitUntil(() => _launcher.StartCount == 1);
            worker.ParseAgentOutput(PkixFailure);
            first.SignalExit(exitCode: 1);
            await WaitUntil(() => _launcher.StartCount == 2);

            TrustStoreType(_launcher.LastStartInfo!).Should().Be("Windows-MY", "Jvm:Arguments wins over the derived flags");
            logger.Messages.Should().NotContain(m => m.Contains("was not trusted with " + TrustStoreSettings.MachineRoot),
                "the failure was not the machine store's");

            await StopQuietly(worker);
        }
        finally
        {
            TryDeleteDir(jdk.Home);
        }
    }

    // A JDK layout whose release file names `version`: home\bin\java.exe, home\release.
    private static (string Home, string Bin) NewJdk(string version)
    {
        var home = NewTempDir("JAS_Sup_Jdk_");
        var bin = Directory.CreateDirectory(Path.Combine(home, "bin")).FullName;
        File.WriteAllText(Path.Combine(bin, "java.exe"), "stub");
        File.WriteAllText(Path.Combine(home, "release"), $"JAVA_VERSION=\"{version}\"\n");
        return (home, bin);
    }

    private static string? TrustStoreType(ProcessStartInfo psi) =>
        psi.ArgumentList.FirstOrDefault(a => a.StartsWith("-D" + AgentProxyJvmOptions.TrustStoreTypeName + "=", StringComparison.Ordinal))
            ?.Split('=', 2)[1];

    private JenkinsAgentWorker CreateWorker(int maxRetries, ConnectionMethod method = ConnectionMethod.Auto,
        string jvmArgs = "", string customArgs = "", ILogger<JenkinsAgentWorker>? logger = null,
        int stopTimeoutSeconds = ServiceLifecycle.DefaultStopTimeoutSeconds, Action<ServiceSettings>? configure = null,
        LoadedCaCertificate? preloadedCaCertificate = null)
    {
        var settings = new ServiceSettings
        {
            Url = "https://jenkins:8443", Inbound = { Method = method, SecretViaFile = false },
            Secret = "cipher",
            Jvm = { Path = _javaDir, Arguments = [.. AgentArgumentParser.Parse(jvmArgs)] }, Folders = { Data = _dataDir },
            Remoting = { Arguments = [.. AgentArgumentParser.Parse(customArgs)] },
            Environment = { Sanitize = false },
            Recovery = new() { MaxRetries = maxRetries },
            Service = new() { StopTimeout = Duration.FromSeconds(stopTimeoutSeconds) }
        };
        configure?.Invoke(settings);

        return new JenkinsAgentWorker(
            logger ?? Substitute.For<ILogger<JenkinsAgentWorker>>(),
            Options.Create(settings),
            _downloader,
            _connectivity,
            _secretResolver,
            _launcher,
            _lifetime,
            _exitStatus,
            preloadedCaCertificate);
    }

    private static FakeAgentProcess ExitedProcess()
    {
        var p = new FakeAgentProcess();
        p.SignalExit(exitCode: 1);
        return p;
    }

    private static async Task StopQuietly(JenkinsAgentWorker worker)
    {
        try
        {
            await worker.StopAsync(CancellationToken.None);
        }
        catch (OperationCanceledException)
        {
            // Expected when the loop is torn down mid-wait.
        }
    }

    private static async Task WaitUntil(Func<bool> condition)
    {
        var sw = Stopwatch.StartNew();
        while (!condition())
        {
            if (sw.ElapsedMilliseconds > WaitTimeoutMs)
            {
                throw new TimeoutException("Condition not met within the timeout.");
            }

            await Task.Delay(10);
        }
    }

    private static string NewTempDir(string prefix)
    {
        var dir = Path.Combine(Path.GetTempPath(), prefix + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void TryDeleteDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch (IOException)
        {
            // Best-effort cleanup.
        }
    }
}
