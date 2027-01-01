// Copyright (c) 2024 All rights reserved

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;

namespace JenkinsAsService.Tests;

/// <summary>
/// A controllable in-memory <see cref="IAgentProcess"/> so the supervision loop can be driven through
/// crash / stabilise / restart cycles without spawning a real java.exe. Call <see cref="SignalExit"/> to
/// make the "process" die.
/// </summary>
internal sealed class FakeAgentProcess : IAgentProcess
{
    private readonly TaskCompletionSource _exit = new(TaskCreationOptions.RunContinuationsAsynchronously);

    private readonly int _id = Random.Shared.Next(1000, 9999);

    /// <summary>Sets the PID instead of a random one.</summary>
    public int FixedId { init => _id = value; }

    // As System.Diagnostics.Process: a disposed one has no process associated, so reading its Id throws.
    public int Id => WasDisposed
        ? throw new InvalidOperationException("No process is associated with this object.")
        : _id;

    public bool HasExited { get; private set; }
    private int _exitCode;

    /// <summary>Runs as the exit code is read, before it is returned, so a test can act inside that window.</summary>
    public Action? OnExitCodeRead { get; set; }

    /// <summary>Like <see cref="Process.ExitCode"/>, throws once disposed.</summary>
    public int ExitCode
    {
        get
        {
            OnExitCodeRead?.Invoke();
            ObjectDisposedException.ThrowIf(WasDisposed, this);
            return _exitCode;
        }
    }

    public Task Exited => _exit.Task;
    public string? JobLimitError { get; init; }
    public long? PeakJobMemoryUsed { get; init; }
    public bool WasKilled => KillCount > 0;
    public bool WasDisposed => DisposeCount > 0;

    /// <summary>
    /// Kill/dispose call counts. StopAsync and the supervision loop both call the worker's KillAgent; if that
    /// does not take the agent atomically, both threads can drive the same instance through Kill/Dispose twice.
    /// </summary>
    public int KillCount;
    public int DisposeCount;

    /// <summary>Simulates the process exiting on its own with the given code.</summary>
    public void SignalExit(int exitCode = 1)
    {
        _exitCode = exitCode;
        HasExited = true;
        _exit.TrySetResult();
    }

    /// <summary>A kill is requested but the process stays (access denied, a wedged process).</summary>
    public bool Unkillable { get; init; }

    public void Kill()
    {
        Interlocked.Increment(ref KillCount);
        if (Unkillable)
        {
            return;
        }

        HasExited = true;
        _exit.TrySetResult();
    }

    /// <summary>How the fake answers a stop signal. The default exits with code 0, as java.exe does on CTRL+C.</summary>
    public GracefulExit OnGracefulExit { get; init; } = GracefulExit.Exits;

    /// <summary>What <see cref="RunningProcesses"/> reports while the fake has not exited.</summary>
    public IReadOnlyList<string> Survivors { get; init; } = ["java (1)", "cmd (2)"];

    public int GracefulExitRequests;
    public int KillAllCount;

    public bool RequestGracefulExit(out string? failure)
    {
        Interlocked.Increment(ref GracefulExitRequests);
        failure = null;
        switch (OnGracefulExit)
        {
            case GracefulExit.CannotSignal:
                failure = "AttachConsole failed: test";
                return false;
            case GracefulExit.Exits:
                SignalExit(0);
                return true;
            default:
                return true;
        }
    }

    /// <summary>Completes when a stop starts waiting for the tree, so a test can act while the wait is open.</summary>
    public TaskCompletionSource WaitEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>When set, the stop wait ends only once this completes (the timeout is ignored), so a test decides
    /// exactly when the wait is over instead of racing a short timeout.</summary>
    public Task? HoldWaitUntil { get; init; }

    public async Task<bool> WaitForTreeExitAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        WaitEntered.TrySetResult();
        if (HoldWaitUntil is { } gate)
        {
            await gate.WaitAsync(cancellationToken);
            return _exit.Task.IsCompleted;
        }

        await Task.WhenAny(_exit.Task, Task.Delay(timeout, cancellationToken));
        cancellationToken.ThrowIfCancellationRequested();
        return _exit.Task.IsCompleted;
    }

    public IReadOnlyList<string> RunningProcesses() => HasExited ? [] : Survivors;

    /// <summary>What <see cref="SampleActivity"/> reports; null (the default) = cannot be seen.</summary>
    public AgentTreeActivity? Activity { get; set; }

    public AgentTreeActivity? SampleActivity()
    {
        Interlocked.Increment(ref _samples);
        return Activity;
    }

    private int _samples;

    /// <summary>How many times the worker sampled the tree; lets a test wait for an observation, not a delay.</summary>
    public int SampleCount => Volatile.Read(ref _samples);

    /// <summary>Counted as a kill too: callers that only care that the agent was killed still see one.</summary>
    public void KillAll()
    {
        Interlocked.Increment(ref KillAllCount);
        Kill();
    }

    /// <summary>Why <see cref="TryLetSurvivorsRun"/> fails; null (the default) = it succeeds.</summary>
    public string? LetSurvivorsRunFailure { get; init; }

    /// <summary>How often survivors were let run before the process was disposed; later it would be too late.</summary>
    public int LetSurvivorsRunCount;

    public bool TryLetSurvivorsRun(out string? failure)
    {
        if (!WasDisposed)
        {
            Interlocked.Increment(ref LetSurvivorsRunCount);
        }

        failure = LetSurvivorsRunFailure;
        return failure is null;
    }

    /// <summary>What the crashed agent left running; null (the default) = nothing.</summary>
    public IAgentSurvivors? LeftBehind { get; init; }

    public IAgentSurvivors? TakeSurvivors() => LeftBehind;

    /// <summary>The ports of the connections it has open; null (the default) = they cannot be listed.</summary>
    public int[]? OpenPorts { get; set; }

    public IReadOnlyCollection<AgentConnection>? Connections() => (HasExited ? [] : OpenPorts)?.Select(port => new AgentConnection(
        new IPEndPoint(IPAddress.Loopback, port), new IPEndPoint(IPAddress.Loopback, 50000))).ToList();

    public void Dispose() => Interlocked.Increment(ref DisposeCount);
}

/// <summary>Scripted <see cref="IAgentSurvivors"/>: a list of processes and what was done to them.</summary>
internal sealed class FakeSurvivors(params SurvivingProcess[] processes) : IAgentSurvivors
{
    private readonly Lock _gate = new();
    private readonly List<SurvivingProcess> _running = [.. processes];

    public string? EndFailure { get; init; }
    public ConcurrentQueue<int> Ended { get; } = new();
    public volatile bool AllEnded;
    public volatile bool Released;
    public volatile bool Disposed;

    /// <summary>The list cannot be read.</summary>
    public volatile bool Unreadable;

    /// <summary>Windows refuses to let go of them.</summary>
    public volatile bool ReleaseRefused;

    public IReadOnlyList<SurvivingProcess>? Processes()
    {
        if (Unreadable)
        {
            return null;
        }

        lock (_gate)
        {
            return [.. _running];
        }
    }

    public void Exit(int id)
    {
        lock (_gate)
        {
            _running.RemoveAll(p => p.Id == id);
        }
    }

    public bool TryEnd(SurvivingProcess process, out string? failure)
    {
        failure = EndFailure;
        if (failure is not null)
        {
            return false;
        }

        Ended.Enqueue(process.Id);
        Exit(process.Id);
        return true;
    }

    public bool EndAll()
    {
        AllEnded = true;
        lock (_gate)
        {
            _running.Clear();
        }

        return true;
    }

    public bool TryRelease() => Released = !ReleaseRefused;

    public void Dispose() => Disposed = true;
}

internal enum GracefulExit
{
    /// <summary>Exits as soon as it is signalled.</summary>
    Exits,

    /// <summary>Accepts the signal and keeps running (a build process that will not stop) until killed.</summary>
    Ignores,

    /// <summary>The signal cannot be delivered.</summary>
    CannotSignal,
}

/// <summary>
/// Records each launched process and hands back caller-supplied <see cref="FakeAgentProcess"/> instances in
/// order, so a test can script "first launch stays up, second crashes fast", etc.
/// </summary>
internal sealed class FakeAgentProcessLauncher : IAgentProcessLauncher
{
    private readonly ConcurrentQueue<FakeAgentProcess> _queued = new();
    public ConcurrentQueue<FakeAgentProcess> Started { get; } = new();
    private int _startCount;
    public int StartCount => Volatile.Read(ref _startCount);

    /// <summary>The <see cref="ProcessStartInfo"/> from the most recent <see cref="Start"/> call, so tests can
    /// assert on the launched command line (e.g. that <c>-noReconnect</c> is or isn't present).</summary>
    public ProcessStartInfo? LastStartInfo { get; private set; }

    /// <summary>Enqueue processes to be returned by successive <see cref="Start"/> calls.</summary>
    public void Enqueue(params FakeAgentProcess[] processes)
    {
        foreach (var p in processes)
        {
            _queued.Enqueue(p);
        }
    }

    /// <summary>The lines a started process writes at once, by its launch; null for none.</summary>
    public Func<ProcessStartInfo, IEnumerable<string>>? OutputFor { get; set; }

    /// <summary>The <see cref="AgentJobLimits"/> from the most recent <see cref="Start"/> call.</summary>
    public AgentJobLimits? LastLimits { get; private set; }

    public IAgentProcess Start(ProcessStartInfo startInfo, Action<string> onOutputLine, AgentJobLimits? limits = null,
        Action<string>? onErrorLine = null)
    {
        // Recorded before the count goes up: tests wait on StartCount from another thread, then read these.
        LastStartInfo = startInfo;
        LastLimits = limits;
        Interlocked.Increment(ref _startCount);
        var process = _queued.TryDequeue(out var next) ? next : new FakeAgentProcess();
        Started.Enqueue(process);
        foreach (var line in OutputFor?.Invoke(startInfo) ?? [])
        {
            onOutputLine(line);
        }

        return process;
    }
}
