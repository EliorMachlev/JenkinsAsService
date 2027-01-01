// Copyright (c) 2024 All rights reserved

using System.ComponentModel;
using System.Diagnostics;

namespace JenkinsAsService;

/// <summary>
/// Starts the Java agent process. Abstracted behind an interface so the watchdog's supervision loop can be
/// driven by a fake process in tests (crash/stabilise/restart cycles) without spawning a real <c>java.exe</c>.
/// </summary>
public interface IAgentProcessLauncher
{
    /// <summary>Starts the process described by <paramref name="startInfo"/>, forwarding every stdout line to
    /// <paramref name="onOutputLine"/> and every stderr line to <paramref name="onErrorLine"/> (to
    /// <paramref name="onOutputLine"/> as well when null), under <paramref name="limits"/> (none when null). The
    /// returned handle signals exit via <see cref="IAgentProcess.Exited"/>.</summary>
    IAgentProcess Start(ProcessStartInfo startInfo, Action<string> onOutputLine, AgentJobLimits? limits = null,
        Action<string>? onErrorLine = null);
}

/// <summary>A running agent process the watchdog can observe and kill.</summary>
public interface IAgentProcess : IDisposable
{
    int Id { get; }
    bool HasExited { get; }
    int ExitCode { get; }

    /// <summary>
    /// Completes when the process exits (from natural death or <see cref="Kill"/>) and its remaining output has been
    /// delivered, waiting at most <see cref="AgentProcessLauncher.OutputDrainTimeout"/> for the latter.
    /// </summary>
    Task Exited { get; }

    /// <summary>Why a requested resource limit (<see cref="AgentJobLimits"/>) is not in force, or null when all are.</summary>
    string? JobLimitError => null;

    /// <summary>The most memory the agent's tree ever had committed, in bytes; null when unknown.</summary>
    long? PeakJobMemoryUsed => null;

    /// <summary>Kills the whole process tree. Never throws — an already-exited or unkillable process is logged upstream.</summary>
    void Kill();

    /// <summary>
    /// Asks the agent to exit on its own (CTRL+C, which the JVM treats as SIGINT). Returns at once; false with
    /// <paramref name="failure"/> set when the request could not be delivered. Never throws.
    /// </summary>
    bool RequestGracefulExit(out string? failure);

    /// <summary>
    /// Waits until the agent and every process it started have exited. True when they have; false when
    /// <paramref name="timeout"/> elapsed first. Throws <see cref="OperationCanceledException"/> on cancellation.
    /// </summary>
    Task<bool> WaitForTreeExitAsync(TimeSpan timeout, CancellationToken cancellationToken);

    /// <summary>The processes of the tree still running, as <c>name (pid)</c>, for the log. Never throws.</summary>
    IReadOnlyList<string> RunningProcesses();

    /// <summary>
    /// What the agent's tree is doing (<c>JarUpdate:Enabled</c>), or null when it cannot be seen (no job object,
    /// or the process is gone). Never throws.
    /// </summary>
    AgentTreeActivity? SampleActivity() => null;

    /// <summary>PID, image name and start time, recorded so the next start can stop an agent this service left
    /// running when it died (<see cref="AgentPidFile"/>); null when unknown (fakes, an exited process).</summary>
    AgentProcessIdentity? Identity => null;

    /// <summary>
    /// <see cref="Kill"/>, plus every process the agent started that has outlived it. Used by a deliberate stop;
    /// the crash path keeps <see cref="Kill"/>, so a build step that survives an agent crash still survives it.
    /// </summary>
    void KillAll();

    /// <summary>
    /// Lets the processes that outlived a crashed agent run on once this is disposed, although it was started with
    /// <see cref="AgentJobLimits.EndWithService"/>: Jenkins can reattach to a Pipeline step. False with
    /// <paramref name="failure"/> set when Windows refused; disposing then ends them. Never throws.
    /// </summary>
    bool TryLetSurvivorsRun(out string? failure)
    {
        failure = null;
        return true;
    }

    /// <summary>
    /// Hands over the processes that outlived a crashed agent; disposing this no longer touches them. Null when there
    /// are none, or none can be seen (no job object). Call it after <see cref="Kill"/>. Never throws.
    /// </summary>
    IAgentSurvivors? TakeSurvivors() => null;

    /// <summary>The TCP connections the agent process has open to others, which tell whether it is connected; empty
    /// once it has exited, null when they cannot be listed. Never throws. Not for concurrent calls.</summary>
    IReadOnlyCollection<AgentConnection>? Connections() => null;
}

/// <summary>Production launcher backed by <see cref="System.Diagnostics.Process"/>.</summary>
internal sealed class AgentProcessLauncher : IAgentProcessLauncher
{
    /// <summary>
    /// How long an exit waits for the last redirected output after the process is gone. <see cref="Process.Exited"/>
    /// fires on the process handle, not at the end of the pipes, so the final lines (the ones saying why the agent
    /// died) can still be in flight; the worker then counts SEVERE lines and disposes the process, which cancels the
    /// readers. Bounded because a child that inherited the pipes (a build step, a daemon) keeps them open forever.
    /// </summary>
    internal static readonly TimeSpan OutputDrainTimeout = TimeSpan.FromSeconds(2);

    public IAgentProcess Start(ProcessStartInfo startInfo, Action<string> onOutputLine, AgentJobLimits? limits = null,
        Action<string>? onErrorLine = null)
    {
        var handle = new SystemAgentProcess(startInfo, onOutputLine, limits ?? AgentJobLimits.None, onErrorLine);
        try
        {
            handle.Start();
        }
        catch
        {
            // Start failed (bad path, access denied) — don't leak the undisposed Process handle.
            handle.Dispose();
            throw;
        }

        return handle;
    }

    /// <summary>
    /// Runs a tree kill under <see cref="IAgentProcess.Kill"/>'s never-throws contract. A tree kill reports a process
    /// it could not terminate (access denied, or the OS racing its exit) as an <see cref="AggregateException"/> of
    /// <see cref="Win32Exception"/>s, not as a bare one, so catching only the latter let it escape into the worker,
    /// where it skipped disposing the handle and deleting the launch files on stop, and failed the service on a crash.
    /// </summary>
    internal static void KillQuietly(Action kill)
    {
        try
        {
            kill();
        }
        catch (InvalidOperationException)
        {
            // Process already exited (or was never associated) — nothing to kill.
        }
        catch (Win32Exception)
        {
            // Kill can fail (access denied, or the OS races the process's own exit). Abandoning a
            // possibly-orphaned process is better than faulting the watchdog; the handle is discarded.
        }
        catch (AggregateException ex) when (ex.InnerExceptions.All(e => e is Win32Exception or InvalidOperationException))
        {
            // Part of the tree could not be killed: the same case as above, once per process.
        }
    }

    private sealed class SystemAgentProcess : IAgentProcess
    {
        // Captured in a local (not read from a field) so a late-delivered Exited from THIS process can never
        // complete a different generation's signal — the source of a spurious-restart race.
        private readonly TaskCompletionSource _exitTcs =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Process _process;
        private readonly AgentJobLimits _limits;

        // Set once Start has begun reading output (or given up); an exit before that has nothing to drain yet.
        private readonly TaskCompletionSource _readersStarted =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        // How often a stop re-checks the job while it waits for the tree to drain.
        private static readonly TimeSpan TreePollInterval = TimeSpan.FromMilliseconds(250);

        // Null when the job could not be created; everything then falls back to java.exe and its live tree.
        private AgentJobObject? _job;
        private volatile bool _disposed;

        public SystemAgentProcess(ProcessStartInfo startInfo, Action<string> onOutputLine, AgentJobLimits limits,
            Action<string>? onErrorLine = null)
        {
            _limits = limits;
            _process = new Process { StartInfo = startInfo, EnableRaisingEvents = true };

            var onError = onErrorLine ?? onOutputLine;
            _process.OutputDataReceived += (_, e) =>
            {
                if (e.Data is not null)
                {
                    onOutputLine(e.Data);
                }
            };
            _process.ErrorDataReceived += (_, e) =>
            {
                if (e.Data is not null)
                {
                    onError(e.Data);
                }
            };
            // Subscribe before Start so a fast-exiting process doesn't miss the event.
            _process.Exited += (_, _) => _ = CompleteExitAsync();
        }

        private async Task CompleteExitAsync()
        {
            try
            {
                await _readersStarted.Task;

                // Unlike Exited, WaitForExitAsync also waits for the redirected streams to reach end of file.
                using var drain = new CancellationTokenSource(OutputDrainTimeout);
                await _process.WaitForExitAsync(drain.Token);
            }
            catch (Exception ex) when (ex is OperationCanceledException or InvalidOperationException or ObjectDisposedException)
            {
                // Pipes held open by a surviving child, or the process already disposed: report the exit anyway.
            }
            finally
            {
                _exitTcs.TrySetResult();
            }
        }

        public void Start()
        {
            var started = false;
            try
            {
                // So java.exe inherits "process CTRL+C" rather than "ignore it"; see ConsoleCtrlSignal.
                ConsoleCtrlSignal.StartChild(_process.Start);
                started = true;
                // As early as possible, so the build processes the agent starts are inherited into the job. A
                // failure only costs the graceful stop its view of orphans (and the limits); see AgentJobObject.
                _job = AgentJobObject.TryCreateFor(_process, _limits, out var jobError, out var limitError);
                JobLimitError = _job is null && _limits.Any ? $"no job object for the resource limits: {jobError}" : limitError;

                _process.BeginOutputReadLine();
                _process.BeginErrorReadLine();
            }
            catch when (started)
            {
                // java.exe is already running, but the caller only sees the exception and never holds this handle:
                // left alive it would be an agent no stop, crash or shutdown path can reach, and the retry would
                // start a second one under the same name. KillAll never throws.
                KillAll();
                throw;
            }
            finally
            {
                // An Exited that already fired waits on this, so the drain sees the readers that are now running.
                _readersStarted.TrySetResult();
            }

            // Defensive: if the process already exited between Start() and the subscription above
            // (extremely rare), fire the signal now so the watchdog doesn't wait.
            if (_process.HasExited)
            {
                _ = CompleteExitAsync();
            }
        }

        public int Id => _process.Id;
        public bool HasExited => _process.HasExited;
        public int ExitCode => _process.ExitCode;
        public Task Exited => _exitTcs.Task;
        public string? JobLimitError { get; private set; }
        public long? PeakJobMemoryUsed => _job?.PeakJobMemoryUsed;
        public AgentProcessIdentity? Identity => AgentPidFile.IdentityOf(_process);

        public void Kill() => KillQuietly(() =>
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
            }
        });

        public bool RequestGracefulExit(out string? failure)
        {
            failure = null;
            int id;
            try
            {
                if (_disposed || _process.HasExited)
                {
                    return true; // nothing left to ask
                }

                id = _process.Id;
            }
            catch (InvalidOperationException)
            {
                return true;
            }

            if (ConsoleCtrlSignal.TrySendCtrlC(id, out failure))
            {
                return true;
            }

            // A process already on its way out (an earlier signal reached it) can lose its console before
            // HasExited turns true, so attaching fails. That is not a failure to stop it: give it a moment.
            try
            {
                if (_process.WaitForExit(ExitingGrace))
                {
                    failure = null;
                    return true;
                }
            }
            catch (InvalidOperationException)
            {
                failure = null;
                return true;
            }

            return false;
        }

        private static readonly TimeSpan ExitingGrace = TimeSpan.FromMilliseconds(500);

        public async Task<bool> WaitForTreeExitAsync(TimeSpan timeout, CancellationToken cancellationToken)
        {
            var deadline = Stopwatch.StartNew();
            while (true)
            {
                if (TreeHasExited())
                {
                    return true;
                }

                var remaining = timeout - deadline.Elapsed;
                if (remaining <= TimeSpan.Zero)
                {
                    return false;
                }

                await Task.Delay(remaining < TreePollInterval ? remaining : TreePollInterval, cancellationToken);
            }
        }

        // java.exe gone and, when there is a job, nothing left in it.
        private bool TreeHasExited()
        {
            if (_disposed)
            {
                return true;
            }

            try
            {
                return _process.HasExited && (_job?.ActiveProcessCount ?? 0) == 0;
            }
            catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException or Win32Exception or NotSupportedException)
            {
                return true;
            }
        }

        public IReadOnlyList<string> RunningProcesses()
        {
            if (_disposed)
            {
                return [];
            }

            try
            {
                IReadOnlyList<int> ids = _job is not null ? _job.ProcessIds() ?? [] : _process.HasExited ? [] : [_process.Id];
                return ids.Select(Describe).OfType<string>().ToList();
            }
            catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException or Win32Exception or NotSupportedException)
            {
                return [];
            }
        }

        public AgentTreeActivity? SampleActivity()
        {
            if (_disposed || _job is not { } job)
            {
                return null;
            }

            try
            {
                // Read the counter first: a process that starts between the two reads then shows in the list, and
                // is still counted as new by the next sample.
                if (job.TotalProcessCount is not { } started || _process.HasExited)
                {
                    return null;
                }

                var agentPid = _process.Id;
                if (job.ProcessIds() is not { } ids)
                {
                    return null;
                }

                var builds = ids.Count(id => id != agentPid && !IsConsoleHost(id));

                // A step that started and ended during the listing is in neither the old count nor the list: a
                // changed count means the sample is not one consistent moment, so report it as unknown (= busy).
                return job.TotalProcessCount == started ? new AgentTreeActivity(started, builds) : null;
            }
            catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException or Win32Exception or NotSupportedException)
            {
                return null;
            }
        }

        // java.exe's own hidden console (CreateNoWindow) has a conhost.exe that may sit in the job for the agent's
        // whole life; it is not a build. A build step's console gets a new one, which the started-count still sees.
        private static bool IsConsoleHost(int id)
        {
            try
            {
                using var process = Process.GetProcessById(id);
                return ProcessDetails.IsConsoleHost(process.ProcessName);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception or NotSupportedException)
            {
                // Exited in the meantime: not running, so not a build either.
                return true;
            }
        }

        // "name (pid)", or null for a process that exited in the meantime. Names only: a command line could
        // carry the agent secret (Inbound:SecretViaFile off) or a build's own.
        private static string? Describe(int id)
        {
            try
            {
                using var process = Process.GetProcessById(id);
                return $"{process.ProcessName} ({id})";
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception or NotSupportedException)
            {
                return null;
            }
        }

        public void KillAll()
        {
            Kill();
            if (!_disposed)
            {
                _job?.TerminateAll();
            }
        }

        public bool TryLetSurvivorsRun(out string? failure)
        {
            failure = null;
            return _disposed || _job is not { } job || job.TryClearEndWithService(out failure);
        }

        public IAgentSurvivors? TakeSurvivors()
        {
            if (_disposed || _job is not { } job)
            {
                return null;
            }

            // An unreadable job is handed over too: it may hold processes, and the clean-up looks again.
            if (job.ProcessIds() is { } ids && ids.All(IsConsoleHost))
            {
                return null;
            }

            _job = null;
            return new JobSurvivors(job);
        }

        private readonly HashSet<int> _listened = []; // see AgentConnections.Of

        public IReadOnlyCollection<AgentConnection>? Connections()
        {
            try
            {
                return _disposed || _process.HasExited ? [] : AgentConnections.Of(_process.Id, _listened);
            }
            catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException)
            {
                return []; // disposed in the meantime
            }
            catch (Exception ex) when (ex is Win32Exception or NotSupportedException)
            {
                return null;
            }
        }

        public void Dispose()
        {
            _disposed = true;
            _job?.Dispose();
            _process.Dispose();
        }
    }
}
