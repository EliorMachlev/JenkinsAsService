// Copyright (c) 2024 All rights reserved

using System.Text.RegularExpressions;

namespace JenkinsAsService;

/// <summary>
/// Ends what a crashed agent left running once Jenkins can no longer reattach to it (<c>OrphanCleanup</c>,
/// #227), and leaves the rest alone. Jenkins reattaches to a Pipeline step through the files in its
/// <c>durable-…</c> folder, which the step's command line names; nothing on this machine shows that it did. So only
/// what is certain is ended:
/// <list type="number">
/// <item>a process the agent started itself, outside a step, with everything under it: at once;</item>
/// <item>a step whose folder was there and is gone: Jenkins has finished with it;</item>
/// <item>everything, when no agent connected within the limit: Jenkins has given the steps up;</item>
/// <item>everything, when the service stops or gives up: no agent will come back.</item>
/// </list>
/// With a limit of zero everything is ended at once.
/// An agent is connected once it logs so. Until an agent of this run has, the line may be switched off (the operator's
/// own logging configuration can do that), so one that keeps a network connection open for a while counts as well.
/// Anything else (a command line that cannot be read, a process whose parent is gone) may belong to a live build and
/// is ended by the last two only.
/// </summary>
internal sealed partial class CrashedAgentCleanup : IDisposable
{
    /// <summary>
    /// Default <c>OrphanCleanup:After</c>: the 5 minutes the controller waits for a lost agent by default
    /// (<c>ExecutorPickle.timeoutForNodeMillis</c>), plus one.
    /// </summary>
    internal static readonly Duration DefaultLimit = Duration.FromMinutes(6);

    private static readonly Duration MaxLimit = Duration.FromMinutes(7 * 24 * 60);

    /// <summary>What <c>OrphanCleanup:After</c> accepts, for messages.</summary>
    internal const string LimitFormat = "0 (end them at once) or a time of at most 7d";

    internal static bool IsValidLimit(Duration value) => value <= MaxLimit;

    private static readonly TimeSpan SweepInterval = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan StepPollInterval = TimeSpan.FromMilliseconds(500);

    /// <summary>How long a started agent keeps the same network connection open until it counts as connected: a
    /// failed attempt opens one too, but is over sooner.</summary>
    internal static readonly TimeSpan HeldConnection = TimeSpan.FromSeconds(30);

    private readonly TimeSpan? _limit; // null = off
    private readonly ILogger _logger;
    private readonly Func<TimeSpan> _now;
    private readonly Lock _gate = new();
    private readonly List<Crash> _crashes = [];
    private Timer? _timer;
    private bool _stopping;
    private bool _closed;

    // The running agent, when it started, and for each of its connections when it may have opened
    // (which the limit is about) and when it was first seen (from then on it has to be held).
    private IAgentProcess? _agent;
    private TimeSpan _agentStarted;
    private Dictionary<AgentConnection, (TimeSpan Opened, TimeSpan Seen)> _open = [];
    private TimeSpan? _unlistedAt; // when they were last asked for, if they could not be listed then

    // An agent of this run has logged that it connected, so the line is not switched off: only it counts from then on,
    // until the logging configuration changes.
    private bool _logsConnected;
    private string? _loggingConfig;

    /// <param name="limit">The time an agent has to come back; zero ends everything at once, null turns the clean-up off.</param>
    /// <param name="logger">The service log.</param>
    /// <param name="now">A clock that only goes forward; the default is the system's uptime.</param>
    internal CrashedAgentCleanup(TimeSpan? limit, ILogger logger, Func<TimeSpan>? now = null)
    {
        _limit = limit;
        _logger = logger;
        _now = now ?? (() => TimeSpan.FromMilliseconds(Environment.TickCount64));
    }

    // One crashed agent's processes.
    private sealed class Crash(IAgentSurvivors survivors, int agentId, TimeSpan awaySince)
    {
        public IAgentSurvivors Survivors { get; } = survivors;

        /// <summary>Since when no agent is connected; null while one is.</summary>
        public TimeSpan? AwaySince { get; set; } = awaySince;

        /// <summary>An agent came back since the last sweep, which reports what was left for it.</summary>
        public bool JustReturned { get; set; }

        /// <summary>The agent and the orphans ended since, with when they ran: a child names its parent by a PID, and
        /// one that started before or after had another parent under that PID. The agent's start does not matter:
        /// nothing in its job is older.</summary>
        public Dictionary<int, (DateTime Started, DateTime Ended)> Gone { get; } =
            new() { [agentId] = (DateTime.MinValue, DateTime.UtcNow) };

        /// <summary>The step folder of each process found to be part of a step: it stays part of it when the process
        /// that linked it to the step exits.</summary>
        public Dictionary<(int Id, DateTime? Started), string> StepMembers { get; } = [];

        /// <summary>Step folders that were there; only those can go missing. True once missing in the last sweep.</summary>
        public Dictionary<string, bool> Folders { get; } = new(StringComparer.OrdinalIgnoreCase);

        public HashSet<int> NotEnded { get; } = [];
        public bool HasStep { get; set; }
    }

    private enum Kind { Undecided, Step, Orphan }

    private readonly record struct Verdict(Kind Kind, string? Folder = null);

    /// <summary>
    /// Takes over what <paramref name="agent"/>, which has just crashed, left running. False when there is nothing
    /// to take over (the clean-up is off, no job object, no process left); the caller then lets it run on.
    /// </summary>
    internal bool TakeOver(IAgentProcess agent)
    {
        if (_limit is null || agent.TakeSurvivors() is not { } survivors)
        {
            return false;
        }

        lock (_gate)
        {
            var crash = new Crash(survivors, agent.Id, _now());
            var left = Running(crash);
            if (left is not null)
            {
                _logger.CrashedAgentLeftProcesses(left.Count, Names(left));
            }

            if (_closed || _limit == TimeSpan.Zero)
            {
                End(crash, left, _closed ? StoppingReason : $"{ConfigKeys.OrphanCleanup.AfterPath} is 0");
                return true;
            }

            _crashes.Add(crash);
            SweepLocked();
            if (_crashes.Count > 0)
            {
                _timer ??= new Timer(_ => OnTimer());
                _timer.Change(SweepInterval, SweepInterval);
            }
        }

        return true;
    }

    /// <summary>A new agent is about to be started. Called before it runs: it may log at once that it connected.</summary>
    /// <param name="loggingConfig">The content of its logging configuration, null when there is none: another one than
    /// the last agent's may hide the line that one logged.</param>
    internal void AgentStarting(string? loggingConfig)
    {
        lock (_gate)
        {
            _logsConnected &= loggingConfig == _loggingConfig;
            _loggingConfig = loggingConfig;
        }
    }

    /// <summary>A new agent runs; its connections tell when it is connected, should its log not say so.</summary>
    internal void AgentStarted(IAgentProcess agent)
    {
        lock (_gate)
        {
            _agent = agent;
            _agentStarted = _now();
            ForgetConnections();
            CheckConnections();
        }
    }

    /// <summary>The agent has gone, crashed or stopped for a restart: the time it has to come back starts now.</summary>
    internal void AgentGone()
    {
        lock (_gate)
        {
            _agent = null;
            ForgetConnections();
            foreach (var crash in _crashes)
            {
                crash.AwaySince ??= _now();
                crash.JustReturned = false;
            }
        }
    }

    /// <summary>The agent has logged that it connected: in time, Jenkins reattaches to the steps, so they run on.</summary>
    internal void AgentConnected()
    {
        lock (_gate)
        {
            _logsConnected = true;
            // The line follows the connection: one opened in time counts, even when the line comes after the limit.
            ConnectedSince(_open.Values.Select(c => c.Opened).Append(MayHaveOpened(_now())).Min());
            ForgetConnections();
        }
    }

    // A connection not seen before may have been open already when they could not be listed.
    private TimeSpan MayHaveOpened(TimeSpan now) => _unlistedAt ?? now;

    private void ForgetConnections()
    {
        _open = [];
        _unlistedAt = null;
    }

    // One that is too late changes nothing: the next sweep ends what is left.
    private void ConnectedSince(TimeSpan since)
    {
        foreach (var crash in _crashes.Where(c => InTime(c, since)))
        {
            Returned(crash);
        }
    }

    private static void Returned(Crash crash)
    {
        crash.AwaySince = null;
        crash.JustReturned = true;
    }

    // False too when the crash waits for no agent.
    private bool InTime(Crash crash, TimeSpan connected) => connected - crash.AwaySince <= _limit;

    // Looks for a connection the agent has held long enough, while a crash waits for one and the log cannot tell.
    private void CheckConnections()
    {
        if (_logsConnected || _agent is null || !_crashes.Exists(c => c.AwaySince is not null))
        {
            return;
        }

        var now = _now();
        if (_agent.Connections() is not { } open)
        {
            _unlistedAt = now;
            return; // the next sweep tries again; Finished decides when the limit is over
        }

        var opened = MayHaveOpened(now);
        _unlistedAt = null;
        _open = open.ToDictionary(c => c, c => _open.GetValueOrDefault(c, (opened, now)));
        foreach (var held in _open.Values.Where(c => now - c.Seen >= HeldConnection))
        {
            ConnectedSince(held.Opened);
        }
    }

    /// <summary>True while a step of a crashed agent runs on under a connected one: the agent is not idle.</summary>
    internal bool HasReattachableStep
    {
        get
        {
            lock (_gate)
            {
                return _crashes.Exists(c => c.HasStep && c.AwaySince is null);
            }
        }
    }

    /// <summary>
    /// The service is stopping, so the agent goes before it can show that it is connected. The time it had for that
    /// no longer ends a step: <see cref="Close"/> does, after the wait for it.
    /// </summary>
    internal void Stopping()
    {
        lock (_gate)
        {
            _stopping = true;
        }
    }

    /// <summary>
    /// Waits up to <paramref name="timeout"/> for the steps of crashed agents to end. Unlike
    /// <see cref="HasReattachableStep"/>, also for those whose new agent has not shown yet that it is connected: it may be.
    /// </summary>
    internal async Task WaitForStepsAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        var deadline = _now() + timeout;
        while (HasStep && deadline - _now() is var left && left > TimeSpan.Zero)
        {
            await Task.Delay(left < StepPollInterval ? left : StepPollInterval, cancellationToken);
            Sweep();
        }
    }

    private bool HasStep
    {
        get
        {
            lock (_gate)
            {
                return _crashes.Exists(c => c.HasStep);
            }
        }
    }

    /// <summary>Applies the rules once. Runs by itself on a timer; internal for the tests.</summary>
    internal void Sweep()
    {
        lock (_gate)
        {
            SweepLocked();
        }
    }

    /// <summary>No agent will come back (the service stops or gives up): ends everything, now and from here on.</summary>
    internal void Close()
    {
        lock (_gate)
        {
            _closed = true;
            foreach (var crash in _crashes)
            {
                End(crash, Running(crash), StoppingReason);
            }

            _crashes.Clear();
            _timer?.Dispose();
            _timer = null;
        }
    }

    public void Dispose() => Close();

    private const string StoppingReason = "the service is stopping, so no agent will come back for it";

    private void OnTimer()
    {
        // The last sweep is still busy: skip this one.
        if (!_gate.TryEnter())
        {
            return;
        }

        try
        {
            SweepLocked();
        }
        catch (Exception ex)
        {
            // An exception on a timer thread would end the service, and the agent with it.
            _logger.OrphanSweepFailed(ex);
        }
        finally
        {
            _gate.Exit();
        }
    }

    private void SweepLocked()
    {
        CheckConnections();
        for (var i = _crashes.Count - 1; i >= 0; i--)
        {
            if (Finished(_crashes[i]))
            {
                _crashes.RemoveAt(i);
            }
        }

        if (_crashes.Count == 0)
        {
            _timer?.Change(Timeout.Infinite, Timeout.Infinite);
        }
    }

    // One sweep over one crash; true when it needs no other.
    private bool Finished(Crash crash)
    {
        var running = Running(crash);
        if (running is { Count: 0 })
        {
            // Released, not disposed: a console host may still be there. Refused: the next sweep tries again.
            crash.HasStep = false;
            return crash.Survivors.TryRelease();
        }

        if (!_stopping && _limit is { } limit && _now() - crash.AwaySince > limit)
        {
            if (_unlistedAt is not null && InTime(crash, _agentStarted))
            {
                // Still unknown: an agent started in time counts as connected, or a healthy step could be ended.
                Returned(crash);
            }
            else if (!_open.Values.Any(c => InTime(crash, c.Opened))) // one not held long enough yet is waited for
            {
                End(crash, running, $"no agent connected within {ConfigKeys.OrphanCleanup.AfterPath} " +
                                    $"({new Duration(limit)}), so Jenkins has given it up");
                return true;
            }
        }

        if (running is null)
        {
            return false; // unknown, which is not the same as none: the next sweep looks again
        }

        var verdicts = Judge(crash, running);
        var missing = UpdateFolders(crash, verdicts.Values);
        var left = new List<SurvivingProcess>();
        crash.HasStep = false;
        foreach (var process in running)
        {
            var verdict = verdicts[process.Id];
            var reason = verdict switch
            {
                { Kind: Kind.Orphan } => "it is not part of a Pipeline step, so Jenkins cannot reattach to it",
                { Kind: Kind.Step, Folder: { } folder } when missing.Contains(folder) =>
                    "the folder of its Pipeline step is gone, so Jenkins has finished with it",
                _ => null,
            };
            if (reason is null)
            {
                left.Add(process);
                crash.HasStep |= verdict.Kind == Kind.Step;
            }
            else if (crash.Survivors.TryEnd(process, out var failure))
            {
                crash.Gone[process.Id] = (process.StartedUtc ?? DateTime.MaxValue, DateTime.UtcNow);
                Report(crash, process, verdict, reason);
            }
            else if (crash.NotEnded.Add(process.Id))
            {
                _logger.OrphanNotEnded(process.Name, process.Id, failure);
            }
        }

        if (crash.JustReturned)
        {
            crash.JustReturned = false;
            if (left.Count > 0)
            {
                _logger.ProcessesLeftForReattach(left.Count, Names(left));
            }
        }

        return false;
    }

    private void End(Crash crash, List<SurvivingProcess>? running, string reason)
    {
        if (running is null)
        {
            _logger.RelayedWarning($"Ending what a crashed agent left running, which could not be listed: {reason}.");
            running = [];
        }

        var verdicts = Judge(crash, running);
        UpdateFolders(crash, verdicts.Values);
        var ended = crash.Survivors.EndAll();
        foreach (var process in running)
        {
            if (ended)
            {
                Report(crash, process, verdicts[process.Id], reason);
            }
            else
            {
                _logger.OrphanNotEnded(process.Name, process.Id, "the job object could not be terminated");
            }
        }

        crash.Survivors.Dispose();
    }

    private void Report(Crash crash, SurvivingProcess process, Verdict verdict, string reason)
    {
        // The path only, never the contents: build output can hold secrets.
        var log = verdict.Folder is { } folder && crash.Folders.TryGetValue(folder, out var gone) && !gone
            ? $" Its output is in {Path.Join(folder, "jenkins-log.txt")}."
            : "";
        _logger.OrphanEnded(process.Name, process.Id, reason, log);
    }

    // Null when they cannot be listed right now.
    private static List<SurvivingProcess>? Running(Crash crash) =>
        crash.Survivors.Processes()?.Where(p => !p.IsConsoleHost).ToList();

    private static string Names(IEnumerable<SurvivingProcess> processes) =>
        string.Join(", ", processes.Select(p => $"{p.Name} ({p.Id})"));

    /// <summary>
    /// Records which step folders exist and returns those missing twice in a row. One never seen is not missing: the
    /// path may have been read wrongly, or its drive is not reachable. Nor is one whose drive has gone.
    /// </summary>
    private static HashSet<string> UpdateFolders(Crash crash, IEnumerable<Verdict> verdicts)
    {
        var missing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var folder in verdicts.Select(v => v.Folder).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (Directory.Exists(folder))
            {
                crash.Folders[folder] = false;
            }
            else if (crash.Folders.TryGetValue(folder, out var missingBefore) && Directory.Exists(Path.GetPathRoot(folder)))
            {
                crash.Folders[folder] = true;
                if (missingBefore)
                {
                    missing.Add(folder);
                }
            }
        }

        return missing;
    }

    private static Dictionary<int, Verdict> Judge(Crash crash, List<SurvivingProcess> running)
    {
        var byId = running.ToDictionary(p => p.Id);
        var verdicts = new Dictionary<int, Verdict>();
        foreach (var process in running)
        {
            JudgeOne(process);
        }

        // Only those still running: a process that has gone needs no memory.
        crash.StepMembers.Clear();
        foreach (var process in running)
        {
            if (verdicts[process.Id] is { Kind: Kind.Step, Folder: { } folder })
            {
                crash.StepMembers[(process.Id, process.StartedUtc)] = folder;
            }
        }

        return verdicts;

        Verdict JudgeOne(SurvivingProcess process)
        {
            if (verdicts.TryGetValue(process.Id, out var known))
            {
                return known;
            }

            verdicts[process.Id] = default; // a loop of reused PIDs ends here, undecided
            return verdicts[process.Id] = Decide(process);
        }

        Verdict Decide(SurvivingProcess process)
        {
            if (process.StartedUtc is not { } started)
            {
                return default;
            }

            if (crash.StepMembers.TryGetValue((process.Id, started), out var known))
            {
                return new Verdict(Kind.Step, known);
            }

            if (process.CommandLine is null)
            {
                return default;
            }

            if (StepFolder(process.CommandLine) is { } folder)
            {
                return new Verdict(Kind.Step, folder);
            }

            if (process.ParentId is not { } parentId)
            {
                return default;
            }

            if (byId.TryGetValue(parentId, out var parent) && parent.StartedUtc <= started)
            {
                return JudgeOne(parent);
            }

            return crash.Gone.TryGetValue(parentId, out var gone) && started >= gone.Started && started <= gone.Ended
                ? new Verdict(Kind.Orphan)
                : default;
        }
    }

    /// <summary>The <c>durable-…</c> folder of the Pipeline step <paramref name="commandLine"/> runs, or null.</summary>
    internal static string? StepFolder(string commandLine) =>
        StepFolderPattern().Match(commandLine) is { Success: true } match ? match.Value : null;

    // "durable-" and 8 hex digits, as durable-task's FileMonitoringTask names it, under a drive or a share.
    [GeneratedRegex("""(?:[A-Z]:[\\/]|\\\\)[^"<>|*?:\r\n]*?[\\/]durable-[0-9a-f]{8}(?![0-9a-z])""",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StepFolderPattern();
}
