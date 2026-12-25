namespace JenkinsAsService;

/// <summary>
/// What the agent's tree is doing, as far as the service can see it: the job object holding <c>java.exe</c> and every
/// process it starts. Jenkins keeps executor state on the controller; the only key-free sign of a build on the agent
/// is a process the build starts (a shell step, a tool, a compiler).
/// </summary>
/// <param name="ProcessesStarted">Every process ever put in the job (monotonic), so a step that started and ended
/// between two samples is still seen.</param>
/// <param name="BuildProcessesRunning">Processes in the job other than <c>java.exe</c> itself and its console host.</param>
public readonly record struct AgentTreeActivity(int ProcessesStarted, int BuildProcessesRunning);

/// <summary>
/// The schedule of <c>JarUpdate</c>: when a running agent checks the controller for a new
/// <c>agent.jar</c>, and when one that was found may be applied. It is applied once no build process has run under
/// the agent for <c>JarUpdate:IdleFor</c>; idleness is tracked from the agent's start, so an agent idle for
/// longer than that restarts as soon as the new jar is seen.
/// <para>
/// Known blind spot: a build step that runs inside the agent's JVM (a JGit checkout, <c>writeFile</c>, archiving) or
/// that runs nothing on the agent at all starts no process. The idle window is what makes that rare in practice.
/// </para>
/// </summary>
internal sealed class AgentJarUpdate
{
    internal static readonly Duration DefaultCheckInterval = Duration.FromMinutes(15);
    internal static readonly Duration DefaultIdle = Duration.FromMinutes(30);

    // A week: anything longer is "never", which JarUpdate:Enabled=false says more plainly.
    internal static readonly Duration Max = Duration.FromMinutes(7 * 24 * 60);

    internal static readonly string CheckIntervalFormat = $"from 1m to {Max}";
    internal static readonly string IdleFormat = $"from 0 to {Max}";

    internal static bool IsValidCheckInterval(Duration interval) =>
        interval >= Duration.FromMinutes(1) && interval <= Max;

    internal static bool IsValidIdle(Duration idle) => idle >= default(Duration) && idle <= Max;

    private readonly TimeSpan _checkInterval;
    private DateTimeOffset _nextCheck;
    private DateTimeOffset? _idleSince;
    private int? _lastStarted;

    internal AgentJarUpdate(TimeSpan checkInterval, TimeSpan idleWindow, DateTimeOffset agentStarted)
    {
        _checkInterval = checkInterval;
        IdleWindow = idleWindow;
        _nextCheck = agentStarted + checkInterval;
    }

    internal TimeSpan IdleWindow { get; }

    /// <summary>A new jar was found on the controller and has not been applied yet.</summary>
    internal bool UpdatePending { get; private set; }

    internal bool CheckDue(DateTimeOffset now) => !UpdatePending && now >= _nextCheck;

    /// <summary>Records a check's result; a failed check counts as "nothing new" and is retried next interval.</summary>
    internal void CheckCompleted(DateTimeOffset now, bool newJarAvailable)
    {
        _nextCheck = now + _checkInterval;
        UpdatePending |= newJarAvailable;
    }

    /// <summary>
    /// Takes one sample of the tree. Busy when a build process is running or one was started since the previous
    /// sample; unknown (null: no job object) counts as busy, since idleness then cannot be shown.
    /// </summary>
    internal void Observe(AgentTreeActivity? activity, DateTimeOffset now)
    {
        var busy = activity is not { } a
                   || a.BuildProcessesRunning > 0
                   || (_lastStarted is { } last && a.ProcessesStarted != last);
        _lastStarted = activity?.ProcessesStarted;

        if (busy)
        {
            _idleSince = null;
        }
        else
        {
            _idleSince ??= now;
        }
    }

    /// <summary>How long the tree has been idle, or null when the last sample found it busy (or none was taken).</summary>
    internal TimeSpan? IdleFor(DateTimeOffset now) => _idleSince is { } since ? now - since : null;

    /// <summary>A new jar is waiting and the tree has been idle for the whole window.</summary>
    internal bool ShouldApply(DateTimeOffset now) => UpdatePending && IdleFor(now) is { } idle && idle >= IdleWindow;
}
