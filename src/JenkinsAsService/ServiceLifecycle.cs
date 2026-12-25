// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The rules for <c>Service</c>, stated once. The stop timeout is read by four parties that must agree -
/// the worker (how long a stop waits), <c>Program</c> (the host's shutdown timeout, which must outlast that wait
/// or the host abandons the stop half-way), <see cref="PreshutdownServiceLifetime"/> (the wait hint it reports)
/// and <c>configure-recovery</c> (the SCM pre-shutdown timeout, which must outlast it at system shutdown) - so
/// each derives its number from here rather than restating the arithmetic.
/// </summary>
internal static class ServiceLifecycle
{
    /// <summary>
    /// The SCM name of the service: what the host registers under and what <c>configure-recovery</c> configures.
    /// Matches ServiceControl/@Name in Service.wxs, which starts and stops the service register-service creates
    /// (asserted by an authoring test).
    /// </summary>
    internal const string ServiceName = "Jenkins";

    internal const int DefaultStopTimeoutSeconds = 10;

    /// <summary>The default of <c>Service:StopTimeout</c>.</summary>
    internal static readonly Duration DefaultStopTimeout = Duration.FromSeconds(DefaultStopTimeoutSeconds);

    /// <summary>
    /// Upper bound for <c>Service:StopTimeout</c>, in seconds. The same number also holds up a system shutdown (the
    /// pre-shutdown timeout is derived from it), so it is capped rather than left open.
    /// </summary>
    internal const int MaxStopTimeoutSeconds = 600;

    internal static readonly Duration MaxStopTimeout = Duration.FromSeconds(MaxStopTimeoutSeconds);

    /// <summary>
    /// Time allowed on top of the stop timeout for what follows it: killing whatever is left of the process
    /// tree, deleting the secret file, the host's own teardown and flushing the log.
    /// </summary>
    internal const int ShutdownMarginSeconds = 15;

    /// <summary>The SCM's limit on a service name (MAX_SERVICE_NAME_LENGTH is 256 characters).</summary>
    internal const int MaxServiceNameLength = 256;

    /// <summary>Whether <paramref name="seconds"/> is a usable stop timeout, in seconds.</summary>
    internal static bool IsValidStopTimeoutSeconds(int seconds) => seconds is >= 0 and <= MaxStopTimeoutSeconds;

    /// <summary>Whether <paramref name="timeout"/> is a usable <c>Service:StopTimeout</c>: whole seconds, 0 to the
    /// maximum.</summary>
    internal static bool IsValidStopTimeout(Duration timeout) =>
        timeout.Value.Ticks % TimeSpan.TicksPerSecond == 0 && timeout >= default(Duration) && timeout <= MaxStopTimeout;

    /// <summary>The range of <c>Service:StopTimeout</c>, for help and error text.</summary>
    internal static readonly string StopTimeoutRange = $"a duration of whole seconds from 0 to {MaxStopTimeout}, such as 30s";

    /// <summary>The refusal of an out-of-range <c>Service:StopTimeout</c>. Names the setting, not the value.</summary>
    internal static string StopTimeoutProblem =>
        $"'{ConfigKeys.Service.StopTimeoutPath}' must be {StopTimeoutRange} (default {DefaultStopTimeout}).";

    /// <summary><paramref name="timeout"/> in whole seconds, held to the valid range.</summary>
    internal static int StopTimeoutSeconds(Duration timeout) =>
        ClampStopTimeoutSeconds((int)Math.Min(int.MaxValue, Math.Ceiling(Math.Max(0, timeout.TotalSeconds))));

    /// <summary>
    /// <paramref name="configured"/> held to the valid range. Not a fallback: an out-of-range value fails the start
    /// (<see cref="ServiceSettingsValidator"/>). This only gives the host's shutdown timeout and the worker a sane
    /// number while that refusal is being reported, since both are fixed before validation runs.
    /// </summary>
    internal static int ClampStopTimeoutSeconds(int configured) => Math.Clamp(configured, 0, MaxStopTimeoutSeconds);

    /// <summary>
    /// The host's <c>HostOptions.ShutdownTimeout</c>. It bounds the hosted services' StopAsync, and the Windows
    /// service lifetime waits exactly this long for the host before it reports STOPPED - after which the
    /// process may exit at any moment. Shorter than the stop timeout, and the agent tree would be orphaned
    /// mid-wait instead of killed.
    /// </summary>
    internal static TimeSpan HostShutdownTimeout(int stopTimeoutSeconds) =>
        TimeSpan.FromSeconds(stopTimeoutSeconds + ShutdownMarginSeconds);

    /// <summary>
    /// The SCM pre-shutdown timeout (SERVICE_PRESHUTDOWN_INFO), in milliseconds: how long a system shutdown
    /// waits for this service to stop once it has been sent SERVICE_CONTROL_PRESHUTDOWN.
    /// </summary>
    internal static int PreshutdownTimeoutMs(int stopTimeoutSeconds) =>
        (stopTimeoutSeconds + ShutdownMarginSeconds) * 1000;

    /// <summary>
    /// Parses <c>update-secret --dependencies</c>: service names separated by <c>;</c> or <c>,</c>, blanks dropped,
    /// duplicates removed (SCM names are case-insensitive). Empty or blank is "no dependencies". Returns null with <paramref name="error"/> set when an entry cannot be a service name;
    /// the message does not echo the entry. Whether each named service EXISTS is checked where the list is
    /// applied, by <c>configure-recovery</c>.
    /// </summary>
    internal static IReadOnlyList<string>? TryParseDependencies(string? value, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(value))
        {
            return [];
        }

        return TryParseDependencies(
            value.Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), out error);
    }

    /// <summary>
    /// Checks the list <c>Service:Dependencies</c>: blanks dropped, duplicates removed. Null with
    /// <paramref name="error"/> set when an entry cannot be a service name; the message does not echo the entry.
    /// </summary>
    internal static IReadOnlyList<string>? TryParseDependencies(IEnumerable<string?>? value, out string? error)
    {
        error = null;
        var names = new List<string>();
        foreach (var name in (value ?? []).Select(n => n?.Trim() ?? "").Where(n => n.Length > 0))
        {
            if (name.Length > MaxServiceNameLength || name.IndexOfAny(['/', '\\', '"', '%']) >= 0 || name.Any(char.IsControl))
            {
                error = $"each entry must be a service name: at most {MaxServiceNameLength} characters, "
                        + "with no '/', '\\', '\"', '%' or control characters";
                return null;
            }

            if (!names.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                names.Add(name);
            }
        }

        return names;
    }

    /// <summary>
    /// The SCM-level settings <c>configure-recovery</c> applies, from the bound section. Null with
    /// <paramref name="error"/> set when the stop timeout is out of range or the dependency list is malformed.
    /// </summary>
    internal static ServiceLifecycleOptions? FromSettings(WindowsServiceSettings settings, out string? error)
    {
        if (!IsValidStopTimeout(settings.StopTimeout))
        {
            error = StopTimeoutProblem;
            return null;
        }

        var dependencies = TryParseDependencies(settings.Dependencies, out error);
        if (dependencies is null)
        {
            error = $"{ConfigKeys.Service.DependenciesPath}: {error}.";
            return null;
        }

        return new ServiceLifecycleOptions(
            StopTimeoutSeconds(settings.StopTimeout), settings.DelayedAutoStart, dependencies);
    }
}

/// <summary>The SCM configuration derived from <c>Service</c>.</summary>
internal sealed record ServiceLifecycleOptions(int StopTimeoutSeconds, bool DelayedAutoStart, IReadOnlyList<string> Dependencies);
