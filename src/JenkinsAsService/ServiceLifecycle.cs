// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The rules for <c>Jenkins:Service</c>, stated once. The stop timeout is read by four parties that must agree -
/// the worker (how long a stop waits), <c>Program</c> (the host's shutdown timeout, which must outlast that wait
/// or the host abandons the stop half-way), <see cref="PreshutdownServiceLifetime"/> (the wait hint it reports)
/// and <c>configure-recovery</c> (the SCM pre-shutdown timeout, which must outlast it at system shutdown) - so
/// each derives its number from here rather than restating the arithmetic.
/// </summary>
internal static class ServiceLifecycle
{
    /// <summary>
    /// The SCM name of the service: what the host registers under and what <c>configure-recovery</c> configures.
    /// Matches ServiceInstall/@Name and ServiceControl/@Name in Service.wxs (asserted by an authoring test).
    /// </summary>
    internal const string ServiceName = "Jenkins";

    internal const int DefaultStopTimeoutSeconds = 10;

    /// <summary>
    /// Upper bound for <c>Service:StopTimeoutSeconds</c>. The same number also holds up a system shutdown (the
    /// pre-shutdown timeout is derived from it), so it is capped rather than left open.
    /// </summary>
    internal const int MaxStopTimeoutSeconds = 600;

    /// <summary>
    /// Time allowed on top of the stop timeout for what follows it: killing whatever is left of the process
    /// tree, deleting the secret file, the host's own teardown and flushing the log.
    /// </summary>
    internal const int ShutdownMarginSeconds = 15;

    /// <summary>The SCM's limit on a service name (MAX_SERVICE_NAME_LENGTH is 256 characters).</summary>
    internal const int MaxServiceNameLength = 256;

    /// <summary>
    /// The stop timeout to use: <paramref name="configured"/> when it is in range, else the nearest bound with a
    /// warning. Clamped rather than refused: this is how long a stop waits, and a bad value must not stop the
    /// service from starting. The warning names the setting and the range, not the rejected value.
    /// </summary>
    internal static int ResolveStopTimeoutSeconds(int configured, Action<string>? warn = null)
    {
        if (configured is >= 0 and <= MaxStopTimeoutSeconds)
        {
            return configured;
        }

        var clamped = Math.Clamp(configured, 0, MaxStopTimeoutSeconds);
        warn?.Invoke(
            $"{ConfigKeys.Service.StopTimeoutSecondsPath} must be between 0 and {MaxStopTimeoutSeconds}; using {clamped}.");
        return clamped;
    }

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
    /// Parses <c>Service:Dependencies</c> (and <c>update-secret --dependencies</c>): service names separated by
    /// <c>;</c> or <c>,</c>, blanks dropped, duplicates removed (SCM names are case-insensitive). Empty or blank is
    /// "no dependencies". Returns null with <paramref name="error"/> set when an entry cannot be a service name;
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

        var names = new List<string>();
        foreach (var name in value.Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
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

    /// <summary>The stored form of a dependency list: names joined with <c>;</c>.</summary>
    internal static string FormatDependencies(IEnumerable<string> names) => string.Join(';', names);

    /// <summary>
    /// The SCM-level settings <c>configure-recovery</c> applies, from the bound section. Null with
    /// <paramref name="error"/> set when the dependency list is malformed.
    /// </summary>
    internal static ServiceLifecycleOptions? FromSettings(WindowsServiceSettings settings, Action<string>? warn,
        out string? error)
    {
        var dependencies = TryParseDependencies(settings.Dependencies, out error);
        if (dependencies is null)
        {
            error = $"{ConfigKeys.Service.DependenciesPath}: {error}.";
            return null;
        }

        return new ServiceLifecycleOptions(
            ResolveStopTimeoutSeconds(settings.StopTimeoutSeconds, warn), settings.DelayedAutoStart, dependencies);
    }
}

/// <summary>The SCM configuration derived from <c>Jenkins:Service</c>.</summary>
internal sealed record ServiceLifecycleOptions(int StopTimeoutSeconds, bool DelayedAutoStart, IReadOnlyList<string> Dependencies);
