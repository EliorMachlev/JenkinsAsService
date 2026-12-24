// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The <c>configure-recovery</c> CLI command: sets the SCM failure actions on the installed service, plus the
/// SCM-level lifecycle settings from <c>Service</c> (pre-shutdown timeout, delayed auto-start,
/// dependencies). A verb because the MSI invokes it as an EXE custom action (see the installer .wixproj), and
/// because an operator needs it after a manual install, to restore actions someone has cleared, or to apply an
/// edit to <c>Service</c> - the service cannot change its own SCM configuration.
/// </summary>
internal static class ConfigureRecoveryCommand
{
    internal const string Name = "configure-recovery";

    /// <summary>The service name the installer registers (<see cref="ServiceLifecycle.ServiceName"/>).</summary>
    internal const string DefaultServiceName = ServiceLifecycle.ServiceName;

    private const string UsageText = """
        Usage: JenkinsAsService configure-recovery [--service <name>]

        Configures the Windows Service Control Manager to restart the service on each of its first three
        consecutive failures, 10 seconds apart, resetting the failure count after a day without one.

        This is the OUTER half of the recovery story. The service's own watchdog restarts a crashed Jenkins
        agent; these actions cover the service process itself dying, and the case where the watchdog gives
        up after Recovery:MaxRetries and stops the service deliberately so SCM can take over.

        It also applies the Service settings that live in the SCM rather than in the service, read from
        appsettings.json beside this exe:
          Service:StopTimeout          sets the pre-shutdown timeout (the stop timeout plus 15 s), how long a
                                       system shutdown waits for the agent to stop (a duration such as 30s)
          Service:DelayedAutoStart     delayed automatic start (true/false)
          Service:Dependencies         list of services to start first; each must exist, or nothing is
                                       changed and the command exits 1
        The config file is their source of truth: run this command again after editing them. If the file
        cannot be read, only the failure actions are applied.

        The MSI applies all of this for you on install, upgrade and repair. Run it by hand after a manual
        (non-MSI) install, to put the actions back after they have been cleared, or after editing
        Service.

        Options:
          --service <name>        Service to configure (default: Jenkins)
          --help                  Show this help
        """;

    /// <summary>Runs the command. Returns a process exit code.</summary>
    /// <param name="args">The command line, verb included.</param>
    /// <param name="basePath">The folder holding appsettings.json; the exe's own folder when null.</param>
    /// <param name="recordFailure">
    /// Where a failure is recorded besides stderr; the Application event log when null, because an EXE custom
    /// action's console output never reaches the MSI log. Tests pass their own.
    /// </param>
    internal static int Run(string[] args, string? basePath = null, Action<string>? recordFailure = null) =>
        CliOptionParser.RunParsed(args, UsageText, ParseArguments, parsed => parsed.Error,
            parsed => Configure(parsed.ServiceName!, basePath ?? AppContext.BaseDirectory, recordFailure ?? WriteToEventLog));

    private static int Configure(string serviceName, string basePath, Action<string> recordFailure)
    {
        var errors = new List<string>();
        void Log(string message)
        {
            if (message.StartsWith("Error:", StringComparison.Ordinal))
            {
                Console.Error.WriteLine(message);
                errors.Add(message);
            }
            else
            {
                Console.WriteLine(message);
            }
        }

        var lifecycle = ReadLifecycle(basePath, Log, out var configError);
        var ok = configError is null && ServiceRecoveryConfigurator.Configure(serviceName, lifecycle, Log);
        if (configError is not null)
        {
            Log(configError);
        }

        foreach (var message in errors)
        {
            recordFailure(message);
        }

        return ok ? 0 : 1;
    }

    /// <summary>Each scalar <c>Service</c> key with what it must hold, for the structured-value check.</summary>
    private static readonly (string Key, string Expected)[] ScalarChecks =
    [
        (ConfigKeys.Service.StopTimeout, "a duration such as 30s"),
        (ConfigKeys.Service.DelayedAutoStart, "true or false"),
    ];

    /// <summary>
    /// The SCM settings from <c>Service</c> in the installed config. Null (failure actions only) when the
    /// config cannot be read: a half-written file must not clear dependencies an operator set. A value that is
    /// present but unusable - a malformed dependency list, a non-numeric or out-of-range timeout - is an error instead, so it
    /// fails the custom action rather than being silently ignored.
    /// </summary>
    internal static ServiceLifecycleOptions? ReadLifecycle(string basePath, Action<string> log, out string? error)
    {
        error = null;
        var jenkins = InstalledConfig.TryReadJenkinsSection(
            basePath,
            readError => log($"Warning: {readError} {ConfigKeys.Service.Name} was not applied; only the failure actions are."));
        if (jenkins is null)
        {
            return null;
        }

        var serviceSection = jenkins.GetSection(ConfigKeys.Service.Name);
        // The binder leaves a scalar property at its default when the config holds an object or list there
        // (it does not throw), so a structured value would be silently ignored: refuse it by name instead.
        foreach (var (key, expected) in ScalarChecks)
        {
            if (serviceSection.GetSection(key).GetChildren().Any())
            {
                error = $"Error: {ConfigKeys.Service.Name}:{key} must be {expected}, not a list or object. Nothing was changed.";
                return null;
            }
        }

        // The list binder skips a scalar (and reads an object's values as if they were entries): refuse both.
        var dependencies = serviceSection.GetSection(ConfigKeys.Service.Dependencies);
        if (dependencies.Value is not null
            || dependencies.GetChildren().Any(entry => !int.TryParse(entry.Key, out _)))
        {
            error = $"Error: {ConfigKeys.Service.DependenciesPath} must be a list of service names, "
                    + "such as [\"Tcpip\", \"Dnscache\"]. Nothing was changed.";
            return null;
        }

        WindowsServiceSettings settings;
        try
        {
            settings = serviceSection.Get<WindowsServiceSettings>() ?? new WindowsServiceSettings();
        }
        catch (InvalidOperationException)
        {
            // The binder's message quotes the offending value; name the section instead.
            error = $"Error: {ConfigKeys.Service.Name} holds a value of the wrong type "
                    + "(StopTimeout is a duration such as 30s, DelayedAutoStart true or false). Nothing was changed.";
            return null;
        }

        var lifecycle = ServiceLifecycle.FromSettings(settings, out var parseError);
        if (lifecycle is null)
        {
            error = $"Error: {parseError} Nothing was changed.";
        }

        return lifecycle;
    }

    /// <summary>Short aliases for this command's options (<c>--s</c> for <c>--service</c>).</summary>
    internal static readonly CliAliases Aliases = new(["--service"]);

    /// <summary>Parses <c>--service</c>, defaulting to the name the installer registers.</summary>
    internal static (string? ServiceName, string? Error) ParseArguments(string[] args)
    {
        var (values, error) = CliOptionParser.ParseValues(args, Name, Aliases, "--service");
        if (values is null)
        {
            return (null, error);
        }

        var serviceName = values.TryGetValue("--service", out var given) ? CliCommands.TrimQuoted(given) : DefaultServiceName;

        return string.IsNullOrWhiteSpace(serviceName)
            ? (null, "Error: --service requires a non-empty value.")
            : (serviceName, null);
    }

    // The source exists once any install has run update-secret as SYSTEM.
    private static void WriteToEventLog(string message) =>
        EventLogSourceInstaller.TryWriteError($"configure-recovery failed. {message}");
}
