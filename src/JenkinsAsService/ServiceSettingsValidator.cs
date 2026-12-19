// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// Validates the mandatory <see cref="ServiceSettings"/> required to start the agent: the controller URL
/// (present, parseable, with an explicit non-default port) and a non-empty secret, plus the proxy settings
/// (a parseable explicit <c>Connection:Proxy</c>, and proxy credentials only with one) and the format of the
/// native JVM settings (<c>Agent:MaxHeap</c>, <c>Agent:Encoding</c>) and the native remoting settings
/// (<c>Agent:InternalDir</c>, <c>Agent:NoReconnectAfter</c>, the agent folders, <c>Connection:Tunnel</c>), the
/// connection endpoint and trust settings (<see cref="AgentConnectionOptions"/>), the remoting log files, the
/// agent's resource limits and <c>Jenkins:Remoting</c>. In <c>Connection:Mode = Ssh</c> only what that mode reads
/// is checked: the data folder, the stop timeout, <c>Recovery:MaxRetries</c> and <c>Logging:RetainedLogs</c>.
/// </summary>
internal static class ServiceSettingsValidator
{
    internal static void Validate(ServiceSettings settings)
    {
        if (settings.Connection.Mode == ConnectionMode.Ssh)
        {
            // The controller starts the agent over SSH: nothing here reads the URL, the secret or the inbound
            // agent's settings, so a stale value left in them from an Inbound install must not stop the service. A value
            // of the wrong type is still refused before this (ConfigValueTypes): that is a broken file in either mode.
            // The data folder still holds the service's logs.
            if (DataPaths.DataDirectoryProblem(settings.Agent.DataDirectory) is { } sshDataDirectoryProblem)
            {
                throw new InvalidOperationException(sshDataDirectoryProblem);
            }

            ValidateServiceSettings(settings);
            return;
        }

        if (string.IsNullOrWhiteSpace(settings.Connection.Url))
        {
            throw new InvalidOperationException($"'{ConfigKeys.Connection.UrlPath}' is a mandatory field.");
        }

        if (string.IsNullOrWhiteSpace(settings.Secret.Value))
        {
            throw new InvalidOperationException($"'{ConfigKeys.Secret.ValuePath}' is a mandatory field.");
        }

        // Validate the URL format up front with a friendly message (consistent with the other checks),
        // rather than letting a raw UriFormatException surface later from the worker/HTTP client. The rule
        // itself lives in ControllerUrl, shared with update-secret's verification before the value is written.
        var problem = ControllerUrl.Check(settings.Connection.Url);
        if (problem != ControllerUrl.Problem.None)
        {
            throw new InvalidOperationException(
                $"{ConfigKeys.Connection.UrlPath} {ControllerUrl.Describe(problem)}. Example: {ControllerUrl.Example}");
        }

        ValidateProxy(settings.Connection);

        if (!CertificateThumbprintValidator.IsValid(settings.Connection.ControllerCertThumbprint))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Connection.ControllerCertThumbprintPath}' must be {CertificateThumbprintValidator.Format}. " +
                "Leave it empty not to pin the agent.jar download.");
        }

        if (DataPaths.DataDirectoryProblem(settings.Agent.DataDirectory) is { } dataDirectoryProblem)
        {
            throw new InvalidOperationException(dataDirectoryProblem);
        }

        // The JVM options behind these are built at every agent start; a bad value fails here, once, with the
        // setting named, instead of as a JVM that refuses to start and a watchdog restarting it forever.
        // The value itself is not echoed (see CLAUDE.md: messages name the setting and say why).
        if (!AgentJvmOptions.IsValidMaxHeap(settings.Agent.MaxHeap))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.MaxHeapPath}' must be {AgentJvmOptions.MaxHeapFormat}. Leave it empty for the JVM default.");
        }

        if (!AgentJvmOptions.IsValidEncoding(settings.Agent.Encoding))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.EncodingPath}' must be {AgentJvmOptions.EncodingFormat}. Leave it empty for the JVM default.");
        }

        ValidateRemoting(settings);
        ValidateConnectionOptions(settings.Connection, settings.Agent.UseWindowsTrustStore);
        ValidateAgentLogging(settings.Agent);
        ValidateResourceLimits(settings.Agent);
        ValidateJarUpdate(settings.Agent);
        ValidateRemotingProperties(settings.Remoting);
        ValidateServiceSettings(settings);
    }

    // What both modes read besides the data folder: the service's stop timeout, recovery and log retention.
    private static void ValidateServiceSettings(ServiceSettings settings)
    {
        if (!ServiceLifecycle.IsValidStopTimeoutSeconds(settings.Service.StopTimeoutSeconds))
        {
            throw new InvalidOperationException(ServiceLifecycle.StopTimeoutProblem);
        }

        if (!RecoverySettings.IsValidMaxRetries(settings.Recovery.MaxRetries))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Recovery.MaxRetriesPath}' must be {RecoverySettings.MaxRetriesFormat}.");
        }

        if (!LoggingSettings.IsValidRetainedLogs(settings.Logging.RetainedLogs))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Logging.RetainedLogsPath}' must be {LoggingSettings.RetainedLogsFormat} " +
                $"(default {LoggingSettings.DefaultRetainedLogs}).");
        }
    }


    /// <summary>
    /// The warning for a <c>Secret:Mode</c> that leaves the secrets readable by other local accounts, or
    /// <see langword="null"/>. <c>EnvironmentVariable</c> stores the agent secret, and the proxy password, WebSocket
    /// headers and HTTP password with it, as machine environment variables: they live under HKLM, which every local
    /// user can read, and are copied into every process started afterwards. Logged at each service start and printed
    /// by <c>update-secret</c> when it writes that mode; not refused, because existing installs rely on it.
    /// </summary>
    internal static string? SecretModeWarning(SecretMode mode) => mode == SecretMode.EnvironmentVariable
        ? $"'{ConfigKeys.Secret.ModePath}' is EnvironmentVariable: the agent secret (and the proxy password, WebSocket " +
          "headers and HTTP password, when set) are machine environment variables, which every local user and every " +
          "process can read. Use Dpapi, Tpm or CredentialManager unless no one else can log on to this machine."
        : null;

    /// <summary>
    /// The warning for a plain-http <c>Connection:JnlpUrl</c>, or null: the JNLP file the agent fetches from it names
    /// the endpoint and identity to connect to and can carry the agent secret, so on http it can be read and altered
    /// in transit - the exposure the start-up warning on an http <c>Connection:Url</c> names. (HTTP Basic credentials
    /// are refused with a JNLP URL.)
    /// </summary>
    internal static string? JnlpUrlWarning(ConnectionSettings connection) =>
        Uri.TryCreate(connection.JnlpUrl?.Trim(), UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttp
            ? $"'{ConfigKeys.Connection.JnlpUrlPath}' uses http: the JNLP file the agent fetches from it, which names the " +
              "endpoint to connect to and can carry the agent secret, travels unencrypted and can be read or altered. " +
              "Consider HTTPS."
            : null;

    /// <summary>
    /// Why <c>Agent:JvmArguments</c> or <c>Agent:CustomArguments</c> cannot be used, or null. Shared with
    /// <c>update-secret</c>, which refuses to write a value the service would then refuse to start with.
    /// </summary>
    internal static string? ArgumentsProblem(string? jvmArguments, string? customArguments)
    {
        // A quote left open swallows every argument after it into one, silently; most often a quoted folder ending in
        // a backslash, whose \" reads as an escaped quote.
        foreach (var (path, value) in new[]
                 {
                     (ConfigKeys.Agent.JvmArgumentsPath, jvmArguments),
                     (ConfigKeys.Agent.CustomArgumentsPath, customArguments),
                 })
        {
            if (AgentArgumentParser.HasUnclosedQuote(value))
            {
                return $"'{path}' has a double quote that is never closed. A quoted value ending in a backslash needs it "
                       + "doubled (\"D:\\build tmp\\\\\"), since \\\" is an escaped quote.";
            }
        }

        // The service resolves these itself before every start (the folders it checks and protects), so a malformed
        // one is refused here by name rather than failing later as a path error.
        return AgentRemotingOptions.OverridesProblem(
            AgentRemotingOptions.OverridesIn(AgentArgumentParser.Parse(customArguments)));
    }

    /// <summary>
    /// <c>Connection:CaCertificate</c> with <c>Agent:UseWindowsTrustStore</c>, refused at start and by
    /// <c>update-secret</c> before it writes: remoting adds the <c>-cert</c> certificate to a keystore of the JVM's
    /// trust store type, and for Windows-ROOT that is a write into the Windows certificate store, not a private
    /// copy. <see langword="null"/> when the pair is fine.
    /// </summary>
    internal static string? CaCertificateTrustConflict(string? caCertificate, bool useWindowsTrustStore) =>
        !string.IsNullOrWhiteSpace(caCertificate) && useWindowsTrustStore
            ? $"'{ConfigKeys.Connection.CaCertificatePath}' cannot be used with '{ConfigKeys.Agent.UseWindowsTrustStorePath}': " +
              "import the CA into the Windows trust store and clear the certificate, or turn the Windows trust store off."
            : null;

    /// <summary>
    /// The connection settings of #114, #115, #120, #121 and #127: each value's own format, then the combinations
    /// remoting refuses (<see cref="AgentConnectionOptions.Conflict"/>). The protected values (WebSocket headers,
    /// HTTP password) are checked by the worker once resolved.
    /// </summary>
    private static void ValidateConnectionOptions(ConnectionSettings connection, bool useWindowsTrustStore)
    {
        if (!IsValidAgentName(connection.AgentName))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Connection.AgentNamePath}' must be a Jenkins node name: no control characters and none of " +
                $"{AgentNameForbidden}. Leave it empty to use the computer name.");
        }

        if (!AgentConnectionOptions.IsValidDirect(connection.Direct))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Connection.DirectPath}' must be {AgentConnectionOptions.DirectFormat}. " +
                $"Leave it empty to connect through {ConfigKeys.Connection.UrlPath}.");
        }

        if (!AgentConnectionOptions.IsValidInstanceIdentity(connection.InstanceIdentity))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Connection.InstanceIdentityPath}' must be {AgentConnectionOptions.InstanceIdentityFormat}.");
        }

        if (!AgentConnectionOptions.IsValidJnlpUrl(connection.JnlpUrl))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Connection.JnlpUrlPath}' must be {AgentConnectionOptions.JnlpUrlFormat}. " +
                "Leave it empty for the modern connection.");
        }

        if (!AgentConnectionOptions.IsValidHttpUsername(connection.HttpUsername))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Connection.HttpUsernamePath}' must be {AgentConnectionOptions.HttpUsernameFormat}.");
        }

        if (!AgentDirectories.IsValid(connection.CaCertificate))
        {
            throw new InvalidOperationException(FileRule(ConfigKeys.Connection.CaCertificatePath, @"ca\controller-ca.pem"));
        }

        if (CaCertificateTrustConflict(connection.CaCertificate, useWindowsTrustStore) is { } trustConflict)
        {
            throw new InvalidOperationException(trustConflict);
        }

        if (AgentConnectionOptions.Conflict(connection) is { } conflict)
        {
            throw new InvalidOperationException(conflict);
        }
    }

    // The characters Jenkins refuses in a node name (Jenkins.checkGoodName). '@' also matters to remoting itself:
    // a -name argument starting with it is read as a file of arguments.
    private const string AgentNameForbidden = "?*/\\%!@#$^&|<>[]:;";

    /// <summary>Whether <paramref name="name"/> is empty (the computer name is used) or a name Jenkins accepts.</summary>
    internal static bool IsValidAgentName(string? name) =>
        string.IsNullOrWhiteSpace(name)
        || (name.Trim().AsSpan().IndexOfAny(AgentNameForbidden) < 0 && !name.Any(char.IsControl));

    // Agent:RemotingLogFile and Agent:LoggingConfig (#125): file paths, with the agent folders' path rule.
    private static void ValidateAgentLogging(AgentSettings agent)
    {
        if (!AgentDirectories.IsValid(agent.RemotingLogFile))
        {
            throw new InvalidOperationException(FileRule(ConfigKeys.Agent.RemotingLogFilePath, @"logs\remoting.log"));
        }

        if (!AgentDirectories.IsValid(agent.LoggingConfig))
        {
            throw new InvalidOperationException(FileRule(ConfigKeys.Agent.LoggingConfigPath, "remoting-logging.properties"));
        }
    }

    // Agent:PriorityClass, JobMemoryLimitMb and CpuRatePercent (#136).
    private static void ValidateResourceLimits(AgentSettings agent)
    {
        if (!Enum.IsDefined(agent.PriorityClass))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.PriorityClassPath}' must be {AgentJobLimits.PriorityNames}.");
        }

        if (!AgentJobLimits.IsValidMemoryLimit(agent.JobMemoryLimitMb))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.JobMemoryLimitMbPath}' must be " +
                $"{AgentJobLimits.MemoryLimitRange(AgentJobLimits.EffectiveMaxMemoryLimitMb)}.");
        }

        if (!AgentJobLimits.IsValidCpuRate(agent.CpuRatePercent))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.CpuRatePercentPath}' must be {AgentJobLimits.CpuRateFormat}.");
        }
    }

    // Agent:JarCheckIntervalMinutes and JarUpdateIdleMinutes: checked even with AutoUpdateJar off, so turning it on
    // later cannot be what first reveals a bad value.
    private static void ValidateJarUpdate(AgentSettings agent)
    {
        if (!AgentJarUpdate.IsValidCheckInterval(agent.JarCheckIntervalMinutes))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.JarCheckIntervalMinutesPath}' must be {AgentJarUpdate.CheckIntervalFormat}.");
        }

        if (!AgentJarUpdate.IsValidIdle(agent.JarUpdateIdleMinutes))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.JarUpdateIdleMinutesPath}' must be {AgentJarUpdate.IdleFormat}.");
        }
    }

    // Jenkins:Remoting (#119).
    private static void ValidateRemotingProperties(RemotingSettings remoting)
    {
        if (!AgentRemotingProperties.IsValidSocketTimeout(remoting.SocketTimeoutMs))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Remoting.SocketTimeoutMsPath}' must be {AgentRemotingProperties.SocketTimeoutFormat} " +
                $"(default {AgentRemotingProperties.DefaultSocketTimeoutMs}).");
        }
    }

    private static string FileRule(string path, string example) =>
        $"'{path}' must be {AgentDirectories.FileFormat(example)}. Leave it empty for the default.";

    /// <summary>
    /// The native remoting settings: each is checked against what <c>agent.jar</c> itself accepts (see
    /// <see cref="AgentRemotingOptions"/>), so a bad value stops the service here instead of crash-looping the agent.
    /// </summary>
    private static void ValidateRemoting(ServiceSettings settings)
    {
        var agent = settings.Agent;
        if (!AgentRemotingOptions.IsValidInternalDir(agent.InternalDir))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.InternalDirPath}' must be {AgentRemotingOptions.InternalDirFormat}. " +
                "Leave it empty for remoting's default.");
        }

        if (!AgentRemotingOptions.IsValidNoReconnectAfter(agent.NoReconnectAfter))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.NoReconnectAfterPath}' must be {AgentRemotingOptions.NoReconnectAfterFormat}. " +
                "Leave it empty to reconnect for ever.");
        }

        foreach (var (path, value) in new[]
                 {
                     (ConfigKeys.Agent.JarCacheDirectoryPath, agent.JarCacheDirectory),
                     (ConfigKeys.Agent.TempDirectoryPath, agent.TempDirectory),
                     (ConfigKeys.Agent.HomeDirectoryPath, agent.HomeDirectory),
                 })
        {
            if (!AgentDirectories.IsValid(value))
            {
                throw new InvalidOperationException(
                    $"'{path}' must be {AgentDirectories.FolderFormat}. Leave it empty for the default.");
            }
        }

        if (ArgumentsProblem(agent.JvmArguments, agent.CustomArguments) is { } argumentsProblem)
        {
            throw new InvalidOperationException(argumentsProblem);
        }

        var tunnel = settings.Connection.Tunnel;
        if (!AgentRemotingOptions.IsValidTunnel(tunnel))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Connection.TunnelPath}' must be {AgentRemotingOptions.TunnelFormat}. Leave it empty for no tunnel.");
        }

        if (AgentRemotingOptions.TunnelConflict(tunnel, settings.Connection.Method) is { } conflict)
        {
            throw new InvalidOperationException(conflict);
        }
    }

    /// <summary>
    /// An explicit <c>Connection:Proxy</c> must parse (it now also feeds the agent's JVM flags, so a bad value
    /// must stop the service rather than look like an unreachable controller), and the proxy credentials follow
    /// <see cref="ProxyCredentialRules"/>. The resolved password is checked by the worker after decryption.
    /// </summary>
    private static void ValidateProxy(ConnectionSettings connection)
    {
        if (ProxyResolver.ClassifyMode(connection.Proxy) == ProxyMode.Explicit)
        {
            ProxyResolver.ParseAddress(connection.Proxy); // throws InvalidOperationException with the reason
        }

        var problem = ProxyCredentialRules.CheckSettings(
            connection.Proxy, connection.ProxyUsername, !string.IsNullOrWhiteSpace(connection.ProxyPassword));
        if (problem is not null)
        {
            throw new InvalidOperationException(problem);
        }
    }
}
