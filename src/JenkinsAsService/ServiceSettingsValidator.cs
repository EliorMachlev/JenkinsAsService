// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// Validates the mandatory <see cref="ServiceSettings"/> required to start the agent: the controller URL
/// (present, parseable, with an explicit non-default port) and a non-empty secret, plus the proxy settings
/// (a parseable explicit <c>Connection:Proxy</c>, and proxy credentials only with one) and the format of the
/// native JVM settings (<c>Agent:MaxHeap</c>, <c>Agent:Encoding</c>) and the native remoting settings
/// (<c>Agent:InternalDir</c>, <c>Agent:NoReconnectAfter</c>, the agent folders, <c>Connection:Tunnel</c>), the
/// connection endpoint and trust settings (<see cref="AgentConnectionOptions"/>), the remoting log files, the
/// agent's resource limits and <c>Jenkins:Remoting</c>.
/// </summary>
internal static class ServiceSettingsValidator
{
    internal static void Validate(ServiceSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.Connection.Url))
        {
            throw new InvalidOperationException("'Connection:Url' is a mandatory field.");
        }

        if (string.IsNullOrWhiteSpace(settings.Secret.Value))
        {
            throw new InvalidOperationException("'Secret:Value' is a mandatory field.");
        }

        // Validate the URL format up front with a friendly message (consistent with the other checks),
        // rather than letting a raw UriFormatException surface later from the worker/HTTP client. The rule
        // itself lives in ControllerUrl, shared with update-secret's verification before the value is written.
        var problem = ControllerUrl.Check(settings.Connection.Url);
        if (problem != ControllerUrl.Problem.None)
        {
            throw new InvalidOperationException(
                $"Connection:Url {ControllerUrl.Describe(problem)}. Example: {ControllerUrl.Example}");
        }

        ValidateProxy(settings.Connection);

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
                $"'{ConfigKeys.Agent.MaxHeapPath}' must be a whole number followed by k, m, g or t (e.g. 512m or 1g), " +
                "at least 2m. Leave it empty for the JVM default.");
        }

        if (!AgentJvmOptions.IsValidEncoding(settings.Agent.Encoding))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.EncodingPath}' must be a charset name such as UTF-8 (letters, digits and . : _ + -, " +
                "starting with a letter or digit). Leave it empty for the JVM default.");
        }

        ValidateRemoting(settings);
        ValidateConnectionOptions(settings.Connection, settings.Agent.UseWindowsTrustStore);
        ValidateAgentLogging(settings.Agent);
        ValidateResourceLimits(settings.Agent);
        ValidateRemotingProperties(settings.Remoting);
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
        if (!AgentConnectionOptions.IsValidDirect(connection.Direct))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Connection.DirectPath}' must be HOST:PORT (or [IPv6]:PORT) with a port of 1-65535. " +
                "Leave it empty to connect through Connection:Url.");
        }

        if (!AgentConnectionOptions.IsValidInstanceIdentity(connection.InstanceIdentity))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Connection.InstanceIdentityPath}' must be the controller's instance identity: the base64 " +
                "RSA public key shown at /instance-identity/ (one line, no spaces).");
        }

        if (!AgentConnectionOptions.IsValidJnlpUrl(connection.JnlpUrl))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Connection.JnlpUrlPath}' must be an absolute http(s) URL without credentials, e.g. " +
                "https://ci.example.com:8443/computer/NAME/jenkins-agent.jnlp. Leave it empty for the modern connection.");
        }

        if (!AgentConnectionOptions.IsValidHttpUsername(connection.HttpUsername))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Connection.HttpUsernamePath}' must not contain a colon or control characters.");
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
                $"'{ConfigKeys.Agent.PriorityClassPath}' must be Normal, BelowNormal or Idle.");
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
                $"'{ConfigKeys.Agent.CpuRatePercentPath}' must be 0 (no cap) or 1-100 (percent of the machine).");
        }
    }

    // Jenkins:Remoting (#119).
    private static void ValidateRemotingProperties(RemotingSettings remoting)
    {
        if (!AgentRemotingProperties.IsValidSocketTimeout(remoting.SocketTimeoutMs))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Remoting.SocketTimeoutMsPath}' must be a positive number of milliseconds " +
                $"(default {AgentRemotingProperties.DefaultSocketTimeoutMs}).");
        }
    }

    private static string FileRule(string path, string example) =>
        $"'{path}' must be a file under the data directory (e.g. {example}) or a fully qualified path, without " +
        "\" < > | * ? and without .. climbing out of the data directory. Leave it empty for the default.";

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
                $"'{ConfigKeys.Agent.InternalDirPath}' must be one folder name of letters, digits and . _ - (not . or ..), " +
                "at most 64 characters. Leave it empty for remoting's default.");
        }

        if (!AgentRemotingOptions.IsValidNoReconnectAfter(agent.NoReconnectAfter))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.NoReconnectAfterPath}' must be a duration of at least one minute: a whole " +
                "number with a unit (ns, ms, s, m, h or d, e.g. 10m) or ISO-8601 (e.g. PT10M). Leave it empty to " +
                "reconnect for ever.");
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
                    $"'{path}' must be a folder under the data directory (e.g. temp) or a fully qualified path " +
                    "(e.g. D:\\agent\\temp), without \" < > | * ? and without .. climbing out of the data directory. " +
                    "Leave it empty for the default.");
            }
        }

        // The service resolves these itself before every start (the folders it checks and protects), so a malformed
        // one is refused here by name rather than failing later as a path error.
        if (AgentRemotingOptions.OverridesProblem(
                AgentRemotingOptions.OverridesIn(AgentArgumentParser.Parse(agent.CustomArguments))) is { } overrideProblem)
        {
            throw new InvalidOperationException(overrideProblem);
        }

        var tunnel = settings.Connection.Tunnel;
        if (!AgentRemotingOptions.IsValidTunnel(tunnel))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Connection.TunnelPath}' must be HOST:PORT, HOST: or :PORT (or [IPv6]:PORT), with a port " +
                "of 1-65535. Leave it empty for no tunnel.");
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
