// Copyright (c) 2024 All rights reserved

using System.Buffers;

namespace JenkinsAsService;

/// <summary>
/// Validates the mandatory <see cref="ServiceSettings"/> required to start the agent: the controller URL
/// (present, parseable, with an explicit non-default port) and a non-empty secret, plus the proxy settings
/// (a parseable explicit <c>Proxy:Url</c>, and proxy credentials only with one) and the format of the
/// native JVM settings (<c>Jvm:MaxHeap</c>, <c>Jvm:Encoding</c>) and the native remoting settings
/// (<c>Folders:Internal</c>, <c>Remoting:NoReconnectAfter</c>, the agent folders, <c>Inbound:Tunnel</c>), the
/// connection endpoint and trust settings (<see cref="AgentConnectionOptions"/>), the remoting log files, the
/// agent's resource limits and <c>Jenkins:Remoting</c>. In <c>Mode = Ssh</c> only what that mode reads
/// is checked: the data folder, the stop timeout, <c>Recovery:MaxRetries</c> and <c>Logging:Retained</c>.
/// </summary>
internal static class ServiceSettingsValidator
{
    internal static void Validate(ServiceSettings settings)
    {
        if (settings.Mode == ConnectionMode.Ssh)
        {
            // The controller starts the agent over SSH: nothing here reads the URL, the secret or the inbound
            // agent's settings, so a stale value left in them from an Inbound install must not stop the service. A value
            // of the wrong type is still refused before this (ConfigValueTypes): that is a broken file in either mode.
            // The data folder still holds the service's logs.
            if (DataPaths.DataDirectoryProblem(settings.Folders.Data) is { } sshDataDirectoryProblem)
            {
                throw new InvalidOperationException(sshDataDirectoryProblem);
            }

            ValidateServiceSettings(settings);
            return;
        }

        if (string.IsNullOrWhiteSpace(settings.Url))
        {
            throw new InvalidOperationException($"'{ConfigKeys.Url}' is a mandatory field.");
        }

        if (string.IsNullOrWhiteSpace(settings.Secret))
        {
            throw new InvalidOperationException($"'{ConfigKeys.Secret}' is a mandatory field.");
        }

        // Validate the URL format up front with a friendly message (consistent with the other checks),
        // rather than letting a raw UriFormatException surface later from the worker/HTTP client. The rule
        // itself lives in ControllerUrl, shared with update-secret's verification before the value is written.
        var problem = ControllerUrl.Check(settings.Url);
        if (problem != ControllerUrl.Problem.None)
        {
            throw new InvalidOperationException(
                $"{ConfigKeys.Url} {ControllerUrl.Describe(problem)}. Example: {ControllerUrl.Example}");
        }

        ValidateProxy(settings);

        if (!CertificateThumbprintValidator.IsValid(settings.ControllerCertThumbprint))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.ControllerCertThumbprint}' must be {CertificateThumbprintValidator.Format}. " +
                "Leave it empty not to pin the agent.jar download.");
        }

        if (DataPaths.DataDirectoryProblem(settings.Folders.Data) is { } dataDirectoryProblem)
        {
            throw new InvalidOperationException(dataDirectoryProblem);
        }

        // The JVM options behind these are built at every agent start; a bad value fails here, once, with the
        // setting named, instead of as a JVM that refuses to start and a watchdog restarting it forever.
        // The value itself is not echoed (see CLAUDE.md: messages name the setting and say why).
        if (!AgentJvmOptions.IsValidMaxHeap(settings.Jvm.MaxHeap))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Jvm.MaxHeapPath}' must be {AgentJvmOptions.MaxHeapFormat}. Leave it out for the JVM default.");
        }

        if (!AgentJvmOptions.IsValidEncoding(settings.Jvm.EffectiveEncoding))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Jvm.EncodingPath}' must be {AgentJvmOptions.EncodingFormat}. Use Off for the JVM default.");
        }

        if (AgentArgumentParser.Parse(settings.Jvm.Arguments).Any(a => AgentJvmOptions.LoadsDebugger(a.Trim())))
        {
            throw new InvalidOperationException(DebuggerProblem(ConfigKeys.Jvm.ArgumentsPath));
        }

        ValidateRemoting(settings);
        ValidateTrustStore(settings.EffectiveTrustStore);
        ValidateConnectionOptions(settings);
        ValidateAgentLogging(settings);
        RefuseServiceFileInputs(settings, DataPaths.ComputeDataDirectory(settings.Folders.Data));
        ValidateResourceLimits(settings);
        ValidateJarUpdate(settings);
        ValidateRemotingProperties(settings.Remoting);
        ValidateServiceSettings(settings);
    }

    /// <summary>
    /// Refuses a debugger in a variable Java reads options from, when the agent would be given that variable
    /// (<c>Environment:Sanitize</c> off, or named in <c>Environment:Allowed</c>). Not part of <see cref="Validate"/>:
    /// <c>update-secret</c> runs that in the operator's environment, not the service's.
    /// </summary>
    /// <param name="settings">The settings that decide what the agent is given.</param>
    /// <param name="serviceEnvironment">The service's own environment; not changed.</param>
    internal static void RefuseDebuggerInEnvironment(ServiceSettings settings, IEnumerable<KeyValuePair<string, string?>> serviceEnvironment)
    {
        var passed = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in serviceEnvironment)
        {
            passed[name] = value;
        }

        if (settings.Environment.Sanitize)
        {
            EnvironmentSanitizer.Apply(passed, settings.Environment.Allowed);
        }

        foreach (var name in AgentJvmOptions.OptionVariables)
        {
            if (passed.TryGetValue(name, out var value)
                && AgentArgumentParser.Parse(value?.Replace('\'', '"')).Any(AgentJvmOptions.LoadsDebugger))
            {
                throw new InvalidOperationException(DebuggerProblem($"environment variable {name}"));
            }
        }
    }

    private static string DebuggerProblem(string source) =>
        $"'{source}' attaches a debugger to the agent (jdwp), which lets whoever connects run code as the service " +
        "account. Remove that option.";

    // What both modes read besides the data folder: the service's stop timeout, recovery and log retention.
    private static void ValidateServiceSettings(ServiceSettings settings)
    {
        if (!ServiceLifecycle.IsValidStopTimeout(settings.Service.StopTimeout))
        {
            throw new InvalidOperationException(ServiceLifecycle.StopTimeoutProblem);
        }

        if (!RecoverySettings.IsValidMaxRetries(settings.Recovery.MaxRetries))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Recovery.MaxRetriesPath}' must be {RecoverySettings.MaxRetriesFormat}.");
        }

        if (!CrashedAgentCleanup.IsValidLimit(settings.Recovery.EndOrphansAfter))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Recovery.EndOrphansAfterPath}' must be {CrashedAgentCleanup.LimitFormat} " +
                $"(default {CrashedAgentCleanup.DefaultLimit}).");
        }

        if (!LoggingSettings.IsValidRetained(settings.Logging.Retained))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Logging.RetainedPath}' must be {LoggingSettings.RetainedFormat} " +
                $"(default {LoggingSettings.DefaultRetained}).");
        }
    }


    /// <summary>
    /// The warning for secrets stored as <c>env:</c> (<see cref="SecretMode.EnvironmentVariable"/>), which leaves
    /// them readable by other local accounts, or <see langword="null"/>: machine environment variables live under
    /// HKLM, which every local user can read, and are copied into every process started afterwards. Logged at each
    /// service start and printed by <c>update-secret</c> when it writes that protection; not refused, because existing
    /// installs rely on it.
    /// </summary>
    internal static string? SecretModeWarning(SecretMode mode) => mode == SecretMode.EnvironmentVariable
        ? "A secret is stored as an environment variable (env:): the agent secret, and the proxy password, WebSocket " +
          "headers and HTTP password when set the same way, are machine environment variables, which every local user " +
          "and every process can read. Use dpapi:, tpm: or credman: unless no one else can log on to this machine."
        : null;

    /// <summary><see cref="SecretModeWarning(SecretMode)"/> for every secret <paramref name="settings"/> stores.</summary>
    internal static string? SecretModeWarning(ServiceSettings settings) =>
        ProtectedSetting.All.Select(p => p.StoredValue(settings)).Prepend(settings.Secret)
            .Select(SecretReference.Parse)
            .Any(r => !r.IsEmpty && r.Mode == SecretMode.EnvironmentVariable)
            ? SecretModeWarning(SecretMode.EnvironmentVariable)
            : null;

    /// <summary>
    /// The warning for a plain-http <c>Inbound:JnlpUrl</c>, or null: the JNLP file the agent fetches from it names
    /// the endpoint and identity to connect to and can carry the agent secret, so on http it can be read and altered
    /// in transit - the exposure the start-up warning on an http <c>Url</c> names. (HTTP Basic credentials
    /// are refused with a JNLP URL.)
    /// </summary>
    internal static string? JnlpUrlWarning(ServiceSettings connection) =>
        Uri.TryCreate(connection.Inbound.JnlpUrl?.Trim(), UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttp
            ? $"'{ConfigKeys.Inbound.JnlpUrlPath}' uses http: the JNLP file the agent fetches from it, which names the " +
              "endpoint to connect to and can carry the agent secret, travels unencrypted and can be read or altered. " +
              "Consider HTTPS."
            : null;

    /// <summary>
    /// Why <c>Remoting:Arguments</c> cannot be used, or null. Shared with <c>update-secret</c>, which refuses to write
    /// a value the service would then refuse to start with. The list form (#190) has no quoting, so only the
    /// work-directory options the service resolves itself are judged.
    /// </summary>
    internal static string? ArgumentsProblem(IEnumerable<string?>? remotingArguments) =>
        // The service resolves these itself before every start (the folders it checks and protects), so a malformed
        // one is refused here by name rather than failing later as a path error.
        AgentRemotingOptions.OverridesProblem(
            AgentRemotingOptions.OverridesIn(AgentArgumentParser.Parse(remotingArguments)));

    /// <summary>
    /// Why an argument line supplied as one string (<c>update-secret --custom-args</c>, split into the
    /// <c>Remoting:Arguments</c> list) cannot be split, or null. A quote left open would swallow every argument after
    /// it into one, silently; most often a quoted folder ending in a backslash, whose \" reads as an escaped quote.
    /// </summary>
    internal static string? ArgumentLineProblem(string line) =>
        AgentArgumentParser.HasUnclosedQuote(line)
            ? "has a double quote that is never closed. A quoted value ending in a backslash needs it doubled "
              + "(\"D:\\build tmp\\\\\"), since \\\" is an escaped quote. Nothing was written."
            : null;

    /// <summary>
    /// <c>CaCertificate</c> with a Windows <c>TrustStore:Type</c>, refused at start and by <c>update-secret</c>
    /// before it writes: remoting adds the <c>-cert</c> certificate to a keystore of the JVM's trust store type,
    /// and for a Windows type that is a write into the Windows certificate store, not a private copy.
    /// <see langword="null"/> when the pair is fine.
    /// </summary>
    internal static string? CaCertificateTrustConflict(string? caCertificate, TrustStoreSettings trustStore) =>
        !string.IsNullOrWhiteSpace(caCertificate) && trustStore.For(caCertificate).IsSystemStore
            ? $"'{ConfigKeys.CaCertificate}' cannot be used with '{ConfigKeys.TrustStore.TypePath}' {trustStore.EffectiveType}: " +
              $"import the CA into that store and clear the certificate, or use a file type or {SettingValues.Off}."
            : null;

    /// <summary>
    /// <c>TrustStore</c> (#189): a known type, a file for a file type, a password only for a type that
    /// takes one. The file itself is checked by the worker (<see cref="TrustStoreRules.CheckFile"/>).
    /// </summary>
    internal static void ValidateTrustStore(TrustStoreSettings trustStore)
    {
        if (TrustStoreProblem(trustStore) is { } problem)
        {
            throw new InvalidOperationException(problem);
        }
    }

    /// <summary>
    /// Why the start refuses <paramref name="trustStore"/> (<see cref="ValidateTrustStore"/>), or <see langword="null"/>;
    /// also checked by <c>update-secret</c> before it writes. Pass the store as the start reads it
    /// (<see cref="ServiceSettings.EffectiveTrustStore"/>).
    /// </summary>
    internal static string? TrustStoreProblem(TrustStoreSettings trustStore)
    {
        if (!TrustStoreSettings.IsValidType(trustStore.Type))
        {
            return $"'{ConfigKeys.TrustStore.TypePath}' must be one of {TrustStoreSettings.TypeNames}.";
        }

        if (!AgentDirectories.IsValid(trustStore.Path))
        {
            return FileRule(ConfigKeys.TrustStore.PathPath, @"ca\truststore.p12");
        }

        if (trustStore.IsFile && string.IsNullOrWhiteSpace(trustStore.Path))
        {
            return $"'{ConfigKeys.TrustStore.TypePath}' {trustStore.EffectiveType} reads a file: set '{ConfigKeys.TrustStore.PathPath}'.";
        }

        if (!trustStore.IsFile && !string.IsNullOrWhiteSpace(trustStore.Path))
        {
            return $"'{ConfigKeys.TrustStore.PathPath}' is only read with a file '{ConfigKeys.TrustStore.TypePath}' " +
                   $"({string.Join(", ", TrustStoreSettings.FileTypes)}): clear it or change the type.";
        }

        return !trustStore.TakesPassword && !string.IsNullOrWhiteSpace(trustStore.Password)
            ? $"'{ConfigKeys.TrustStore.PasswordPath}' is only read with a file '{ConfigKeys.TrustStore.TypePath}' " +
              $"({string.Join(", ", TrustStoreSettings.FileTypes)}) or {TrustStoreSettings.Pkcs11}: clear it or change the type."
            : null;
    }

    /// <summary>
    /// The connection settings of #114, #115, #120, #121 and #127: each value's own format, then the combinations
    /// remoting refuses (<see cref="AgentConnectionOptions.Conflict"/>). The protected values (WebSocket headers,
    /// HTTP password) are checked by the worker once resolved.
    /// </summary>
    private static void ValidateConnectionOptions(ServiceSettings connection)
    {
        if (!IsValidAgentName(connection.AgentName))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.AgentName}' must be a Jenkins node name: no control characters and none of " +
                $"{AgentNameForbidden}. Leave it empty to use the computer name.");
        }

        if (!AgentConnectionOptions.IsValidDirect(connection.Inbound.Direct))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Inbound.DirectPath}' must be {AgentConnectionOptions.DirectFormat}. " +
                $"Leave it empty to connect through {ConfigKeys.Url}.");
        }

        if (!Enum.IsDefined(connection.Inbound.DirectProbe))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Inbound.DirectProbePath}' must be {AgentConnectionOptions.DirectProbeNames}.");
        }

        if (!AgentConnectionOptions.IsValidInstanceIdentity(connection.Inbound.InstanceIdentity))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Inbound.InstanceIdentityPath}' must be {AgentConnectionOptions.InstanceIdentityFormat}.");
        }

        if (!AgentConnectionOptions.IsValidJnlpUrl(connection.Inbound.JnlpUrl))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Inbound.JnlpUrlPath}' must be {AgentConnectionOptions.JnlpUrlFormat}. " +
                "Leave it empty for the modern connection.");
        }

        if (!AgentConnectionOptions.IsValidHttpUsername(connection.HttpAuth.Username))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.HttpAuth.UsernamePath}' must be {AgentConnectionOptions.HttpUsernameFormat}.");
        }

        if (!AgentDirectories.IsValid(connection.CaCertificate))
        {
            throw new InvalidOperationException(FileRule(ConfigKeys.CaCertificate, @"ca\controller-ca.pem"));
        }

        if (CaCertificateTrustConflict(connection.CaCertificate, connection.TrustStore) is { } trustConflict)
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
    private static readonly SearchValues<char> AgentNameForbiddenChars = SearchValues.Create(AgentNameForbidden);

    /// <summary>Whether <paramref name="name"/> is empty (the computer name is used) or a name Jenkins accepts.</summary>
    internal static bool IsValidAgentName(string? name) =>
        string.IsNullOrWhiteSpace(name)
        || (!name.AsSpan().Trim().ContainsAny(AgentNameForbiddenChars) && !name.Any(char.IsControl));

    // Remoting:LogFile and Remoting:LoggingConfig (#125): file paths, with the agent folders' path rule.
    private static void ValidateAgentLogging(ServiceSettings agent)
    {
        if (!AgentDirectories.IsValid(agent.Remoting.LogFile))
        {
            throw new InvalidOperationException(FileRule(ConfigKeys.Remoting.LogFilePath, @"logs\remoting.log"));
        }

        if (!AgentDirectories.IsValid(agent.Remoting.LoggingConfig))
        {
            throw new InvalidOperationException(FileRule(ConfigKeys.Remoting.LoggingConfigPath, "remoting-logging.properties"));
        }
    }

    /// <summary>
    /// Refuses a configured input that is one of the files deleted around each launch
    /// (<see cref="AgentSecretFile.LaunchFileNames"/>) or the JVM report, which replaces what is at its name, or that is
    /// inside the service-only folder (agent.pid, which start-up reads and deletes; only the service writes there).
    /// </summary>
    internal static void RefuseServiceFileInputs(ServiceSettings settings, string dataDir)
    {
        var serviceFolder = PathRules.Normalize(DataPaths.ServiceFolderPath(dataDir));
        foreach (var (setting, value) in new[]
                 {
                     (ConfigKeys.Remoting.LoggingConfigPath, settings.Remoting.LoggingConfig),
                     (ConfigKeys.CaCertificate, settings.CaCertificate),
                     (ConfigKeys.TrustStore.PathPath, settings.TrustStore.Path),
                 })
        {
            var path = AgentDirectories.Resolve(dataDir, value);
            var name = AgentSecretFile.LaunchFileAt(dataDir, path)
                ?? (path is not null && PathRules.SamePath(path, Path.Join(dataDir, JavaReport.FileName)) ? JavaReport.FileName : null);
            if (name is not null)
            {
                throw new InvalidOperationException(
                    $"'{setting}' names {name}, a file the service itself writes and replaces; " +
                    "choose another file.");
            }

            if (path is not null && PathRules.IsStrictlyInside(PathRules.Normalize(path), serviceFolder))
            {
                throw new InvalidOperationException(
                    $"'{setting}' is inside {serviceFolder}, the folder the service keeps to itself; choose a file " +
                    "in another folder.");
            }
        }
    }

    // Limits (#136).
    private static void ValidateResourceLimits(ServiceSettings agent)
    {
        if (!Enum.IsDefined(agent.Limits.Priority))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Limits.PriorityPath}' must be {AgentJobLimits.PriorityNames}.");
        }

        if (!AgentJobLimits.IsValidMemoryLimit(agent.Limits.MemoryMb))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Limits.MemoryMbPath}' must be " +
                $"{AgentJobLimits.MemoryLimitRange(AgentJobLimits.EffectiveMaxMemoryLimitMb)}.");
        }

        if (!AgentJobLimits.IsValidCpuRate(agent.Limits.CpuPercent))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Limits.CpuPercentPath}' must be {AgentJobLimits.CpuRateFormat}.");
        }
    }

    // JarUpdate:CheckEvery and IdleFor: checked even with JarUpdate:Enabled off, so turning it on
    // later cannot be what first reveals a bad value.
    private static void ValidateJarUpdate(ServiceSettings agent)
    {
        if (!AgentJarUpdate.IsValidCheckInterval(agent.JarUpdate.CheckEvery))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.JarUpdate.CheckEveryPath}' must be {AgentJarUpdate.CheckIntervalFormat}.");
        }

        if (!AgentJarUpdate.IsValidIdle(agent.JarUpdate.IdleFor))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.JarUpdate.IdleForPath}' must be {AgentJarUpdate.IdleFormat}.");
        }
    }

    // Remoting (#119).
    private static void ValidateRemotingProperties(RemotingSettings remoting)
    {
        if (!AgentRemotingProperties.IsValidSocketTimeout(remoting.SocketTimeout))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Remoting.SocketTimeoutPath}' must be {AgentRemotingProperties.SocketTimeoutFormat} " +
                $"(default {AgentRemotingProperties.DefaultSocketTimeout}).");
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
        var agent = settings;
        if (!AgentRemotingOptions.IsValidInternalDir(agent.Folders.Internal))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Folders.InternalPath}' must be {AgentRemotingOptions.InternalDirFormat}. " +
                "Leave it empty for remoting's default.");
        }

        if (!AgentRemotingOptions.IsValidNoReconnectAfter(agent.Remoting.NoReconnectAfter))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Remoting.NoReconnectAfterPath}' must be {AgentRemotingOptions.NoReconnectAfterFormat}. " +
                "Leave it empty to reconnect for ever.");
        }

        foreach (var (path, value) in new[]
                 {
                     (ConfigKeys.Folders.JarCachePath, agent.Folders.JarCache),
                     (ConfigKeys.Folders.TempPath, agent.Folders.Temp),
                     (ConfigKeys.Folders.HomePath, agent.Folders.Home),
                 })
        {
            if (!AgentDirectories.IsValid(value))
            {
                throw new InvalidOperationException(
                    $"'{path}' must be {AgentDirectories.FolderFormat}. Leave it empty for the default.");
            }
        }

        if (ArgumentsProblem(agent.Remoting.Arguments) is { } argumentsProblem)
        {
            throw new InvalidOperationException(argumentsProblem);
        }

        var tunnel = settings.Inbound.Tunnel;
        if (!AgentRemotingOptions.IsValidTunnel(tunnel))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Inbound.TunnelPath}' must be {AgentRemotingOptions.TunnelFormat}. Leave it empty for no tunnel.");
        }

        if (AgentRemotingOptions.TunnelConflict(tunnel, settings.Inbound.Method) is { } conflict)
        {
            throw new InvalidOperationException(conflict);
        }
    }

    /// <summary>
    /// An explicit <c>Proxy:Url</c> must parse (it now also feeds the agent's JVM flags, so a bad value
    /// must stop the service rather than look like an unreachable controller), and the proxy credentials follow
    /// <see cref="ProxyCredentialRules"/>. The resolved password is checked by the worker after decryption.
    /// </summary>
    private static void ValidateProxy(ServiceSettings connection)
    {
        if (ProxyResolver.ClassifyMode(connection.Proxy.Url) == ProxyMode.Explicit)
        {
            ProxyResolver.ParseAddress(connection.Proxy.Url); // throws InvalidOperationException with the reason
        }

        var problem = ProxyCredentialRules.CheckSettings(
            connection.Proxy.Url, connection.Proxy.Username, !string.IsNullOrWhiteSpace(connection.Proxy.Password));
        if (problem is not null)
        {
            throw new InvalidOperationException(problem);
        }
    }
}
