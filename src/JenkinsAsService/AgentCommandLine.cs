// Copyright (c) 2024 All rights reserved

using System.Diagnostics;

namespace JenkinsAsService;

/// <summary>
/// Everything the agent launch is built from, resolved once at service start by the worker (#166 D11). Immutable:
/// only the transport changes between launches, and it is passed to <see cref="AgentCommandLine.Build"/>.
/// </summary>
internal sealed record AgentLaunchInputs(
    string DataDir,
    string AgentDir,
    string WorkDir,
    string JavaExe,
    int? JavaMajor,
    string AgentName,
    AgentFolderResolver Folders,
    IReadOnlyList<string> UserJvmArguments,
    IReadOnlyList<string> CustomArguments,
    string? CaCertificatePath,
    string? RemotingLogFile,
    string? LoggingConfigFile,
    AgentEndpoint Endpoint,
    ConnectionMethod TransportMethod,
    AgentJvmPlan JvmPlan);

/// <summary>
/// Builds the java.exe command line and environment for one agent launch (#166 D11), and writes the launch files
/// it references: the secret, CA certificate, WebSocket header, HTTP credential, proxy credential and trust store
/// password argument files (<see cref="AgentSecretFile"/>, ACL-restricted, deleted by the worker at start, stop and exit). Secrets
/// reach the agent only through those files unless <c>Inbound:SecretViaFile</c> is off, and the logged command line is
/// redacted.
/// </summary>
internal sealed class AgentCommandLine
{
    private const string JarFilename = AgentJar.FileName;

    // ─── java.exe argument names (agent.jar's own are in AgentRemotingOptions) ─
    private const string ArgJar = "-jar";

    // ─── Child-process environment ────────────────────────────────────────────
    private const string TempVariable = "TEMP";
    private const string TmpVariable = "TMP";

    private const string SecretFileArgPrefix = "@";
    private const string UrlPathSeparator = "/";
    private const char TrailingSlash = '/';

    private readonly ServiceSettings _settings;
    private readonly AgentLaunchInputs _inputs;
    private readonly AgentConnectionSecrets _secrets;
    private readonly ILogger _logger;

    // The transport of the launch being built; set by Build.
    private ConnectionMethod _effectiveMethod;

    // Jvm:Arguments conflicts are said once per service run: the settings are startup-only.
    private bool _jvmOptionConflictsLogged;

    // The same for a replaced http_proxy port: the environment is built for each check and launch.
    private bool _proxyPortReplacedLogged;

    public AgentCommandLine(ServiceSettings settings, AgentLaunchInputs inputs, AgentConnectionSecrets secrets, ILogger logger)
    {
        _settings = settings;
        _inputs = inputs;
        _secrets = secrets;
        _logger = logger;
    }

    /// <summary>The start info for one launch, on <paramref name="effectiveMethod"/>; writes its launch files.</summary>
    public ProcessStartInfo Build(ConnectionMethod effectiveMethod)
    {
        _effectiveMethod = effectiveMethod;
        var jarPath = Path.Combine(_inputs.AgentDir, JarFilename);
        // Trimmed as Uri.TryCreate trims it when the URL is validated, probed and used for the download: a stray space
        // would otherwise reach remoting's -url and fail every controller request.
        var normalizedUrl = $"{_settings.Url.Trim().TrimEnd(TrailingSlash)}{UrlPathSeparator}";

        var psi = new ProcessStartInfo(_inputs.JavaExe)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            WorkingDirectory = _inputs.WorkDir
        };

        AddAgentArguments(psi, jarPath, normalizedUrl);

        ApplyEnvironment(psi.Environment);

        LogLaunchCommand(psi);
        return psi;
    }

    /// <summary>The environment the agent is launched with, for checks that must see what it sees.</summary>
    internal IDictionary<string, string?> AgentEnvironment()
    {
        var environment = new ProcessStartInfo().Environment; // the service's own, as a launch starts from
        ApplyEnvironment(environment);
        return environment;
    }

    internal void ApplyEnvironment(IDictionary<string, string?> environment)
    {
        // Strip the inherited service environment so build secrets can't leak into untrusted pipeline
        // scripts running inside the agent. UseShellExecute = false pre-populates psi.Environment with
        // the parent block; we deny-by-default and keep only what Java + tooling need.
        if (_settings.Environment.Sanitize)
        {
            EnvironmentSanitizer.Apply(environment, _settings.Environment.Allowed);
        }

        // Whatever the sanitizer keeps: the variables this service's own secrets live in are never the agent's.
        RemoveSecretVariables(environment, _settings);

        // After the sanitizer, so the build steps the agent starts use Folders:Temp whatever it keeps.
        if (_inputs.Folders.TempDir is { } tempDir)
        {
            environment[TempVariable] = tempDir;
            environment[TmpVariable] = tempDir;
        }

        // After the sanitizer too, so a sanitized environment still carries it (#119).
        if (_inputs.JvmPlan.NoProxyHost is { } noProxyHost)
        {
            SetNoProxy(environment, noProxyHost);
        }

        AgentProxyPorts.Complete(environment, LogProxyPortReplaced);
    }

    private void LogProxyPortReplaced(string value, int port)
    {
        if (!_proxyPortReplacedLogged)
        {
            _proxyPortReplacedLogged = true;
            _logger.ProxyVariablePortReplaced(value, port);
        }
    }

    private void AddAgentArguments(ProcessStartInfo psi, string jarPath, string normalizedUrl)
    {
        // JVM options must precede -jar: after it the JVM passes everything to the agent as program arguments.
        // The derived network flags first (AgentProxyJvmOptions has already dropped any group the operator sets by
        // hand), then the native settings (MaxHeap, OnOutOfMemory, Encoding), then the
        // operator's Jvm:Arguments; an option both would set is emitted once, from Jvm:Arguments.
        foreach (var arg in _inputs.JvmPlan.Arguments)
        {
            psi.ArgumentList.Add(arg);
        }

        if (_inputs.JvmPlan.PassProxyCredentials)
        {
            psi.ArgumentList.Add(ResolveProxyCredentialsArgument());
        }

        if (_inputs.JvmPlan.PassTrustStorePassword)
        {
            psi.ArgumentList.Add(WriteLaunchFile(AgentSecretFile.TrustStorePasswordFileName,
                AgentProxyJvmOptions.TrustStorePasswordArgumentFile(_secrets.TrustStorePassword)));
        }

        var jvm = BuildJvmOptions(_inputs.UserJvmArguments);
        foreach (var arg in jvm.Arguments)
        {
            psi.ArgumentList.Add(arg);
        }

        foreach (var arg in _inputs.UserJvmArguments)
        {
            psi.ArgumentList.Add(arg);
        }

        // Decode the agent's output in the charset the options above made it write; left at the default when
        // no encoding is configured or Jvm:Arguments overrode one of its options (then it is not ours to know).
        if (AgentJvmOptions.ResolveOutputEncoding(jvm.OutputEncoding) is { } outputEncoding)
        {
            psi.StandardOutputEncoding = outputEncoding;
            psi.StandardErrorEncoding = outputEncoding;
        }

        psi.ArgumentList.Add(ArgJar);
        psi.ArgumentList.Add(jarPath);
        AddEndpointArguments(psi, normalizedUrl);
        psi.ArgumentList.Add(AgentRemotingOptions.WorkDirOption);
        psi.ArgumentList.Add(_inputs.WorkDir);
        AddRemotingArguments(psi);
        AddLoggingArguments(psi);

        if (_inputs.CaCertificatePath is not null)
        {
            psi.ArgumentList.Add(AgentConnectionOptions.CertOption);
            psi.ArgumentList.Add(WriteLaunchFile(AgentSecretFile.CertificateArgsFileName,
                AgentConnectionOptions.CertificateArgumentFile(_inputs.CaCertificatePath)));
        }

        if (_effectiveMethod == ConnectionMethod.WebSocket)
        {
            psi.ArgumentList.Add(AgentRemotingOptions.WebSocketOption);
            if (_secrets.WebSocketHeaders.Count > 0)
            {
                // Secrets: an access-restricted argument file the agent's parser expands, never argv.
                psi.ArgumentList.Add(WriteLaunchFile(AgentSecretFile.WebSocketHeadersFileName,
                    AgentConnectionOptions.WebSocketHeadersArgumentFile(_secrets.WebSocketHeaders)));
            }
        }
        else
        {
            if (!string.IsNullOrWhiteSpace(_settings.Inbound.Tunnel))
            {
                // Direct TCP only: remoting refuses -tunnel together with -webSocket (Auto alternates the two).
                psi.ArgumentList.Add(AgentRemotingOptions.TunnelOption);
                psi.ArgumentList.Add(_settings.Inbound.Tunnel.Trim());
            }

            if (_secrets.HasHttpCredentials)
            {
                // Direct TCP only as well: remoting refuses -credentials together with -webSocket.
                psi.ArgumentList.Add(WriteLaunchFile(AgentSecretFile.HttpCredentialsFileName,
                    AgentConnectionOptions.CredentialsArgumentFile(_settings.HttpAuth.Username, _secrets.HttpPassword)));
            }
        }

        // In Auto mode the watchdog owns reconnection. Without -noReconnect the Java agent retries a failed
        // handshake internally forever, so the process never exits — and ApplyAutoTransportFallback (which
        // fires only on a real exit) can never flip WebSocket ↔ direct-TCP, pinning a broken transport. With
        // it, a fast handshake failure exits the process, is counted as a crash, and triggers the fallback.
        // Fixed transports keep the agent's own faster internal reconnect (no alternate transport to try).
        if (AgentTransport.UsesWatchdogReconnect(_inputs.TransportMethod))
        {
            psi.ArgumentList.Add(AgentRemotingOptions.NoReconnectOption);
        }
        else if (!string.IsNullOrWhiteSpace(_settings.Remoting.NoReconnectAfter))
        {
            // A fixed transport keeps remoting's own reconnect loop; this bounds it, after which the agent exits
            // and the watchdog restarts it like any other exit.
            psi.ArgumentList.Add(AgentRemotingOptions.NoReconnectAfterOption);
            psi.ArgumentList.Add(_settings.Remoting.NoReconnectAfter.Trim());
        }

        foreach (var arg in _inputs.CustomArguments)
        {
            psi.ArgumentList.Add(arg);
        }
    }

    // Where the agent connects (#114, #115): -url (the default), -direct with -instanceIdentity, or the legacy
    // -jnlpUrl, which forbids -name (the JNLP file names the agent) and takes its URL from the controller instead.
    private void AddEndpointArguments(ProcessStartInfo psi, string normalizedUrl)
    {
        var inbound = _settings.Inbound;
        switch (_inputs.Endpoint)
        {
            case AgentEndpoint.Direct:
                psi.ArgumentList.Add(AgentConnectionOptions.DirectOption);
                psi.ArgumentList.Add(inbound.Direct.Trim());
                psi.ArgumentList.Add(AgentConnectionOptions.InstanceIdentityOption);
                psi.ArgumentList.Add(inbound.InstanceIdentity.Trim());
                break;
            case AgentEndpoint.JnlpUrl:
                psi.ArgumentList.Add(AgentConnectionOptions.JnlpUrlOption);
                psi.ArgumentList.Add(inbound.JnlpUrl.Trim());
                break;
            default:
                psi.ArgumentList.Add(AgentRemotingOptions.UrlOption);
                psi.ArgumentList.Add(normalizedUrl);
                break;
        }

        psi.ArgumentList.Add(AgentRemotingOptions.SecretOption);
        psi.ArgumentList.Add(ResolveSecretArgument());
        if (_inputs.Endpoint != AgentEndpoint.JnlpUrl)
        {
            psi.ArgumentList.Add(AgentRemotingOptions.NameOption);
            psi.ArgumentList.Add(_inputs.AgentName);
        }
    }

    // -agentLog and -loggingConfig (#125).
    private void AddLoggingArguments(ProcessStartInfo psi)
    {
        if (_inputs.RemotingLogFile is not null)
        {
            psi.ArgumentList.Add(RemotingLog.AgentLogOption);
            psi.ArgumentList.Add(_inputs.RemotingLogFile);
        }

        if (_inputs.LoggingConfigFile is not null)
        {
            psi.ArgumentList.Add(RemotingLog.LoggingConfigOption);
            psi.ArgumentList.Add(_inputs.LoggingConfigFile);
        }
    }

    // Writes one of the launch argument files (ACL-restricted like the secret file) and returns its @argument.
    private string WriteLaunchFile(string fileName, string content) =>
        SecretFileArgPrefix + AgentSecretFile.Write(_inputs.DataDir, fileName, content);

    // The work-directory options of agent.jar: -internalDir, -failIfWorkDirIsMissing and -jar-cache.
    private void AddRemotingArguments(ProcessStartInfo psi)
    {
        if (!string.IsNullOrWhiteSpace(_settings.Folders.Internal))
        {
            psi.ArgumentList.Add(AgentRemotingOptions.InternalDirOption);
            psi.ArgumentList.Add(_settings.Folders.Internal.Trim());
        }

        if (_settings.Remoting.FailIfWorkDirIsMissing)
        {
            psi.ArgumentList.Add(AgentRemotingOptions.FailIfWorkDirIsMissingOption);
        }

        if (_inputs.Folders.JarCacheDir is { } jarCacheDir)
        {
            psi.ArgumentList.Add(AgentRemotingOptions.JarCacheOption);
            psi.ArgumentList.Add(jarCacheDir);
        }
    }

    private JvmOptions BuildJvmOptions(IReadOnlyList<string> userJvmArguments)
    {
        // Prepared (created, ACL-restricted, pruned to the newest dumps) before every start, so the folder the
        // JVM is pointed at exists and a crash loop cannot fill the disk with dumps. Null when the folder is not
        // trusted, which turns dumps off for the run (Build emits nothing without a folder).
        var heapDumpDirectory = _settings.Jvm.HeapDumpOnOutOfMemory
            ? HeapDumpDirectory.Prepare(_inputs.DataDir, msg => _logger.RelayedWarning(msg))
            : null;
        if (!_settings.Jvm.HeapDumpOnOutOfMemory)
        {
            // Switched off: dumps from earlier runs hold the agent's heap (and its secret), so do not leave them.
            HeapDumpDirectory.Clear(_inputs.DataDir, msg => _logger.RelayedWarning(msg));
        }

        var jvm = AgentJvmOptions.Build(
            _settings.Jvm, _inputs.JavaMajor, heapDumpDirectory, userJvmArguments, _inputs.Folders.TempDir, _inputs.Folders.HomeDir, _settings.Remoting);

        // Once per service run: the settings are startup-only, so every restart would repeat the same lines.
        if (!_jvmOptionConflictsLogged)
        {
            _jvmOptionConflictsLogged = true;
            foreach (var conflict in jvm.Conflicts)
            {
                _logger.SettingOverriddenByFlag(conflict.Setting, conflict.Flag, ConfigKeys.Jvm.ArgumentsPath);
            }
        }

        return jvm;
    }

    /// <summary>
    /// A secret stored as <c>env:NAME</c> (<see cref="SecretMode.EnvironmentVariable"/>) is a machine variable, which
    /// the service inherits like any other. The resolver reads it from the machine store, so the agent never needs
    /// it; passed on, every build step could read the secret the launch files keep off the command line. Removed even
    /// with sanitization off or the name allow-listed. Names compare case-insensitively, as Windows does.
    /// </summary>
    internal static void RemoveSecretVariables(IDictionary<string, string?> environment, ServiceSettings settings)
    {
        var names = ProtectedSetting.All.Select(p => p.StoredValue(settings))
            .Prepend(settings.Secret)
            .Select(SecretReference.Parse)
            .Where(r => r.Mode == SecretMode.EnvironmentVariable && !r.IsEmpty)
            .Select(r => r.Payload.Trim())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var key in environment.Keys.Where(names.Contains).ToList())
        {
            environment.Remove(key);
        }
    }

    /// <summary>
    /// Adds the controller host to the agent's <c>NO_PROXY</c>, keeping an inherited value's entries. Remoting reads
    /// <c>no_proxy</c> before <c>NO_PROXY</c>; the names are one variable on Windows, but every spelling is folded
    /// into one here so the block never carries two that disagree.
    /// </summary>
    internal static void SetNoProxy(IDictionary<string, string?> environment, string host)
    {
        var names = environment.Keys
            .Where(k => k.Equals(AgentProxyJvmOptions.NoProxyVariable, StringComparison.OrdinalIgnoreCase)).ToList();
        var existing = names
            .OrderBy(k => k.Equals(AgentProxyJvmOptions.NoProxyVariableLower, StringComparison.Ordinal) ? 0 : 1)
            .Select(k => environment[k])
            .FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));
        foreach (var name in names)
        {
            environment.Remove(name);
        }

        environment[AgentProxyJvmOptions.NoProxyVariable] = AgentProxyJvmOptions.MergeNoProxy(existing, host);
    }

    // Logs the full java command line at Debug level for diagnostics, with the resolved secret redacted.
    private void LogLaunchCommand(ProcessStartInfo psi)
    {
        if (!_logger.IsEnabled(LogLevel.Debug))
        {
            return;
        }

        var command = SecretRedactor.Redact(
            $"{psi.FileName} {string.Join(' ', psi.ArgumentList)}", _secrets.RedactionPatterns);

        _logger.LaunchingAgent(_effectiveMethod, command);
    }

    /// <summary>
    /// Returns the value passed after <c>-secret</c>: either <c>@&lt;file&gt;</c> (default, keeps the secret
    /// off the process command line) or the raw secret when <see cref="InboundSettings.SecretViaFile"/>
    /// is disabled.
    /// </summary>
    private string ResolveSecretArgument()
    {
        if (!_settings.Inbound.SecretViaFile)
        {
            return _secrets.AgentSecret;
        }

        return SecretFileArgPrefix + AgentSecretFile.Write(_inputs.DataDir, _secrets.AgentSecret);
    }

    /// <summary>
    /// Returns <c>@&lt;file&gt;</c>: a java argument file holding <c>-DproxyCredentials=user:password</c>, written
    /// with the secret file's ACL. Always a file, whatever <see cref="InboundSettings.SecretViaFile"/> says: remoting has no
    /// file form for <c>-proxyCredentials</c>, so the alternative is the process table, and every JDK that runs a
    /// current agent (9+) expands argument files. The path is not a secret; the file is deleted at shutdown.
    /// </summary>
    private string ResolveProxyCredentialsArgument()
    {
        return SecretFileArgPrefix + AgentSecretFile.Write(
            _inputs.DataDir, AgentSecretFile.ProxyCredentialsFileName,
            AgentProxyJvmOptions.ProxyCredentialsArgumentFile(_settings.Proxy.Username, _secrets.ProxyPassword));
    }
}
