// Copyright (c) 2024 All rights reserved

using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.Options;

namespace JenkinsAsService;

public sealed class JenkinsAgentWorker : BackgroundService
{
    // ─── Watchdog / recovery timing ───────────────────────────────────────────
    // Defaults for the instance timing fields (_backoffBaseSec / _backoffMaxSec / _stabilityMs).
    private const int BackoffBaseSec = 10;
    private const int BackoffMaxSec = 300;
    private const int StabilityMs = 60_000;
    private const double BackoffMultiplier = 2;
    private const int UnknownExitCode = -1;

    // ─── Files / process ──────────────────────────────────────────────────────
    private const string JarFilename = AgentJar.FileName;

    // ─── Java agent CLI argument names ─────────────────────────────────────────
    private const string ArgJar = "-jar";
    private const string ArgUrl = "-url";
    private const string ArgSecret = "-secret";
    private const string ArgName = "-name";
    private const string ArgWorkDir = "-workDir";
    private const string ArgWebSocket = "-webSocket";
    private const string ArgNoReconnect = "-noReconnect";

    // ─── Child-process environment ────────────────────────────────────────────
    private const string TempVariable = "TEMP";
    private const string TmpVariable = "TMP";

    // ─── Agent stdout/stderr log-level prefixes ───────────────────────────────
    private const string InfoPrefix = "INFO: ";
    private const string WarningPrefix = "WARNING: ";
    private const string SeverePrefix = "SEVERE: ";

    // ─── Misc ─────────────────────────────────────────────────────────────────
    private const string SecretFileArgPrefix = "@";
    private const string UrlPathSeparator = "/";
    private const char TrailingSlash = '/';
    private const int ConnectivityTimeoutMs = 2_000;
    private const int BannerWidth = 80;
    private const char BannerChar = '=';
    private const string OutputMessageTemplate = "{Output}";

    /// <summary>OpenTelemetry Meter name. Referenced by <c>Program.cs</c> when registering the meter,
    /// so both sides stay in sync.</summary>
    public const string MeterName = "JenkinsAsService";
    private const string MeterVersion = "1.0.0";

    private readonly ILogger<JenkinsAgentWorker> _logger;
    private readonly ServiceSettings _settings;
    private readonly IJarDownloader _jarDownloader;
    private readonly IConnectivityChecker _connectivityChecker;
    private readonly ISecretResolver _secretResolver;
    private readonly IAgentProcessLauncher _launcher;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly ServiceExitStatus _exitStatus;
    private readonly string _basePath;
    private string _dataDir = "";
    private string _agentDir = "";
    private string _workDir = "";
    private string? _jarCacheDir;
    private string? _tempDir;
    private string? _homeDir;
    // Agent:JvmArguments and Agent:CustomArguments split into arguments once: settings are read at startup only.
    private IReadOnlyList<string> _userJvmArguments = [];
    private IReadOnlyList<string> _customArguments = [];
    private AgentRemotingOptions.CustomOverrides _customOverrides = new(null, null, null, false);
    private string _javaExe = "";
    private int? _javaMajor;
    private bool _jvmOptionConflictsLogged;
    private string _agentName = "";
    private string _resolvedSecret = "";
    private string[] _secretPatterns = [];
    private string? _secretFilePath;
    private string _proxyPassword = "";
    private string? _proxyCredentialsFilePath;
    private AgentJvmPlan _jvmPlan = new([], false, []);
    private IReadOnlyList<KeyValuePair<string, string>> _webSocketHeaders = [];
    private string _httpPassword = "";
    private string? _caCertificatePath;
    private string? _remotingLogFile;
    private string? _loggingConfigFile;
    private AgentJobLimits _jobLimits = AgentJobLimits.None;
    private AgentEndpoint _endpoint;
    // Connection:Method as the transport logic sees it: -direct and -jnlpUrl are always direct TCP.
    private ConnectionMethod _transportMethod;
    private ConnectionMethod _effectiveMethod;
    private bool _currentRunReachedStability;
    private bool _hasStartedOnce;
    private volatile bool _stopping;
    private IAgentProcess? _agent;
    private int _severeCount;

    // Timing is instance state (defaulted from the consts) so tests can shrink the stability window and
    // backoff to milliseconds and drive the full supervision loop deterministically.
    private int _stabilityMs = StabilityMs;
    private int _backoffBaseSec = BackoffBaseSec;
    private int _backoffMaxSec = BackoffMaxSec;

    // Service:StopTimeoutSeconds, resolved once. Instance state for the same reason as the timing above.
    private TimeSpan _stopTimeout;

    // The graceful stop runs once however many times StopAsync is called; later callers await the first.
    private Task? _gracefulStop;

    // The agent StopAsync's graceful wait owns: the loop's shutdown gate must leave it to that wait (and the
    // kill after it), or a gate reached just after a bring-up or a stability check would kill it before
    // Service:StopTimeoutSeconds. Written and compared under _gracefulOwnerLock so the gate never sees the
    // snapshot taken but the owner not yet published.
    private IAgentProcess? _gracefulStopAgent;
    private readonly Lock _gracefulOwnerLock = new();

    // Test seam: runs inside StopAsync's critical section, the moment _stopping becomes visible.
    internal Action? OnStopSignalledForTests { get; set; }

    // Test seam: runs once a StopAsync has claimed the graceful stop, before it takes _gracefulOwnerLock.
    internal Action? OnGracefulStopClaimedForTests { get; set; }

    internal bool IsStoppingForTests => _stopping;

    internal bool CurrentRunReachedStabilityForTests => _currentRunReachedStability;

    // Test seam: runs after StopAsync's kill and before base.StopAsync cancels the supervision loop.
    internal Action? OnStopKilledForTests { get; set; }

    private readonly Meter _meter;
    private readonly Counter<long> _restartCounter;
    private readonly Counter<long> _severeEventCounter;

    public JenkinsAgentWorker(
        ILogger<JenkinsAgentWorker> logger,
        IOptions<ServiceSettings> settings,
        IJarDownloader jarDownloader,
        IConnectivityChecker connectivityChecker,
        ISecretResolver secretResolver,
        IAgentProcessLauncher launcher,
        IHostApplicationLifetime lifetime,
        ServiceExitStatus exitStatus)
    {
        _logger = logger;
        _settings = settings.Value;
        _jarDownloader = jarDownloader;
        _connectivityChecker = connectivityChecker;
        _secretResolver = secretResolver;
        _launcher = launcher;
        _lifetime = lifetime;
        _exitStatus = exitStatus;
        _basePath = AppContext.BaseDirectory;
        _stopTimeout = TimeSpan.FromSeconds(ServiceLifecycle.ResolveStopTimeoutSeconds(
            _settings.Service.StopTimeoutSeconds, message => logger.LogWarning("{Warning}", message)));

        _meter = new Meter(MeterName, MeterVersion);
        _restartCounter = _meter.CreateCounter<long>(
            "jenkins_agent_restarts_total",
            description: "Number of agent restart attempts since service start");
        _severeEventCounter = _meter.CreateCounter<long>(
            "jenkins_agent_severe_events_total",
            description: "Number of SEVERE log lines emitted by the Jenkins agent");
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            LogStartupBanner();

            ValidateSettings(stoppingToken);
            ResolveJavaPath();
            CheckArgumentFileCharset();

            // A crash, kill or power loss skips the delete in StopAsync and leaves the files below on disk -
            // possibly holding a credential from before the operator changed how it is stored. Start clean.
            DeleteLaunchFiles();

            // Connect, download and start are all handled inside the supervision loop's bring-up path, so a
            // transient outage at boot (DNS/network not up yet, Jenkins mid-restart) retries with backoff
            // instead of faulting the whole service.
            await RunSupervisionLoop(stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal shutdown
        }
        catch (WorkDirectoryMissingException ex)
        {
            // An operator condition, not a fault: the message says what to do, a stack trace would only bury it.
            _logger.LogError("{Reason} Stopping the service.", ex.Message);
            StopAsFailed(stoppingToken);
        }
        catch (Exception ex)
        {
            // Non-transient failure (bad config, unresolvable secret, missing Java). Retrying will not help,
            // so shut the host down cleanly rather than faulting — SCM recovery, if configured, restarts us.
            _logger.LogError(ex, "Service failed — shutting down");
            StopAsFailed(stoppingToken);
        }
        finally
        {
            // StopAsync deletes these too, but a bring-up already past the shutdown gate can still write one after
            // that (the late agent is killed by the gate; its file is not). The supervision loop has exited here, so
            // nothing can write either file any more.
            AgentSecretFile.Delete(_secretFilePath);
            AgentSecretFile.Delete(_proxyCredentialsFilePath);
            DeleteLaunchFiles();
        }
    }

    // Every file written for an agent launch (the secret, proxy credentials, WebSocket headers, HTTP credentials
    // and the -cert argument file), by name: the data folder is known once the settings are validated.
    private void DeleteLaunchFiles()
    {
        if (_dataDir.Length == 0)
        {
            return;
        }

        foreach (var name in AgentSecretFile.LaunchFileNames)
        {
            AgentSecretFile.Delete(Path.Join(_dataDir, name));
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        _logger.LogWarning("Service stop requested");
        // Ask the agent to exit and wait for its processes, bounded by Service:StopTimeoutSeconds; whatever is
        // left is killed next. The supervision loop is not cancelled until base.StopAsync, and on seeing
        // _stopping it returns without killing, so this wait is the only thing deciding when the kill comes.
        var mine = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var running = Interlocked.CompareExchange(ref _gracefulStop, mine.Task, null);
        if (running is null)
        {
            try
            {
                OnGracefulStopClaimedForTests?.Invoke();
                IAgentProcess? owned;
                lock (_gracefulOwnerLock)
                {
                    // Signal shutdown intent BEFORE stopping the agent so the supervision loop treats the
                    // resulting exit as an intentional stop, not a crash to be recovered/counted. Set it in the
                    // same critical section that publishes the owned agent: the gate only acts on _stopping and
                    // then takes this lock, so it can never see _stopping without also seeing the owner.
                    _stopping = true;
                    owned = Volatile.Read(ref _agent);
                    _gracefulStopAgent = owned;
                    OnStopSignalledForTests?.Invoke();
                }

                await StopAgentGracefully(owned, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Whatever went wrong while waiting, the kill and the secret-file delete below still run.
                _logger.LogWarning(ex, "Graceful stop failed; killing the agent");
            }
            finally
            {
                mine.SetResult();
            }
        }
        else
        {
            // Do not set _stopping here: the first caller may not have published the agent it owns yet, and the
            // gate must never see _stopping before that. The first caller sets it; this one only waits for it.
            try
            {
                await running.WaitAsync(cancellationToken);
            }
            catch (OperationCanceledException)
            {
                // The host's deadline: kill now rather than wait out the other caller.
            }
        }

        // Deliberate whether or not _stopping is visible yet: a waiting caller cancelled by the host's deadline
        // gets here before the first caller publishes it, and must still reap what the agent left behind.
        // Publishing _stopping here is safe even for a waiting caller whose first caller has not published its
        // owner: this caller kills the agent next regardless, so there is no graceful wait left to protect, and
        // the loop must classify the exit as the stop it is, not a crash to recover from.
        _stopping = true;
        KillAgent(deliberateStop: true);
        AgentSecretFile.Delete(_secretFilePath);
        AgentSecretFile.Delete(_proxyCredentialsFilePath);
        DeleteLaunchFiles();
        _logger.LogWarning("Jenkins Agent stopped");
        OnStopKilledForTests?.Invoke();
        await base.StopAsync(cancellationToken);
    }

    /// <summary>
    /// The graceful half of a stop: CTRL+C to <c>java.exe</c>, then a wait of up to the stop timeout for it and
    /// every process it started to exit. Never kills - the caller does, whatever this returns - and never
    /// throws. Logs what it is about to cut off, which is the point of having waited.
    /// </summary>
    private async Task StopAgentGracefully(IAgentProcess? agent, CancellationToken cancellationToken)
    {
        if (agent is null)
        {
            return;
        }

        var seconds = (int)_stopTimeout.TotalSeconds;
        if (_stopTimeout <= TimeSpan.Zero)
        {
            _logger.LogInformation("{Setting} is 0: killing the agent without a stop signal.",
                ConfigKeys.Service.StopTimeoutSecondsPath);
            return;
        }

        if (!agent.RequestGracefulExit(out var failure))
        {
            // No signal means nothing will exit on its own: waiting would only delay the same kill.
            _logger.LogWarning("Could not send the stop signal to the agent ({Reason}); killing it now.", failure);
            return;
        }

        _logger.LogInformation(
            "Sent CTRL+C to the agent (PID: {Pid}); waiting up to {Seconds}s for it and its build processes to exit.",
            agent.Id, seconds);

        bool exited;
        try
        {
            exited = await agent.WaitForTreeExitAsync(_stopTimeout, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            _logger.LogWarning("The host's shutdown deadline arrived during the stop wait; killing what is left.");
            exited = false;
        }

        if (exited)
        {
            _logger.LogInformation("The agent and its build processes exited within the stop timeout.");
            return;
        }

        var survivors = agent.RunningProcesses();
        if (survivors.Count > 0)
        {
            _logger.LogWarning(
                "Stop timeout ({Seconds}s) reached; killing {Count} process(es) still running: {Processes}. " +
                "A build they belong to is cut off; raise {Setting} to give builds longer.",
                seconds, survivors.Count, string.Join(", ", survivors), ConfigKeys.Service.StopTimeoutSecondsPath);
        }
    }

    // Test seam: shrink the stability window and backoff so the supervision loop runs in milliseconds.
    internal void UseFastTimingForTests(int stabilityMs = 50, int backoffBaseSec = 0, int backoffMaxSec = 0)
    {
        _stabilityMs = stabilityMs;
        _backoffBaseSec = backoffBaseSec;
        _backoffMaxSec = backoffMaxSec;
    }

    // Test seam: a stop timeout below the one-second granularity of Service:StopTimeoutSeconds.
    internal void UseStopTimeoutForTests(TimeSpan stopTimeout) => _stopTimeout = stopTimeout;

    private void LogStartupBanner()
    {
        var banner = new string(BannerChar, BannerWidth);
        _logger.LogInformation("{Sep}", banner);
        _logger.LogInformation("=== SERVICE STARTING (PID: {Pid}) ===", Environment.ProcessId);
        _logger.LogInformation("Base directory: {BasePath}", _basePath);
        _logger.LogInformation("{Sep}", banner);
    }

    // ─── Validation ─────────────────────────────────────────────────────────

    private void ValidateSettings(CancellationToken cancellationToken = default)
    {
        ServiceSettingsValidator.Validate(_settings);

        var uri = new Uri(_settings.Connection.Url);
        if (uri.Scheme != Uri.UriSchemeHttps)
        {
            // The agent.jar download pre-authenticates, so HTTP Basic credentials go out on its first request too.
            var sent = string.IsNullOrWhiteSpace(_settings.Connection.HttpUsername)
                ? "agent secret"
                : "agent secret and the HTTP Basic credentials (Connection:HttpUsername/HttpPassword)";
            _logger.LogWarning("Connection:Url uses {Scheme} — {Sent} will be sent unencrypted. Consider HTTPS.", uri.Scheme, sent);
        }

        if (ServiceSettingsValidator.JnlpUrlWarning(_settings.Connection) is { } jnlpWarning)
        {
            _logger.LogWarning("{Warning}", jnlpWarning);
        }

        if (ServiceSettingsValidator.SecretModeWarning(_settings.Secret.Mode) is { } modeWarning)
        {
            _logger.LogWarning("{Warning}", modeWarning);
        }

        if (string.IsNullOrWhiteSpace(_settings.Connection.AgentName))
        {
            _agentName = Environment.MachineName;
            _logger.LogDebug("AgentName is empty. Using hostname '{Name}'", _agentName);
        }
        else
        {
            _agentName = _settings.Connection.AgentName;
        }

        _resolvedSecret = _secretResolver.Resolve(_settings);
        ResolveProxyPassword();
        ResolveConnectionSecrets();
        // Every encoded form of every secret, computed once — the redaction runs on every output line. The
        // user:password pairs are included because their Base64 is exactly what a (Proxy-)Authorization header
        // carries; each WebSocket header value on its own, as a server may echo one back.
        _secretPatterns = SecretRedactor.BuildPatternsForAll(
            [_resolvedSecret, _proxyPassword, HasProxyCredentials ? ProxyCredentialPair : null,
             _httpPassword, HasHttpCredentials ? HttpCredentialPair : null,
             .. _webSocketHeaders.Select(h => h.Value)]);
        _logger.LogInformation("Secret resolved via {Mode} mode", _settings.Secret.Mode);

        var dataDir = DataPaths.ResolveDataDirectory(_settings.Agent.DataDirectory);
        // Before _dataDir is set: the launch-file clean-up on the way out deletes by name in it, and must not take
        // a configured input with it.
        RefuseLaunchFileInputs(dataDir);
        _dataDir = dataDir;
        _agentDir = DataPaths.ResolveAgentDirectory(_dataDir);
        // With FailIfWorkDirIsMissing a missing work folder is what the operator asked to be told about, so it is
        // not created here; EnsureWorkDirectoryPresent checks it before every start.
        _workDir = _settings.Agent.FailIfWorkDirIsMissing
            ? DataPaths.ComputeWorkDirectory(_dataDir)
            : DataPaths.ResolveWorkDirectory(_dataDir);
        _logger.LogInformation("Data directory: {DataDir} (agent cache: {AgentDir}, work dir: {WorkDir})",
            _dataDir, _agentDir, _workDir);
        _userJvmArguments = AgentArgumentParser.Parse(_settings.Agent.JvmArguments);
        _customArguments = AgentArgumentParser.Parse(_settings.Agent.CustomArguments);
        _customOverrides = AgentRemotingOptions.OverridesIn(_customArguments);
        // Before the agent folders: one under work\ (TempDirectory = work/temp) would otherwise re-create the
        // missing work folder and hide exactly what FailIfWorkDirIsMissing is meant to report.
        EnsureWorkDirectoryPresent();
        ResolveAgentFolders(cancellationToken);
        ResolveConnectionFiles();
        ResolveRemotingLogging();
        ResolveJobLimits();

        _endpoint = AgentConnectionOptions.EndpointOf(_settings.Connection);
        _transportMethod = AgentConnectionOptions.TransportMethod(_settings.Connection);
        _effectiveMethod = AgentTransport.InitialMethod(_transportMethod);
        _logger.LogInformation("Connection method: {Configured} (starting transport: {Effective})",
            _settings.Connection.Method, _effectiveMethod);
        LogEndpoint();
        LogRemotingOptions();

        PlanJvmOptions();
    }

    // Agent:JarCacheDirectory, TempDirectory and HomeDirectory: resolved and created at service start (and
    // re-created before each bring-up, EnsureAgentFolders). The temp folder is also emptied here, before any agent
    // runs, when it is safely a folder of its own; a stop request cancels that.
    private void ResolveAgentFolders(CancellationToken cancellationToken)
    {
        var agent = _settings.Agent;
        _jarCacheDir = PrepareAgentFolder(agent.JarCacheDirectory, ConfigKeys.Agent.JarCacheDirectoryPath);
        _tempDir = PrepareAgentFolder(agent.TempDirectory, ConfigKeys.Agent.TempDirectoryPath);
        _homeDir = PrepareAgentFolder(agent.HomeDirectory, ConfigKeys.Agent.HomeDirectoryPath);
        if (_jarCacheDir is null && _tempDir is null && _homeDir is null)
        {
            return;
        }

        _logger.LogInformation("Agent folders: jar cache {JarCache}, temp {Temp}, home {Home}",
            _jarCacheDir ?? "(remoting default)", _tempDir ?? "(account default)", _homeDir ?? "(account default)");

        if (_tempDir is null)
        {
            return;
        }

        // The remoting internal folder (work\remoting by default) is listed on its own: it sits inside the work
        // directory, so a temp folder pointed at it would pass the "holds none of these" test on work\ alone.
        // Every folder but work\ also owns its whole tree: a temp folder inside one would empty part of it. The home
        // folder is the one the JVM really gets, so a -Duser.home in Agent:JvmArguments (which wins) counts. So do
        // the -workDir, -internalDir and -jar-cache of Agent:CustomArguments, which go last and so win too.
        var internalDir = Path.Join(_workDir, AgentRemotingOptions.EffectiveInternalDir(agent.InternalDir));
        var effectiveWorkDir = EffectiveWorkDirectory();
        string?[] owned =
        [
            _agentDir, internalDir, _jarCacheDir, _homeDir, EffectiveUserHome(_workDir, agent.JvmArguments),
            DataPaths.HeapDumpFolderPath(_dataDir), EffectiveInternalDirectory(),
            FullPathOrNull(_customOverrides.JarCache, _workDir),
        ];
        // The files the agent reads or keeps (#121, #125) must not be inside it either: cleanup runs before they
        // are resolved, and the remoting log's backups sit beside the log.
        string?[] inUse =
        [
            _workDir, effectiveWorkDir, .. owned,
            AgentDirectories.Resolve(_dataDir, _settings.Connection.CaCertificate),
            AgentDirectories.Resolve(_dataDir, agent.LoggingConfig),
            AgentDirectories.Resolve(_dataDir, agent.RemotingLogFile),
        ];
        if (AgentDirectories.MayClean(_tempDir, _dataDir, inUse, owned))
        {
            AgentDirectories.Clean(_tempDir, msg => _logger.LogWarning("{Warning}", msg), cancellationToken);
        }
        else
        {
            _logger.LogInformation(
                "{Setting} is not a folder of its own inside the data directory, so it is not emptied at start",
                ConfigKeys.Agent.TempDirectoryPath);
        }
    }

    private string? PrepareAgentFolder(string configured, string setting)
    {
        var folder = AgentDirectories.Resolve(_dataDir, configured);
        if (folder is not null)
        {
            EnsureAgentFolder(folder, setting);
        }

        return folder;
    }

    // Before each bring-up: a folder deleted while the service runs (a disk cleanup emptying temp folders) would
    // otherwise fail every relaunch, the JVM refusing a missing java.io.tmpdir or -jar-cache.
    private void EnsureAgentFolders()
    {
        EnsureAgentFolder(_jarCacheDir, ConfigKeys.Agent.JarCacheDirectoryPath);
        EnsureAgentFolder(_tempDir, ConfigKeys.Agent.TempDirectoryPath);
        EnsureAgentFolder(_homeDir, ConfigKeys.Agent.HomeDirectoryPath);
    }

    // Best-effort, like the rest of DataPaths: the agent is still started, but the reason it may fail is logged
    // here rather than left to a JVM error naming no setting.
    private void EnsureAgentFolder(string? folder, string setting)
    {
        if (folder is null || Directory.Exists(DataPaths.EnsureFolder(folder)))
        {
            return;
        }

        _logger.LogWarning("{Setting}: the folder {Folder} does not exist and could not be created; the agent may fail " +
            "to start. Check that the service account may create it.", setting, folder);
    }

    // The work directory the agent really uses: a -workDir in Agent:CustomArguments (resolved against the agent's
    // working directory, the service's work folder) wins over the service's own.
    private string EffectiveWorkDirectory() => FullPathOrNull(_customOverrides.WorkDir, _workDir) ?? _workDir;

    // Remoting's internal folder inside the effective work directory, named by the last -internalDir.
    private string EffectiveInternalDirectory() => Path.Join(EffectiveWorkDirectory(),
        AgentRemotingOptions.EffectiveInternalDir(_customOverrides.InternalDir ?? _settings.Agent.InternalDir));

    private static string? FullPathOrNull(string? path, string baseDirectory)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        try
        {
            return Path.GetFullPath(path, baseDirectory);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }
    }

    // Startup-only settings whose effect depends on the transport: said once, at start.
    private void LogRemotingOptions()
    {
        if (!string.IsNullOrWhiteSpace(_settings.Agent.NoReconnectAfter)
            && AgentTransport.UsesWatchdogReconnect(_transportMethod))
        {
            _logger.LogWarning(
                "{Setting} is ignored with {Method} = Auto: the service starts the agent with {NoReconnect} and " +
                "reconnects it itself, and remoting refuses both options together. Set a fixed method to use it.",
                ConfigKeys.Agent.NoReconnectAfterPath, ConfigKeys.Connection.Name + ":" + ConfigKeys.Connection.Method,
                ArgNoReconnect);
        }

        if (_transportMethod != ConnectionMethod.Auto)
        {
            return;
        }

        if (!string.IsNullOrWhiteSpace(_settings.Connection.Tunnel))
        {
            _logger.LogInformation(
                "{Setting} is passed only on direct-TCP attempts; WebSocket attempts connect to the controller URL",
                ConfigKeys.Connection.TunnelPath);
        }

        if (HasHttpCredentials)
        {
            _logger.LogInformation(
                "{Setting} is passed only on direct-TCP attempts: remoting refuses -credentials with -webSocket",
                ConfigKeys.Connection.HttpUsernamePath);
        }

        if (_webSocketHeaders.Count > 0)
        {
            _logger.LogInformation("{Setting} is passed only on WebSocket attempts",
                ConfigKeys.Connection.WebSocketHeadersPath);
        }
    }

    // How the agent reaches the controller, when it is not the usual Connection:Url.
    private void LogEndpoint()
    {
        switch (_endpoint)
        {
            case AgentEndpoint.Direct:
                _logger.LogInformation(
                    "Connecting directly to the TCP agent port {Direct} ({Setting}); {Url} is used for the agent.jar download only",
                    _settings.Connection.Direct.Trim(), ConfigKeys.Connection.DirectPath, ConfigKeys.Connection.UrlPath);
                break;
            case AgentEndpoint.JnlpUrl:
                _logger.LogWarning(
                    "Connecting through {Setting}, a legacy endpoint remoting deprecates; {Url} is used for the " +
                    "agent.jar download only. Prefer {Url} alone.",
                    ConfigKeys.Connection.JnlpUrlPath, ConfigKeys.Connection.UrlPath, ConfigKeys.Connection.UrlPath);
                break;
        }
    }

    private bool HasHttpCredentials => _httpPassword.Length > 0;

    private string HttpCredentialPair => $"{_settings.Connection.HttpUsername}:{_httpPassword}";

    // Connection:WebSocketHeaders and HttpPassword (#120, #127): protected like the proxy password, checked once
    // decrypted. The validator has already enforced which combinations remoting accepts.
    private void ResolveConnectionSecrets()
    {
        if (!string.IsNullOrWhiteSpace(_settings.Connection.WebSocketHeaders))
        {
            _webSocketHeaders = AgentConnectionOptions.ParseWebSocketHeaders(
                _secretResolver.ResolveWebSocketHeaders(_settings), out var problem)
                ?? throw new InvalidOperationException(problem);
        }

        if (!string.IsNullOrWhiteSpace(_settings.Connection.HttpUsername))
        {
            _httpPassword = _secretResolver.ResolveHttpPassword(_settings);
            if (AgentConnectionOptions.CheckHttpPassword(_httpPassword) is { } problem)
            {
                throw new InvalidOperationException(problem);
            }
        }
    }

    // The HTTP Basic pair and the WebSocket headers reach remoting in UTF-8 argument files; refuse what an older
    // JVM would read back differently. Needs the Java version, so it runs after ResolveJavaPath.
    private void CheckArgumentFileCharset()
    {
        if (AgentConnectionOptions.ArgumentFileCharsetProblem(_javaMajor,
            _userJvmArguments, _settings.Agent.Encoding,
            [
                (ConfigKeys.Connection.HttpUsernamePath, HasHttpCredentials ? _settings.Connection.HttpUsername : null),
                (ConfigKeys.Connection.HttpPasswordPath, _httpPassword),
                .. _webSocketHeaders.Select(h => (ConfigKeys.Connection.WebSocketHeadersPath, (string?)(h.Key + h.Value))),
                // -cert @<.agent-cert.args> holds the certificate's path, read back with the same charset.
                (ConfigKeys.Connection.CaCertificatePath, _caCertificatePath),
            ]) is { } problem)
        {
            throw new InvalidOperationException(problem);
        }
    }

    // Connection:CaCertificate (#121): read once here as remoting will, so a bad file stops the service now.
    private void ResolveConnectionFiles()
    {
        var path = AgentDirectories.Resolve(_dataDir, _settings.Connection.CaCertificate);
        if (path is null)
        {
            return;
        }

        using var certificate = CaCertificateFile.Load(path, out var extra);
        _caCertificatePath = path;
        _logger.LogInformation(
            "{Setting}: the agent also trusts {Subject} (expires {Expiry:yyyy-MM-dd}) for the controller connection, besides the JVM trust store",
            ConfigKeys.Connection.CaCertificatePath, certificate.Subject, certificate.NotAfter);
        if (extra)
        {
            _logger.LogWarning("{Setting} holds more than one certificate; remoting uses only the first",
                ConfigKeys.Connection.CaCertificatePath);
        }
    }

    // A configured input must not be one of the files deleted around each launch (AgentSecretFile.LaunchFileNames).
    private void RefuseLaunchFileInputs(string dataDir)
    {
        foreach (var (setting, value) in new[]
                 {
                     (ConfigKeys.Agent.LoggingConfigPath, _settings.Agent.LoggingConfig),
                     (ConfigKeys.Connection.CaCertificatePath, _settings.Connection.CaCertificate),
                 })
        {
            if (AgentSecretFile.LaunchFileAt(dataDir, AgentDirectories.Resolve(dataDir, value)) is { } name)
            {
                throw new InvalidOperationException(
                    $"'{setting}' names {name}, a file the service writes for each agent launch and deletes; " +
                    "choose another file.");
            }
        }
    }

    // The folders the remoting log may not be in (FolderClash): the agent.jar cache, remoting's jar cache wherever
    // it is (configured, overridden in Agent:CustomArguments, or remoting's default under the internal folder) and
    // the heap-dump folder.
    private IEnumerable<(string Name, string? Folder)> RemotingLogFolderClashes()
    {
        var jarCacheOverride = FullPathOrNull(_customOverrides.JarCache, _workDir);
        return
        [
            ($"the {AgentJar.FileName} cache folder", _agentDir),
            ($"'{ConfigKeys.Agent.JarCacheDirectoryPath}'", _jarCacheDir),
            ($"the {AgentRemotingOptions.JarCacheOption} folder of '{ConfigKeys.Agent.CustomArgumentsPath}'", jarCacheOverride),
            ("remoting's jar cache",
                _jarCacheDir is null && jarCacheOverride is null
                    ? Path.Join(EffectiveInternalDirectory(), AgentRemotingOptions.DefaultJarCacheFolderName)
                    : null),
            ("the heap-dump folder", DataPaths.HeapDumpFolderPath(_dataDir)),
        ];
    }

    // Agent:RemotingLogFile and Agent:LoggingConfig (#125); with Logging:DebugMode and no LoggingConfig, a
    // generated configuration that logs remoting at FINE.
    private void ResolveRemotingLogging()
    {
        var agent = _settings.Agent;
        _remotingLogFile = AgentDirectories.Resolve(_dataDir, agent.RemotingLogFile);
        // Before PrepareFolder, which would create (and restrict) a folder inside one of them.
        if (_remotingLogFile is not null && RemotingLog.IsServiceLog(_remotingLogFile, _dataDir))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.RemotingLogFilePath}' names one of the service's own log files " +
                $"({DataPaths.TextLogFileName}, {DataPaths.CompactLogFileName} or a rolled copy), which remoting would " +
                "truncate. Choose another log file.");
        }

        if (_remotingLogFile is not null && RemotingLog.FolderClash(_remotingLogFile, RemotingLogFolderClashes()) is { } folder)
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.RemotingLogFilePath}' is inside {folder}, whose contents are replaced or deleted " +
                "without regard to the log. Choose a log file in another folder.");
        }

        if (_remotingLogFile is not null
            && RemotingLog.PrepareFolder(_remotingLogFile, _dataDir, msg => _logger.LogWarning("{Warning}", msg)) is { } folderProblem)
        {
            throw new InvalidOperationException(folderProblem);
        }

        // Before anything below writes: the generated debug configuration would otherwise replace the log first.
        if (_remotingLogFile is not null)
        {
            var inputs = AgentSecretFile.LaunchFileNames
                .Select(name => ("the launch file " + name, (string?)Path.Join(_dataDir, name)))
                .Append((ConfigKeys.Agent.LoggingConfigPath, AgentDirectories.Resolve(_dataDir, agent.LoggingConfig)))
                .Append((RemotingLog.DebugConfigFileName, Path.Join(_dataDir, RemotingLog.DebugConfigFileName)))
                .Append((ConfigKeys.Connection.CaCertificatePath, AgentDirectories.Resolve(_dataDir, _settings.Connection.CaCertificate)));
            if (RemotingLog.InputClash(_remotingLogFile, inputs) is { } clash)
            {
                throw new InvalidOperationException(
                    $"'{ConfigKeys.Agent.RemotingLogFilePath}' names the same file as {clash}; the log is rotated before " +
                    "each start, which would move or delete it. Choose another log file.");
            }
        }

        _loggingConfigFile = AgentDirectories.Resolve(_dataDir, agent.LoggingConfig);
        if (_loggingConfigFile is not null)
        {
            if (!File.Exists(_loggingConfigFile))
            {
                throw new InvalidOperationException(
                    $"'{ConfigKeys.Agent.LoggingConfigPath}': the file {_loggingConfigFile} does not exist.");
            }

            // A java.util.logging configuration picks the handlers and the files they write, as the service account.
            if (OperatingSystem.IsWindows()
                && ServiceFolderAcl.UntrustedOwnerProblem(ConfigKeys.Agent.LoggingConfigPath, _loggingConfigFile) is { } owner)
            {
                throw new InvalidOperationException(owner);
            }
        }
        else if (_settings.Logging.DebugMode)
        {
            _loggingConfigFile = Path.Join(_dataDir, RemotingLog.DebugConfigFileName);
            if (_caCertificatePath is not null
                && string.Equals(Path.GetFullPath(_caCertificatePath), Path.GetFullPath(_loggingConfigFile), StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"'{ConfigKeys.Connection.CaCertificatePath}' names {RemotingLog.DebugConfigFileName}, which " +
                    $"'{ConfigKeys.Logging.DebugModePath}' overwrites with the generated remoting logging configuration. " +
                    "Move the certificate to another file.");
            }

            // Created new with the secret file's DACL, never written into what is at the name: a file another user
            // left there would keep its owner and DACL, and they could then point a FileHandler anywhere.
            AgentSecretFile.Write(_dataDir, RemotingLog.DebugConfigFileName, RemotingLog.DebugConfig);
            _logger.LogInformation("Debug mode: remoting logs at FINE through {File}", _loggingConfigFile);
        }

        if (_remotingLogFile is not null || _loggingConfigFile is not null)
        {
            _logger.LogInformation("Remoting log file {Log}, logging configuration {Config}",
                _remotingLogFile ?? "(remoting default)", _loggingConfigFile ?? "(remoting default)");
        }
    }

    // Agent:PriorityClass, JobMemoryLimitMb and CpuRatePercent (#136): applied to the job holding the whole tree.
    private void ResolveJobLimits()
    {
        _jobLimits = AgentJobLimits.From(_settings.Agent);
        if (_jobLimits.Any)
        {
            _logger.LogInformation(
                "Agent resource limits (the agent and every build process under it): priority {Priority}, " +
                "memory {Memory}, CPU {Cpu}",
                _jobLimits.Priority,
                _jobLimits.MemoryLimitMb > 0 ? $"{_jobLimits.MemoryLimitMb} MB" : "no cap",
                _jobLimits.CpuRatePercent > 0 ? $"{_jobLimits.CpuRatePercent}%" : "no cap");
        }
    }

    /// <summary>
    /// The full path of the last <c>-Duser.home=</c> in <paramref name="jvmArguments"/> (<c>Agent:JvmArguments</c>,
    /// which overrides <c>Agent:HomeDirectory</c>), resolved like the JVM does against its working directory
    /// <paramref name="workDir"/>; null when there is none or it is unusable.
    /// </summary>
    internal static string? EffectiveUserHome(string workDir, string? jvmArguments)
    {
        const string key = "-D" + AgentJvmOptions.HomeDirectoryProperty;
        var option = AgentArgumentParser.Parse(jvmArguments)
            .LastOrDefault(a => string.Equals(AgentJvmOptions.OptionKey(a), key, StringComparison.Ordinal));
        var value = option is not null && option.Length > key.Length + 1 ? option[(key.Length + 1)..] : null;
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        try
        {
            return Path.GetFullPath(value, workDir);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }
    }

    // Agent:FailIfWorkDirIsMissing: checked before every start, because a volume can go away while the service
    // runs. Not a retryable bring-up failure - retrying cannot mount a disk - so it stops the service. Remoting's
    // -failIfWorkDirIsMissing also fails on a missing internal folder, so that is checked too: otherwise the agent
    // would exit at once on every relaunch.
    private void EnsureWorkDirectoryPresent()
    {
        // A -failIfWorkDirIsMissing, -workDir or -internalDir in Agent:CustomArguments counts too: remoting acts on
        // the last of each, and those go last.
        if ((_settings.Agent.FailIfWorkDirIsMissing || _customOverrides.FailIfWorkDirIsMissing)
            && MissingWorkFolder(EffectiveWorkDirectory(),
                _customOverrides.InternalDir ?? _settings.Agent.InternalDir) is { } missing)
        {
            throw new WorkDirectoryMissingException(
                $"The agent {missing.Kind} {missing.Path} does not exist and {ConfigKeys.Agent.FailIfWorkDirIsMissingPath} " +
                "is on, so the agent is not started. Restore the folder (or the volume it is on), or run " +
                $"'JenkinsAsService {GrantDataAccessCommand.Name}' to create it, then start the service.");
        }
    }

    /// <summary>
    /// The first folder remoting's <c>-failIfWorkDirIsMissing</c> would find missing - the work directory, then the
    /// internal folder in it (<c>Agent:InternalDir</c>, default <c>remoting</c>) - or null when both exist.
    /// </summary>
    internal static (string Kind, string Path)? MissingWorkFolder(string workDir, string? internalDir)
    {
        if (!Directory.Exists(workDir))
        {
            return ("work directory", workDir);
        }

        var internalPath = Path.Join(workDir, AgentRemotingOptions.EffectiveInternalDir(internalDir));
        return Directory.Exists(internalPath)
            ? null
            : ($"remoting internal folder ({ConfigKeys.Agent.InternalDirPath})", internalPath);
    }

    private bool HasProxyCredentials => _proxyPassword.Length > 0;

    private string ProxyCredentialPair => $"{_settings.Connection.ProxyUsername}:{_proxyPassword}";

    // The proxy password is protected with the agent secret's mode. ServiceSettingsValidator has already
    // enforced that it comes with a user name and an explicit proxy; the decrypted value is checked here.
    private void ResolveProxyPassword()
    {
        if (string.IsNullOrEmpty(_settings.Connection.ProxyUsername))
        {
            return;
        }

        _proxyPassword = _secretResolver.ResolveProxyPassword(_settings);
        if (ProxyCredentialRules.CheckPassword(_proxyPassword) is { } problem)
        {
            throw new InvalidOperationException(problem);
        }
    }

    // The JVM flags derived from the native settings, decided once: none of their inputs change while the
    // service runs. Each warning is a conflict with Agent:JvmArguments or a setting the JVM cannot express.
    private void PlanJvmOptions()
    {
        _jvmPlan = AgentProxyJvmOptions.Build(_settings, HasProxyCredentials);
        foreach (var warning in _jvmPlan.Warnings)
        {
            _logger.LogWarning("{Warning}", warning);
        }

        _logger.LogInformation(
            "Agent JVM: Windows trust store {TrustStore}, proxy from Connection:Proxy {Proxy}, proxy credentials {Credentials}",
            _settings.Agent.UseWindowsTrustStore ? "on" : "off",
            _settings.Agent.UseConnectionProxy ? "on" : "off",
            _jvmPlan.PassProxyCredentials ? "passed via argument file" : "not passed");
    }

    private void ResolveJavaPath()
    {
        _javaExe = JavaPathResolver.Resolve(_settings.Agent.JavaPath, Environment.GetEnvironmentVariable("JAVA_HOME"));
        _logger.LogDebug("Resolved Java at: '{Path}'", Path.GetDirectoryName(_javaExe));

        // Decides which encoding options the JVM is given; unknown is safe (it gets all of them, see AgentJvmOptions).
        _javaMajor = JavaRuntimeVersion.Detect(_javaExe);
        if (_javaMajor is { } major)
        {
            _logger.LogInformation("Java runtime: major version {Major}", major);
        }
        else
        {
            _logger.LogInformation("Java runtime version could not be detected (no readable 'release' file); " +
                                   "version-specific JVM options fall back to the set every JVM accepts");
        }
    }

    // Route-aware: when the download reaches the controller through a proxy, the proxy is what must answer. A
    // proxy-only network (no direct route to the controller) would otherwise fail a direct probe forever, and
    // the proxy-aware download and agent would never get to run. Whether the controller answers through the
    // proxy is then the download's to find out, and a failed download is retried just the same.
    private async Task TestConnectivity(CancellationToken ct)
    {
        var controller = new Uri(_settings.Connection.Url);
        var proxy = ProxyResolver.ForReachability(_settings.Connection.Proxy, _settings.Connection.ProxyBypass);
        var (host, port, viaProxy) = ProxyResolver.ReachabilityTarget(controller, proxy);
        if (viaProxy)
        {
            _logger.LogDebug("Connectivity check: probing the proxy {Host}:{Port} the controller is reached through", host, port);
        }

        var probes = new List<Task> { _connectivityChecker.Check(host, port, ConnectivityTimeoutMs, ct) };

        // The agent's own endpoint, when it is not the controller URL the download uses. Probed directly, or
        // through the proxy only when the agent JVM is given it (Agent:UseConnectionProxy). Both probes run at
        // once; when both fail, the controller's failure is the one reported, as when they ran one after another.
        var agentProxy = _settings.Agent.UseConnectionProxy ? proxy : null;
        (string Host, int Port)? endpoint = _endpoint switch
        {
            AgentEndpoint.Direct when !_settings.Agent.UseConnectionProxy => DirectTarget(_settings.Connection.Direct),
            AgentEndpoint.JnlpUrl => Target(ProxyResolver.ReachabilityTarget(new Uri(_settings.Connection.JnlpUrl.Trim()), agentProxy)),
            _ => null,
        };
        if (endpoint is { } target && (target.Host, target.Port) != (host, port))
        {
            probes.Add(_connectivityChecker.Check(target.Host, target.Port, ConnectivityTimeoutMs, ct));
        }

        try
        {
            await Task.WhenAll(probes);
        }
        catch (Exception) when (probes.Find(p => p.IsFaulted) is { Exception.InnerException: { } first })
        {
            // Task.WhenAll reports failures in the order they happened; the controller's is the one to report.
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(first);
        }

        static (string, int) Target((string Host, int Port, bool ViaProxy) t) => (t.Host, t.Port);
    }

    // Connection:Direct as host and port (validated: HOST:PORT or [IPv6]:PORT).
    internal static (string Host, int Port) DirectTarget(string direct)
    {
        var text = direct.Trim();
        var colon = text.LastIndexOf(':');
        var host = text[..colon].Trim('[', ']');
        return (host, int.Parse(text[(colon + 1)..], System.Globalization.CultureInfo.InvariantCulture));
    }

    // ─── Agent Process ──────────────────────────────────────────────────────

    private IAgentProcess StartAgentProcess()
    {
        var psi = BuildProcessStartInfo();
        _currentRunReachedStability = false;
        if (_remotingLogFile is not null)
        {
            // Remoting truncates its -agentLog file at start: keep the previous run's, which explains a crash.
            RemotingLog.Rotate(_remotingLogFile, _settings.Logging.RetainedLogs, msg => _logger.LogWarning("{Warning}", msg));
        }

        var agent = _launcher.Start(psi, ParseAgentOutput, _jobLimits);
        if (agent.JobLimitError is { } limitError)
        {
            _logger.LogWarning("Agent resource limits: {Reason}", limitError);
        }

        return agent;
    }

    private ProcessStartInfo BuildProcessStartInfo()
    {
        var jarPath = Path.Combine(_agentDir, JarFilename);
        var normalizedUrl = $"{_settings.Connection.Url.TrimEnd(TrailingSlash)}{UrlPathSeparator}";

        var psi = new ProcessStartInfo(_javaExe)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            WorkingDirectory = _workDir
        };

        AddAgentArguments(psi, jarPath, normalizedUrl);

        // Strip the inherited service environment so build secrets can't leak into untrusted pipeline
        // scripts running inside the agent. UseShellExecute = false pre-populates psi.Environment with
        // the parent block; we deny-by-default and keep only what Java + tooling need.
        if (_settings.Hardening.SanitizeEnvironment)
        {
            EnvironmentSanitizer.Apply(psi.Environment, _settings.Hardening.AllowedEnvironmentVariables);
        }

        // After the sanitizer, so the build steps the agent starts use Agent:TempDirectory whatever it keeps.
        if (_tempDir is not null)
        {
            psi.Environment[TempVariable] = _tempDir;
            psi.Environment[TmpVariable] = _tempDir;
        }

        LogLaunchCommand(psi);
        return psi;
    }

    private void AddAgentArguments(ProcessStartInfo psi, string jarPath, string normalizedUrl)
    {
        // JVM options must precede -jar: after it the JVM passes everything to the agent as program arguments.
        // The derived network flags first (AgentProxyJvmOptions has already dropped any group the operator sets by
        // hand), then the native settings (MaxHeap, ExitOnOutOfMemory, HeapDumpOnOutOfMemory, Encoding), then the
        // operator's JvmArguments; an option both would set is emitted once, from JvmArguments.
        foreach (var arg in _jvmPlan.Arguments)
        {
            psi.ArgumentList.Add(arg);
        }

        if (_jvmPlan.PassProxyCredentials)
        {
            psi.ArgumentList.Add(ResolveProxyCredentialsArgument());
        }

        var jvm = BuildJvmOptions(_userJvmArguments);
        foreach (var arg in jvm.Arguments)
        {
            psi.ArgumentList.Add(arg);
        }

        foreach (var arg in _userJvmArguments)
        {
            psi.ArgumentList.Add(arg);
        }

        // Decode the agent's output in the charset the options above made it write; left at the default when
        // no encoding is configured or JvmArguments overrode one of its options (then it is not ours to know).
        if (AgentJvmOptions.ResolveOutputEncoding(jvm.OutputEncoding) is { } outputEncoding)
        {
            psi.StandardOutputEncoding = outputEncoding;
            psi.StandardErrorEncoding = outputEncoding;
        }

        psi.ArgumentList.Add(ArgJar);
        psi.ArgumentList.Add(jarPath);
        AddEndpointArguments(psi, normalizedUrl);
        psi.ArgumentList.Add(ArgWorkDir);
        psi.ArgumentList.Add(_workDir);
        AddRemotingArguments(psi);
        AddLoggingArguments(psi);

        if (_caCertificatePath is not null)
        {
            psi.ArgumentList.Add(AgentConnectionOptions.CertOption);
            psi.ArgumentList.Add(WriteLaunchFile(AgentSecretFile.CertificateArgsFileName,
                AgentConnectionOptions.CertificateArgumentFile(_caCertificatePath)));
        }

        if (_effectiveMethod == ConnectionMethod.WebSocket)
        {
            psi.ArgumentList.Add(ArgWebSocket);
            if (_webSocketHeaders.Count > 0)
            {
                // Secrets: an access-restricted argument file the agent's parser expands, never argv.
                psi.ArgumentList.Add(WriteLaunchFile(AgentSecretFile.WebSocketHeadersFileName,
                    AgentConnectionOptions.WebSocketHeadersArgumentFile(_webSocketHeaders)));
            }
        }
        else
        {
            if (!string.IsNullOrWhiteSpace(_settings.Connection.Tunnel))
            {
                // Direct TCP only: remoting refuses -tunnel together with -webSocket (Auto alternates the two).
                psi.ArgumentList.Add(AgentRemotingOptions.TunnelOption);
                psi.ArgumentList.Add(_settings.Connection.Tunnel.Trim());
            }

            if (HasHttpCredentials)
            {
                // Direct TCP only as well: remoting refuses -credentials together with -webSocket.
                psi.ArgumentList.Add(WriteLaunchFile(AgentSecretFile.HttpCredentialsFileName,
                    AgentConnectionOptions.CredentialsArgumentFile(_settings.Connection.HttpUsername, _httpPassword)));
            }
        }

        // In Auto mode the watchdog owns reconnection. Without -noReconnect the Java agent retries a failed
        // handshake internally forever, so the process never exits — and ApplyAutoTransportFallback (which
        // fires only on a real exit) can never flip WebSocket ↔ direct-TCP, pinning a broken transport. With
        // it, a fast handshake failure exits the process, is counted as a crash, and triggers the fallback.
        // Fixed transports keep the agent's own faster internal reconnect (no alternate transport to try).
        if (AgentTransport.UsesWatchdogReconnect(_transportMethod))
        {
            psi.ArgumentList.Add(ArgNoReconnect);
        }
        else if (!string.IsNullOrWhiteSpace(_settings.Agent.NoReconnectAfter))
        {
            // A fixed transport keeps remoting's own reconnect loop; this bounds it, after which the agent exits
            // and the watchdog restarts it like any other exit.
            psi.ArgumentList.Add(AgentRemotingOptions.NoReconnectAfterOption);
            psi.ArgumentList.Add(_settings.Agent.NoReconnectAfter.Trim());
        }

        foreach (var arg in _customArguments)
        {
            psi.ArgumentList.Add(arg);
        }
    }

    // Where the agent connects (#114, #115): -url (the default), -direct with -instanceIdentity, or the legacy
    // -jnlpUrl, which forbids -name (the JNLP file names the agent) and takes its URL from the controller instead.
    private void AddEndpointArguments(ProcessStartInfo psi, string normalizedUrl)
    {
        var connection = _settings.Connection;
        switch (_endpoint)
        {
            case AgentEndpoint.Direct:
                psi.ArgumentList.Add(AgentConnectionOptions.DirectOption);
                psi.ArgumentList.Add(connection.Direct.Trim());
                psi.ArgumentList.Add(AgentConnectionOptions.InstanceIdentityOption);
                psi.ArgumentList.Add(connection.InstanceIdentity.Trim());
                break;
            case AgentEndpoint.JnlpUrl:
                psi.ArgumentList.Add(AgentConnectionOptions.JnlpUrlOption);
                psi.ArgumentList.Add(connection.JnlpUrl.Trim());
                break;
            default:
                psi.ArgumentList.Add(ArgUrl);
                psi.ArgumentList.Add(normalizedUrl);
                break;
        }

        psi.ArgumentList.Add(ArgSecret);
        psi.ArgumentList.Add(ResolveSecretArgument());
        if (_endpoint != AgentEndpoint.JnlpUrl)
        {
            psi.ArgumentList.Add(ArgName);
            psi.ArgumentList.Add(_agentName);
        }
    }

    // -agentLog and -loggingConfig (#125).
    private void AddLoggingArguments(ProcessStartInfo psi)
    {
        if (_remotingLogFile is not null)
        {
            psi.ArgumentList.Add(RemotingLog.AgentLogOption);
            psi.ArgumentList.Add(_remotingLogFile);
        }

        if (_loggingConfigFile is not null)
        {
            psi.ArgumentList.Add(RemotingLog.LoggingConfigOption);
            psi.ArgumentList.Add(_loggingConfigFile);
        }
    }

    // Writes one of the launch argument files (ACL-restricted like the secret file) and returns its @argument.
    private string WriteLaunchFile(string fileName, string content) =>
        SecretFileArgPrefix + AgentSecretFile.Write(_dataDir, fileName, content);

    // The work-directory options of agent.jar: -internalDir, -failIfWorkDirIsMissing and -jar-cache.
    private void AddRemotingArguments(ProcessStartInfo psi)
    {
        var agent = _settings.Agent;
        if (!string.IsNullOrWhiteSpace(agent.InternalDir))
        {
            psi.ArgumentList.Add(AgentRemotingOptions.InternalDirOption);
            psi.ArgumentList.Add(agent.InternalDir.Trim());
        }

        if (agent.FailIfWorkDirIsMissing)
        {
            psi.ArgumentList.Add(AgentRemotingOptions.FailIfWorkDirIsMissingOption);
        }

        if (_jarCacheDir is not null)
        {
            psi.ArgumentList.Add(AgentRemotingOptions.JarCacheOption);
            psi.ArgumentList.Add(_jarCacheDir);
        }
    }

    private JvmOptions BuildJvmOptions(IReadOnlyList<string> userJvmArguments)
    {
        // Prepared (created, ACL-restricted, pruned to the newest dumps) before every start, so the folder the
        // JVM is pointed at exists and a crash loop cannot fill the disk with dumps. Null when the folder is not
        // trusted, which turns dumps off for the run (Build emits nothing without a folder).
        var heapDumpDirectory = _settings.Agent.HeapDumpOnOutOfMemory
            ? HeapDumpDirectory.Prepare(_dataDir, msg => _logger.LogWarning("{Warning}", msg))
            : null;
        if (!_settings.Agent.HeapDumpOnOutOfMemory)
        {
            // Switched off: dumps from earlier runs hold the agent's heap (and its secret), so do not leave them.
            HeapDumpDirectory.Clear(_dataDir, msg => _logger.LogWarning("{Warning}", msg));
        }

        var jvm = AgentJvmOptions.Build(
            _settings.Agent, _javaMajor, heapDumpDirectory, userJvmArguments, _tempDir, _homeDir, _settings.Remoting);

        // Once per service run: the settings are startup-only, so every restart would repeat the same lines.
        if (!_jvmOptionConflictsLogged)
        {
            _jvmOptionConflictsLogged = true;
            foreach (var conflict in jvm.Conflicts)
            {
                _logger.LogWarning(
                    "{Setting} is overridden by {Flag} in {Source}; that value is used",
                    conflict.Setting, conflict.Flag, ConfigKeys.Agent.JvmArgumentsPath);
            }
        }

        return jvm;
    }

    // Logs the full java command line at Debug level for diagnostics, with the resolved secret redacted.
    private void LogLaunchCommand(ProcessStartInfo psi)
    {
        if (!_logger.IsEnabled(LogLevel.Debug))
        {
            return;
        }

        var command = SecretRedactor.Redact(
            $"{psi.FileName} {string.Join(' ', psi.ArgumentList)}", _secretPatterns);

        _logger.LogDebug("Launching agent ({Transport}): {Command}", _effectiveMethod, command);
    }

    /// <summary>
    /// Returns the value passed after <c>-secret</c>: either <c>@&lt;file&gt;</c> (default, keeps the secret
    /// off the process command line) or the raw secret when <see cref="SecretSettings.ViaFile"/>
    /// is disabled.
    /// </summary>
    private string ResolveSecretArgument()
    {
        if (!_settings.Secret.ViaFile)
        {
            return _resolvedSecret;
        }

        _secretFilePath = AgentSecretFile.Write(_dataDir, _resolvedSecret);
        return SecretFileArgPrefix + _secretFilePath;
    }

    /// <summary>
    /// Returns <c>@&lt;file&gt;</c>: a java argument file holding <c>-DproxyCredentials=user:password</c>, written
    /// with the secret file's ACL. Always a file, whatever <see cref="SecretSettings.ViaFile"/> says: remoting has no
    /// file form for <c>-proxyCredentials</c>, so the alternative is the process table, and every JDK that runs a
    /// current agent (9+) expands argument files. The path is not a secret; the file is deleted at shutdown.
    /// </summary>
    private string ResolveProxyCredentialsArgument()
    {
        _proxyCredentialsFilePath = AgentSecretFile.Write(
            _dataDir, AgentSecretFile.ProxyCredentialsFileName,
            AgentProxyJvmOptions.ProxyCredentialsArgumentFile(_settings.Connection.ProxyUsername, _proxyPassword));
        return SecretFileArgPrefix + _proxyCredentialsFilePath;
    }

    internal void ParseAgentOutput(string line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return;
        }

        // Read per line, not from the start-up settings: Logging:DebugMode is live (LogLevelController), so this is
        // what decides whether a Debug line is written at all.
        var debug = _logger.IsEnabled(LogLevel.Debug);

        // The header line of a two-line java.util.logging record goes to Debug; with that off it is neither
        // redacted nor logged. Stack-trace lines are not headers: they stay with their record's visibility below.
        if (!HasJavaLevelPrefix(line) && JavaLogHeader.Matches(line))
        {
            if (debug)
            {
                _logger.LogDebug(OutputMessageTemplate, SecretRedactor.Redact(line, _secretPatterns));
            }

            return;
        }

        // Redact the secret in case Jenkins echoes it on handshake failure — in any form it may come back in.
        line = SecretRedactor.Redact(line, _secretPatterns);

        if (line.StartsWith(InfoPrefix, StringComparison.Ordinal))
        {
            _logger.LogInformation(OutputMessageTemplate, line[InfoPrefix.Length..]);
        }
        else if (line.StartsWith(WarningPrefix, StringComparison.Ordinal))
        {
            _logger.LogWarning(OutputMessageTemplate, line[WarningPrefix.Length..]);
        }
        else if (line.StartsWith(SeverePrefix, StringComparison.Ordinal))
        {
            Interlocked.Increment(ref _severeCount);
            _severeEventCounter.Add(1);
            _logger.LogError(OutputMessageTemplate, line[SeverePrefix.Length..]);
        }
        else if (debug)
        {
            _logger.LogDebug(OutputMessageTemplate, line);
        }
        else
        {
            _logger.LogInformation(OutputMessageTemplate, line);
        }
    }

    private static bool HasJavaLevelPrefix(string line) =>
        line.StartsWith(InfoPrefix, StringComparison.Ordinal)
        || line.StartsWith(WarningPrefix, StringComparison.Ordinal)
        || line.StartsWith(SeverePrefix, StringComparison.Ordinal);

    // ─── Watchdog / supervision loop ──────────────────────────────────────────

    /// <summary>
    /// Supervises the agent for the service lifetime. Two independent states:
    /// <list type="bullet">
    /// <item><b>No live agent</b> — connect, download, start, with backoff. A controller that is unreachable
    /// (transient outage / maintenance) is retried indefinitely and never counts toward the give-up budget.</item>
    /// <item><b>Live agent</b> — wait for the stability window or an exit. A real exit before stability is a
    /// crash; consecutive crashes count toward <c>Recovery:MaxRetries</c>, and exceeding it stops the service
    /// (so SCM sees it stop) rather than leaving a dead agent behind a RUNNING service. Below that, the next
    /// start waits out the same backoff as a failed bring-up (<see cref="ComputeCrashDelaySeconds"/>).</item>
    /// </list>
    /// </summary>
    private async Task RunSupervisionLoop(CancellationToken ct)
    {
        _logger.LogInformation("Watchdog started");

        var crashCount = 0;      // consecutive real agent deaths — the only thing that trips give-up
        var bringUpAttempts = 0; // consecutive failed connect/download/start attempts — drive backoff only
        var crashDelaySec = 0;   // backoff owed by a crash before stability, paid before the next bring-up

        while (true)
        {
            // Single shutdown gate for every path back to the loop top. Killing here (idempotent) closes
            // the stop-during-bring-up race: StopAsync's own KillAgent runs while _agent may still be null,
            // and the launcher can assign a freshly started process AFTER that — without this gate the loop
            // would exit on the cancelled token and orphan the just-started java.exe past service shutdown.
            if (_stopping || ct.IsCancellationRequested)
            {
                KillAgentNotOwnedByGracefulStop();
                ct.ThrowIfCancellationRequested();
                return;
            }

            // Snapshot the field: StopAsync (another thread) nulls _agent via KillAgent, so dereferencing
            // the field after a null-check races an NRE during a clean stop.
            var agent = _agent;
            if (agent is null)
            {
                if (crashDelaySec > 0)
                {
                    _logger.LogInformation("Watchdog: waiting {Delay}s before restarting the agent...", crashDelaySec);
                    var owed = crashDelaySec;
                    crashDelaySec = 0;
                    await Task.Delay(TimeSpan.FromSeconds(owed), ct);
                }
                else if (bringUpAttempts > 0)
                {
                    var delay = ComputeBackoffDelaySeconds(bringUpAttempts, _backoffBaseSec, _backoffMaxSec, BackoffMultiplier);
                    if (delay > 0)
                    {
                        _logger.LogInformation("Watchdog: waiting {Delay}s before the next connect attempt...", delay);
                        await Task.Delay(TimeSpan.FromSeconds(delay), ct);
                    }
                }

                bringUpAttempts = await TryBringUpAgent(ct) ? 0 : bringUpAttempts + 1;
                continue;
            }

            // Link a per-iteration CTS so the stability timer is cancelled the moment the agent exits,
            // instead of leaving a live 60s timer per cycle to accumulate under frequent restarts.
            using (var stabilityCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                await Task.WhenAny(agent.Exited, Task.Delay(_stabilityMs, stabilityCts.Token));
                await stabilityCts.CancelAsync();
            }

            // Intentional shutdown: StopAsync set _stopping and killed the agent. Do not treat that as a crash.
            if (_stopping)
            {
                return;
            }

            ct.ThrowIfCancellationRequested();

            if (!agent.Exited.IsCompleted && !agent.HasExited)
            {
                // Stability window elapsed, agent still running.
                _currentRunReachedStability = true;
                if (crashCount > 0)
                {
                    crashCount = 0;
                    _logger.LogInformation("Watchdog: Agent stable for {Seconds}s. Crash counter reset.", _stabilityMs / 1000);
                }

                continue;
            }

            // ── Real agent death ──
            var severeCount = Interlocked.Exchange(ref _severeCount, 0);
            if (severeCount > 0)
            {
                _logger.LogWarning("Watchdog: Agent emitted {Count} SEVERE event(s) before exiting.", severeCount);
            }

            var exitCode = ReadExitCode(agent);
            ReportMemoryLimit(agent);

            // A stop can begin after the check above, while the agent's own exit is being read: StopAsync then
            // kills and disposes it on its thread. The exit is still the stop, not a crash to count or recover.
            if (_stopping)
            {
                return;
            }

            KillAgent(deliberateStop: false);
            ApplyAutoTransportFallback(agentActuallyExited: true);

            crashCount++;
            _logger.LogWarning("Watchdog: Agent exited (code: {Code}). Crash {Count}.", exitCode, crashCount);

            if (HasExceededMaxRetries(crashCount, _settings.Recovery.MaxRetries))
            {
                _logger.LogError(
                    "Watchdog: Max retries ({Max}) exceeded — the agent keeps crashing. Stopping the service.",
                    _settings.Recovery.MaxRetries);
                StopAsFailed(ct);
                return;
            }

            crashDelaySec = ComputeCrashDelaySeconds(_currentRunReachedStability, crashCount, _backoffBaseSec, _backoffMaxSec);
        }
    }

    /// <summary>
    /// Stops the host because the service failed, with a failure exit code so SCM's recovery actions run (see
    /// <see cref="ServiceExitStatus"/>). A stop that was already requested is not marked: SCM would otherwise
    /// restart a service the operator has just stopped.
    /// </summary>
    private void StopAsFailed(CancellationToken stoppingToken)
    {
        if (!stoppingToken.IsCancellationRequested && !_stopping)
        {
            _exitStatus.MarkFailed();
        }

        _lifetime.StopApplication();
    }

    /// <summary>
    /// One bring-up attempt: connectivity → jar download → start. Returns false (to be retried with backoff)
    /// both when the controller is unreachable and when download/start fails. Never counts toward give-up.
    /// </summary>
    private async Task<bool> TryBringUpAgent(CancellationToken ct)
    {
        // First, and outside the try below: an unreachable controller would otherwise return (and retry forever)
        // before a missing work folder is ever reported, and the exception is an InvalidOperationException, which
        // that catch treats as retryable.
        EnsureWorkDirectoryPresent();
        EnsureAgentFolders();
        try
        {
            await TestConnectivity(ct);
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning("Watchdog: Jenkins unreachable — will keep retrying. {Reason}", ex.Message);
            return false;
        }

        try
        {
            await _jarDownloader.Download(new Uri(_settings.Connection.Url), _agentDir, ct);
            _agent = StartAgentProcess();

            // The first successful start is the initial launch; subsequent ones are restarts (metric).
            if (_hasStartedOnce)
            {
                _restartCounter.Add(1);
            }

            _hasStartedOnce = true;
            _logger.LogInformation("Jenkins Agent started (Java PID: {Pid}, transport: {Transport})",
                _agent.Id, _effectiveMethod);
            return true;
        }
        catch (Exception ex) when (ex is not (OperationCanceledException or WorkDirectoryMissingException))
        {
            _logger.LogError(ex, "Watchdog: Failed to download or start the agent — will retry");
            return false;
        }
    }

    /// <summary>
    /// Auto-mode transport fallback: when a <em>real</em> agent process exits before reaching the
    /// stability window, switch to the other transport for the next attempt (WebSocket ↔ Https).
    /// Delegates the decision to <see cref="AgentTransport.ShouldFallback"/>.
    /// </summary>
    private void ApplyAutoTransportFallback(bool agentActuallyExited)
    {
        if (!AgentTransport.ShouldFallback(_transportMethod, _currentRunReachedStability, agentActuallyExited))
        {
            return;
        }

        var previous = _effectiveMethod;
        _effectiveMethod = AgentTransport.Toggle(_effectiveMethod);
        _logger.LogWarning("Watchdog: {Previous} transport failed to stabilise — falling back to {Next}.",
            previous, _effectiveMethod);
    }

    /// <summary>
    /// The exit code of an agent the loop saw exit, or <see cref="UnknownExitCode"/>. A stop that begins once the
    /// loop has seen the exit disposes the process on another thread, and a disposed process throws rather than
    /// answering (<see cref="ObjectDisposedException"/> is an <see cref="InvalidOperationException"/>).
    /// </summary>
    internal static int ReadExitCode(IAgentProcess agent)
    {
        try
        {
            return agent.HasExited ? agent.ExitCode : UnknownExitCode;
        }
        catch (InvalidOperationException)
        {
            return UnknownExitCode;
        }
    }

    // Agent:JobMemoryLimitMb (#136): a commit over the cap fails, so a JVM that hit it dies of an allocation failure
    // that names nothing; say so. Read before the kill disposes the job; a stop on another thread can dispose it
    // first (see ReadExitCode), and then there is nothing to report.
    private void ReportMemoryLimit(IAgentProcess agent)
    {
        long? peakUsed;
        try
        {
            peakUsed = agent.PeakJobMemoryUsed;
        }
        catch (InvalidOperationException)
        {
            return;
        }

        if (peakUsed is { } peak && _jobLimits.ReachedMemoryLimit(peak))
        {
            _logger.LogWarning(
                "Watchdog: the agent's processes reached {Setting} ({Limit} MB, peak {Peak} MB); an allocation over it " +
                "fails, which can end the agent or a build. Raise the limit if this is expected.",
                ConfigKeys.Agent.JobMemoryLimitMbPath, _jobLimits.MemoryLimitMb, peak / (1024 * 1024));
        }
    }

    internal static bool HasExceededMaxRetries(int crashCount, int maxRetries) =>
        maxRetries > 0 && crashCount > maxRetries;

    // Exponential backoff: base * multiplier^(attempt-1), capped at max. Pure so the curve is unit-testable.
    internal static int ComputeBackoffDelaySeconds(int attempt, int baseSec, int maxSec, double multiplier) =>
        (int)Math.Min(baseSec * Math.Pow(multiplier, attempt - 1), maxSec);

    /// <summary>
    /// The wait before restarting a crashed agent: none when the run had been stable (an isolated failure is
    /// restarted at once), otherwise the bring-up curve by consecutive crashes, so an agent that dies on start is
    /// not relaunched in a tight loop until <c>Recovery:MaxRetries</c> (or forever, when that is 0).
    /// </summary>
    internal static int ComputeCrashDelaySeconds(bool runReachedStability, int crashCount, int baseSec, int maxSec) =>
        runReachedStability ? 0 : ComputeBackoffDelaySeconds(crashCount, baseSec, maxSec, BackoffMultiplier);

    /// <summary>
    /// The shutdown gate's kill: an agent StopAsync's graceful wait owns is left to it (StopAsync kills it once
    /// the wait ends); any other, such as one a bring-up published after StopAsync took its snapshot, is killed
    /// here. Internal so a test can run the gate while a graceful wait is held open.
    /// </summary>
    internal void KillAgentNotOwnedByGracefulStop()
    {
        IAgentProcess? agent;
        lock (_gracefulOwnerLock)
        {
            // Take it inside the lock, so a stop beginning now cannot snapshot an agent this gate then kills.
            if (ReferenceEquals(Volatile.Read(ref _agent), _gracefulStopAgent))
            {
                return;
            }

            agent = Interlocked.Exchange(ref _agent, null);
        }

        KillTakenAgent(agent, deliberateStop: true); // the gate runs only on _stopping or cancellation
    }

    private void KillAgent(bool deliberateStop)
    {
        // Take ownership atomically. StopAsync (host thread) and the supervision loop both call this, and the
        // field must be read exactly once: a null-check followed by four more reads let one thread null the
        // field between another's check and its first dereference (NRE out of StopAsync or ExecuteAsync), and
        // let both threads get past the check and Kill/Dispose the same instance twice. This is the same
        // snapshot rule the loop already follows for _agent — it just wasn't applied here.
        KillTakenAgent(Interlocked.Exchange(ref _agent, null), deliberateStop);
    }

    /// <summary>Kills and disposes an agent the caller has already taken out of <c>_agent</c>.</summary>
    private void KillTakenAgent(IAgentProcess? agent, bool deliberateStop)
    {
        if (agent is null)
        {
            return;
        }

        _logger.LogDebug("Killing agent process tree (PID: {Pid})", agent.Id);
        // Never throws — handled inside the launcher. A deliberate stop also takes the build processes the agent
        // left behind when it exited on the stop signal; a crash does not, as before.
        if (deliberateStop || _stopping)
        {
            agent.KillAll();
        }
        else
        {
            agent.Kill();
        }

        agent.Dispose();

        // The SEVERE tally belongs to the run that produced it. The crash path reads and clears it just
        // before calling this; clearing here stops a deliberate kill (shutdown, session migration) from
        // carrying its lines over and inflating the *next* run's crash report.
        Interlocked.Exchange(ref _severeCount, 0);
    }

    public override void Dispose()
    {
        _meter.Dispose();
        base.Dispose();
    }
}
