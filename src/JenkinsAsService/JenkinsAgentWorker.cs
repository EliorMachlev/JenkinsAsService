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

    // ─── Misc ─────────────────────────────────────────────────────────────────
    private const int ConnectivityTimeoutMs = 2_000;

    // A proxy answers CONNECT once its own connection to the endpoint is made or has failed.
    private const int ProxyAnswerTimeoutMs = 10_000;
    private const int BannerWidth = 80;
    private const char BannerChar = '=';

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
    // Folders:JarCache/TempDirectory/HomeDirectory and the effective work folders; set by ValidateSettings.
    private AgentFolderResolver _folders = null!;

    // The host's stop token, kept for work that outlives a single call (the background temp cleanup).
    private CancellationToken _cleanupToken;
    // Jvm:Arguments and Remoting:Arguments split into arguments once: settings are read at startup only.
    private IReadOnlyList<string> _userJvmArguments = [];
    private IReadOnlyList<string> _customArguments = [];
    private AgentRemotingOptions.CustomOverrides _customOverrides = new(null, null, null, false);
    private string _javaExe = "";
    private int? _javaMajor;
    private JavaVersion? _javaVersion;
    private string _agentName = "";
    // Decrypted once at start; the patterns are kept apart so output parsed before a start redacts nothing.
    private AgentConnectionSecrets _secrets = null!;
    // Built once every startup input is resolved; each launch asks it for a start info.
    private AgentCommandLine _commandLine = null!;

    // Whether this bring-up checks Inbound:Direct with the agent's Java: always for Jvm, for NativeThenJvm once the
    // service's own check failed. Set by TestConnectivity.
    private bool _directNeedsJvmProbe;
    private string[] _secretPatterns = [];
    private AgentJvmPlan _jvmPlan = new([], false, []);
    private bool _javaReportMade;
    private string? _caCertificatePath;
    private readonly LoadedCaCertificate? _preloadedCaCertificate;
    private string? _remotingLogFile;
    private string? _loggingConfigFile;
    private AgentJobLimits _jobLimits = AgentJobLimits.None;
    private AgentEndpoint _endpoint;
    // Inbound:Method as the transport logic sees it: -direct and -jnlpUrl are always direct TCP.
    private ConnectionMethod _transportMethod;
    private ConnectionMethod _effectiveMethod;
    private bool _currentRunReachedStability;
    // Windows-ROOT-Auto: this run reported a certificate-trust failure; set by the output readers, reset per launch.
    private volatile bool _trustFailureSeen;
    // Windows-ROOT-Auto fell back from the machine store to the account's for the rest of the service run.
    private bool _trustStoreFellBack;
    private bool _hasStartedOnce;
    private volatile bool _stopping;
    private IAgentProcess? _agent;
    private int _severeCount;

    // OrphanCleanup: what a crashed agent left running, until Jenkins can no longer reattach to it.
    private readonly CrashedAgentCleanup _crashCleanup;

    // An agent of this service run logged that it connected. Until then the line may be switched off by the operator's
    // own logging configuration, and a started agent has to count as a connected one.
    private volatile bool _connectedLineSeen;

    // JarUpdate:Enabled's schedule for the running agent; null when it is off or no agent has started.
    private AgentJarUpdate? _jarUpdate;

    // Whether the last java.util.logging record was a CONFIG/FINE-family one: the stack trace that follows it then
    // goes to Debug too instead of surfacing at Information once debug is off. Kept per stream (java.util.logging
    // writes to stderr), so a line on stdout never ends a record on stderr; reset at each start. Only
    // stack-trace-shaped lines (StackTraceLine) count as its continuation. Other lines are logged as usual and end
    // the record only once its trace has frames (AtFrame): before the first frame they can be the rest of a
    // multi-line exception message, whose frames must still stay at Debug.
    private sealed class DebugRecord
    {
        public volatile bool InRecord;
        public volatile bool AtFrame;

        public void Reset()
        {
            InRecord = false;
            AtFrame = false;
        }
    }

    private readonly DebugRecord _stdoutRecord = new();
    private readonly DebugRecord _stderrRecord = new();

    // A frame of a stack trace (the "at" lines and "... N more"), as opposed to a throwable line.
    private static readonly System.Text.RegularExpressions.Regex StackFrameLine = new(
        @"^(?:\s+at\s|\s*\.\.\. \d+ more)",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    // The cause or a suppressed exception of the trace before it.
    private static readonly System.Text.RegularExpressions.Regex NestedTraceLine = new(
        @"^\s*(?:Caused by|Suppressed): ",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static readonly System.Text.RegularExpressions.Regex StackTraceLine = new(
        @"^(?:\s+at\s|\s*\.\.\. \d+ more|\s*(?:Caused by|Suppressed): |(?:[\w$]+\.)+[\w$]*(?:Exception|Error|Throwable)\b)",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    // Timing is instance state (defaulted from the consts) so tests can shrink the stability window and
    // backoff to milliseconds and drive the full supervision loop deterministically.
    private int _stabilityMs = StabilityMs;
    private int _backoffBaseSec = BackoffBaseSec;
    private int _backoffMaxSec = BackoffMaxSec;

    // Service:StopTimeout, resolved once. Instance state for the same reason as the timing above.
    private TimeSpan _stopTimeout;

    // The graceful stop runs once however many times StopAsync is called; later callers await the first.
    private Task? _gracefulStop;

    // The agent StopAsync's graceful wait owns: the loop's shutdown gate must leave it to that wait (and the
    // kill after it), or a gate reached just after a bring-up or a stability check would kill it before
    // Service:StopTimeout. Written and compared under _gracefulOwnerLock so the gate never sees the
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

    private readonly JavaReportFile _javaReportFile;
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
        ServiceExitStatus exitStatus,
        LoadedCaCertificate? preloadedCaCertificate = null,
        JavaReportFile? javaReportFile = null)
    {
        _javaReportFile = javaReportFile ?? new JavaReportFile();
        _preloadedCaCertificate = preloadedCaCertificate;
        _logger = logger;
        _settings = settings.Value;
        _jarDownloader = jarDownloader;
        _connectivityChecker = connectivityChecker;
        _secretResolver = secretResolver;
        _launcher = launcher;
        _lifetime = lifetime;
        _exitStatus = exitStatus;
        _basePath = AppContext.BaseDirectory;
        _stopTimeout = TimeSpan.FromSeconds(ServiceLifecycle.StopTimeoutSeconds(_settings.Service.StopTimeout));

        _crashCleanup = new CrashedAgentCleanup(
            _settings.OrphanCleanup.Enabled ? _settings.OrphanCleanup.After.Value : null, logger);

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
        _cleanupToken = stoppingToken;
        // First, before anything that can refuse the start: a start that keeps failing (a refused config, a secret
        // that no longer resolves) would otherwise leave a crashed run's credential files on disk indefinitely.
        DeleteStaleLaunchFiles();
        if (_exitStatus.Failed)
        {
            // Program's pre-flight refused the configuration and logged why. It runs the host anyway under SCM, so
            // the stop is reported with a failure exit code that recovery acts on; there is nothing to start.
            _lifetime.StopApplication();
            return;
        }

        try
        {
            LogStartupBanner();

            ValidateSettings(stoppingToken);
            ResolveJavaPath();
            // After the Java version is known: the default trust store (Windows-ROOT-Auto) depends on it.
            PlanJvmOptions();
            if (_jvmPlan.TrustStoreFile is { } trustStoreFile)
            {
                TrustStoreRules.CheckFile(trustStoreFile);
            }

            CheckArgumentFileCharset();
            _commandLine = CreateCommandLine();

            // A crash, kill or power loss skips the delete in StopAsync and leaves the files below on disk -
            // possibly holding a credential from before the operator changed how it is stored. Start clean.
            DeleteLaunchFiles();

            // The same kind of death ends the agent with it, through its job. Where Windows refused the job the agent
            // is still running and connected: stop it before a second one starts under the same name (JENKINS-39231's
            // Runaway Process Killer).
            if (AgentPidFile.KillLeftover(_dataDir, msg => _logger.RelayedWarning(msg)) is { } leftover)
            {
                _logger.LeftoverAgentStopped(leftover.Name, leftover.Id);
            }

            // Connect, download and start are all handled inside the supervision loop's bring-up path, so a
            // transient outage at boot (DNS/network not up yet, Jenkins mid-restart) retries with backoff
            // instead of faulting the whole service.
            await RunSupervisionLoop(stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal shutdown
        }
        catch (Exception ex) when (ex is WorkDirectoryMissingException or LeftoverAgentException)
        {
            // An operator condition, not a fault: the message says what to do, a stack trace would only bury it.
            _logger.ServiceStopping(ex.Message);
            StopAsFailed(stoppingToken);
        }
        catch (Exception ex)
        {
            // Non-transient failure (bad config, unresolvable secret, missing Java). Retrying will not help,
            // so shut the host down cleanly rather than faulting — SCM recovery, if configured, restarts us.
            _logger.ServiceFailed(ex);
            StopAsFailed(stoppingToken);
        }
        finally
        {
            // StopAsync deletes them too, but a bring-up already past the shutdown gate can still write one after
            // that (the late agent is killed by the gate; its files are not). The supervision loop has exited here,
            // so nothing can write a launch file any more.
            DeleteLaunchFiles();

            // Given up (Recovery:MaxRetries, a failure): no agent comes back. A stop does it itself, after its wait.
            if (!_stopping)
            {
                _crashCleanup.Close();
            }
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

    // DeleteLaunchFiles for the configured data folder, before the settings are validated: same names, same refusal
    // of a configured input at one of them. A folder that cannot be worked out is left to the validation to report.
    private void DeleteStaleLaunchFiles()
    {
        try
        {
            // A relative folder would resolve against the working folder (System32 for a service): not ours.
            if (DataPaths.DataDirectoryProblem(_settings.Folders.Data) is not null)
            {
                return;
            }

            var dataDir = DataPaths.ComputeDataDirectory(_settings.Folders.Data);
            ServiceSettingsValidator.RefuseServiceFileInputs(_settings, dataDir);
            foreach (var name in AgentSecretFile.LaunchFileNames)
            {
                AgentSecretFile.Delete(Path.Join(dataDir, name));
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or IOException
                                       or UnauthorizedAccessException or NotSupportedException
                                       or System.Security.SecurityException)
        {
            // Validation reports the same problem, by name.
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        _logger.StopRequested();
        // Ask the agent to exit and wait for its processes, bounded by Service:StopTimeout; whatever is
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

                var waiting = Stopwatch.StartNew();
                if (await StopAgentGracefully(owned, cancellationToken))
                {
                    // Steps a crashed agent left behind and this one took over are its builds too.
                    await _crashCleanup.WaitForStepsAsync(_stopTimeout - waiting.Elapsed, cancellationToken);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                // The host's deadline, while waiting for those steps: kill now.
                _logger.ShutdownDeadlineReached();
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Whatever went wrong while waiting, the kill and the secret-file delete below still run.
                _logger.GracefulStopFailed(ex);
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
        _crashCleanup.Close();
        DeleteLaunchFiles();
        _logger.AgentStopped();
        OnStopKilledForTests?.Invoke();
        await base.StopAsync(cancellationToken);
    }

    /// <summary>
    /// The graceful half of a stop: CTRL+C to <c>java.exe</c>, then a wait of up to the stop timeout for it and
    /// every process it started to exit. Never kills - the caller does, whatever this returns - and never
    /// throws. Logs what it is about to cut off, which is the point of having waited. True when all of it exited.
    /// </summary>
    private async Task<bool> StopAgentGracefully(IAgentProcess? agent, CancellationToken cancellationToken)
    {
        if (agent is null)
        {
            return false;
        }

        var seconds = (int)_stopTimeout.TotalSeconds;
        if (_stopTimeout <= TimeSpan.Zero)
        {
            _logger.KillingWithoutStopSignal(ConfigKeys.Service.StopTimeoutPath);
            return false;
        }

        if (!agent.RequestGracefulExit(out var failure))
        {
            // No signal means nothing will exit on its own: waiting would only delay the same kill.
            _logger.StopSignalNotSent(failure);
            return false;
        }

        _logger.StopSignalSent(agent.Id, seconds);

        bool exited;
        try
        {
            exited = await agent.WaitForTreeExitAsync(_stopTimeout, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            _logger.ShutdownDeadlineReached();
            exited = false;
        }

        if (exited)
        {
            _logger.AgentExitedInTime();
            return true;
        }

        var survivors = agent.RunningProcesses();
        if (survivors.Count > 0)
        {
            _logger.StopTimeoutReached(
                seconds, survivors.Count, string.Join(", ", survivors), ConfigKeys.Service.StopTimeoutPath);
        }

        return false;
    }

    // Test seam: shrink the stability window and backoff so the supervision loop runs in milliseconds.
    internal void UseFastTimingForTests(int stabilityMs = 50, int backoffBaseSec = 0, int backoffMaxSec = 0)
    {
        _stabilityMs = stabilityMs;
        _backoffBaseSec = backoffBaseSec;
        _backoffMaxSec = backoffMaxSec;
    }

    // Test seam: a stop timeout below the one-second granularity of Service:StopTimeout.
    internal void UseStopTimeoutForTests(TimeSpan stopTimeout) => _stopTimeout = stopTimeout;

    private void LogStartupBanner()
    {
        var banner = new string(BannerChar, BannerWidth);
        _logger.BannerLine(banner);
        _logger.ServiceStarting(Environment.ProcessId);
        _logger.BaseDirectory(_basePath);
        _logger.BannerLine(banner);
    }

    // ─── Validation ─────────────────────────────────────────────────────────

    private void ValidateSettings(CancellationToken cancellationToken = default)
    {
        ServiceSettingsValidator.Validate(_settings);
        ServiceSettingsValidator.RefuseDebuggerInEnvironment(_settings, new ProcessStartInfo().Environment);

        var uri = new Uri(_settings.Url);
        if (uri.Scheme != Uri.UriSchemeHttps)
        {
            // The agent.jar download pre-authenticates, so HTTP Basic credentials go out on its first request too.
            // The message names the username setting only: CodeQL's cs/cleartext-storage reads any symbol whose name
            // says "password" as the secret itself, and the setting's name is all this ever held.
            var sent = string.IsNullOrWhiteSpace(_settings.HttpAuth.Username)
                ? "agent secret"
                : $"agent secret and the HTTP Basic credentials ({ConfigKeys.HttpAuth.UsernamePath} and its password)";
            _logger.UnencryptedUrl(uri.Scheme, sent);
            if (_settings.JarUpdate.Enabled)
            {
                // JENKINS-39237: Jenkins' own Windows services auto-upgrade remoting only over HTTPS, since a jar
                // fetched over http can be swapped in transit. A start still has to download one; a running agent
                // is not restarted onto one unprompted.
                _logger.JarUpdateIgnored(ConfigKeys.JarUpdate.EnabledPath, ConfigKeys.Url, uri.Scheme);
            }
        }

        if (ServiceSettingsValidator.JnlpUrlWarning(_settings) is { } jnlpWarning)
        {
            _logger.RelayedWarning(jnlpWarning);
        }

        if (ServiceSettingsValidator.SecretModeWarning(_settings) is { } modeWarning)
        {
            _logger.RelayedWarning(modeWarning);
        }

        if (string.IsNullOrWhiteSpace(_settings.AgentName))
        {
            _agentName = Environment.MachineName;
            _logger.AgentNameDefaulted(_agentName);
        }
        else
        {
            _agentName = _settings.AgentName.Trim();
        }

        _secrets = AgentConnectionSecrets.Resolve(_settings, _secretResolver);
        _secretPatterns = _secrets.RedactionPatterns;
        _logger.SecretResolved(SecretReference.Parse(_settings.Secret).Mode);

        var dataDir = DataPaths.ResolveDataDirectory(_settings.Folders.Data);
        // Set only after ValidateSettings refused a configured input at a launch file's name: the clean-up on the way
        // out deletes by name in this folder.
        _dataDir = dataDir;
        _agentDir = DataPaths.ResolveAgentDirectory(_dataDir);
        // With FailIfWorkDirIsMissing a missing work folder is what the operator asked to be told about, so it is
        // not created here; AgentFolderResolver.EnsureWorkDirectoryPresent checks it before every start.
        _workDir = _settings.Remoting.FailIfWorkDirIsMissing
            ? DataPaths.ComputeWorkDirectory(_dataDir)
            : DataPaths.ResolveWorkDirectory(_dataDir);
        _logger.DataDirectories(_dataDir, _agentDir, _workDir);
        _userJvmArguments = AgentProxyPorts.Complete(AgentArgumentParser.Parse(_settings.Jvm.Arguments),
            _logger.ProxyPortReplaced);
        _customArguments = AgentArgumentParser.Parse(_settings.Remoting.Arguments);
        _customOverrides = AgentRemotingOptions.OverridesIn(_customArguments);
        // Before the agent folders: one under work\ (TempDirectory = work/temp) would otherwise re-create the
        // missing work folder and hide exactly what FailIfWorkDirIsMissing is meant to report.
        _folders = new AgentFolderResolver(_settings, _dataDir, _agentDir, _workDir, _customOverrides, _logger);
        _folders.EnsureWorkDirectoryPresent();
        _folders.Resolve(cancellationToken);
        ResolveConnectionFiles();
        ResolveRemotingLogging();
        ResolveJobLimits();

        _endpoint = AgentConnectionOptions.EndpointOf(_settings);
        _transportMethod = AgentConnectionOptions.TransportMethod(_settings);
        _effectiveMethod = AgentTransport.InitialMethod(_transportMethod);
        _logger.ConnectionMethodChosen(_settings.Inbound.Method, _effectiveMethod);
        LogEndpoint();
        LogRemotingOptions();
    }

    // Startup-only settings whose effect depends on the transport: said once, at start.
    private void LogRemotingOptions()
    {
        if (!string.IsNullOrWhiteSpace(_settings.Remoting.NoReconnectAfter)
            && AgentTransport.UsesWatchdogReconnect(_transportMethod))
        {
            _logger.NoReconnectIgnored(
                ConfigKeys.Remoting.NoReconnectAfterPath, ConfigKeys.Inbound.MethodPath,
                AgentRemotingOptions.NoReconnectOption);
        }

        if (_transportMethod != ConnectionMethod.Auto)
        {
            return;
        }

        if (!string.IsNullOrWhiteSpace(_settings.Inbound.Tunnel))
        {
            _logger.TunnelOnlyOnTcp(ConfigKeys.Inbound.TunnelPath);
        }

        if (_secrets.HasHttpCredentials)
        {
            _logger.HttpAuthOnlyOnTcp(ConfigKeys.HttpAuth.UsernamePath);
        }

        if (_secrets.WebSocketHeaders.Count > 0)
        {
            _logger.HeadersOnlyOnWebSocket(ConfigKeys.Inbound.WebSocketHeadersPath);
        }
    }

    // How the agent reaches the controller, when it is not the usual Url.
    private void LogEndpoint()
    {
        switch (_endpoint)
        {
            case AgentEndpoint.Direct:
                _logger.ConnectingDirectly(
                    _settings.Inbound.Direct.Trim(), ConfigKeys.Inbound.DirectPath, ConfigKeys.Url);
                break;
            case AgentEndpoint.JnlpUrl:
                _logger.ConnectingThroughJnlpUrl(ConfigKeys.Inbound.JnlpUrlPath, ConfigKeys.Url);
                break;
        }
    }

    // The HTTP Basic pair and the WebSocket headers reach remoting in UTF-8 argument files; refuse what an older
    // JVM would read back differently. Needs the Java version, so it runs after ResolveJavaPath.
    private void CheckArgumentFileCharset()
    {
        RequireArgumentFileSupport(_jvmPlan.PassProxyCredentials, ConfigKeys.Proxy.PassCredentialsPath,
            "credentials go", "turn the option off");
        RequireArgumentFileSupport(_jvmPlan.PassTrustStorePassword, ConfigKeys.TrustStore.PasswordPath,
            "password goes", "clear the setting");

        if (AgentConnectionOptions.ArgumentFileCharsetProblem(_javaMajor,
            _userJvmArguments, _settings.Jvm.EffectiveEncoding,
            [
                (ConfigKeys.HttpAuth.UsernamePath, _secrets.HasHttpCredentials ? _settings.HttpAuth.Username : null),
                (ConfigKeys.HttpAuth.PasswordPath, _secrets.HttpPassword),
                .. _secrets.WebSocketHeaders.Select(h => (ConfigKeys.Inbound.WebSocketHeadersPath, (string?)(h.Key + h.Value))),
                // -cert @<.agent-cert.args> holds the certificate's path, read back with the same charset.
                (ConfigKeys.CaCertificate, _caCertificatePath),
            ]) is { } problem)
        {
            throw new InvalidOperationException(problem);
        }
    }

    // A JVM option in an @argfile is expanded by the Java 9+ launcher only: Java 8 would take it for the main class
    // and exit at every start. An undetected version is let through.
    private void RequireArgumentFileSupport(bool used, string setting, string whatGoes, string remedy)
    {
        if (used && _javaMajor is < 9)
        {
            throw new InvalidOperationException(
                $"{setting} needs Java 9 or later (the {whatGoes} to the JVM in an argument file, which Java "
                + $"{_javaMajor} does not read). Use a newer Java, or {remedy}.");
        }
    }

    // CaCertificate (#121): read once here as remoting will, so a bad file stops the service now.
    private void ResolveConnectionFiles()
    {
        var path = AgentDirectories.Resolve(_dataDir, _settings.CaCertificate);
        if (path is null)
        {
            return;
        }

        // Program read and validated this very file for the jar download; reuse that (C9). The preloaded
        // certificate is the handler's, so it is not disposed here; a load of our own is.
        var preloaded = _preloadedCaCertificate is { } p && PathRules.SamePath(p.Path, path) ? p : null;
        var extra = preloaded?.ExtraCertificates ?? false;
        using var own = preloaded is null ? CaCertificateFile.Load(path, out extra) : null;
        var certificate = preloaded?.Certificate ?? own!;
        _caCertificatePath = path;
        _logger.ExtraCaTrusted(ConfigKeys.CaCertificate, certificate.Subject, certificate.NotAfter);
        if (extra)
        {
            _logger.ExtraCaCertificatesIgnored(ConfigKeys.CaCertificate);
        }
    }

    // The folders the remoting log may not be in (FolderClash): the agent.jar cache, remoting's jar cache wherever
    // it is (configured, overridden in Remoting:Arguments, or remoting's default under the internal folder) and
    // the heap-dump folder and the service-only folder.
    private IEnumerable<(string Name, string? Folder)> RemotingLogFolderClashes()
    {
        var jarCacheOverride = _folders.JarCacheOverride();
        return
        [
            ($"the {AgentJar.FileName} cache folder", _agentDir),
            ($"'{ConfigKeys.Folders.JarCachePath}'", _folders.JarCacheDir),
            ($"the {AgentRemotingOptions.JarCacheOption} folder of '{ConfigKeys.Remoting.ArgumentsPath}'", jarCacheOverride),
            ("remoting's jar cache",
                _folders.JarCacheDir is null && jarCacheOverride is null
                    ? Path.Join(_folders.EffectiveInternalDirectory(), AgentRemotingOptions.DefaultJarCacheFolderName)
                    : null),
            ("the heap-dump folder", DataPaths.HeapDumpFolderPath(_dataDir)),
            ("the service's own folder", DataPaths.ServiceFolderPath(_dataDir)),
        ];
    }

    // Remoting:LogFile and Remoting:LoggingConfig (#125); with Logging:Level Debug and no LoggingConfig, a
    // generated configuration that logs remoting at FINE.
    private void ResolveRemotingLogging()
    {
        var remoting = _settings.Remoting;
        _remotingLogFile = AgentDirectories.Resolve(_dataDir, remoting.LogFile);
        // Before PrepareFolder, which would create (and restrict) a folder inside one of them.
        if (_remotingLogFile is not null && RemotingLog.IsServiceLog(_remotingLogFile, _dataDir))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Remoting.LogFilePath}' names one of the service's own log files " +
                $"({DataPaths.TextLogFileName}, {DataPaths.CompactLogFileName} or a rolled copy), which remoting would " +
                "truncate. Choose another log file.");
        }

        if (_remotingLogFile is not null && RemotingLog.FolderClash(_remotingLogFile, RemotingLogFolderClashes()) is { } folder)
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Remoting.LogFilePath}' is inside {folder}, whose contents are replaced or deleted " +
                "without regard to the log. Choose a log file in another folder.");
        }

        if (_remotingLogFile is not null
            && RemotingLog.PrepareFolder(_remotingLogFile, _dataDir, msg => _logger.RelayedWarning(msg)) is { } folderProblem)
        {
            throw new InvalidOperationException(folderProblem);
        }

        // Before anything below writes: the generated debug configuration would otherwise replace the log first.
        if (_remotingLogFile is not null)
        {
            var inputs = AgentSecretFile.LaunchFileNames
                .Select(name => ("the launch file " + name, (string?)Path.Join(_dataDir, name)))
                .Append((ConfigKeys.Remoting.LoggingConfigPath, AgentDirectories.Resolve(_dataDir, remoting.LoggingConfig)))
                .Append((JavaReport.FileName, Path.Join(_dataDir, JavaReport.FileName)))
                .Append((RemotingLog.DebugConfigFileName, Path.Join(_dataDir, RemotingLog.DebugConfigFileName)))
                .Append((ConfigKeys.CaCertificate, AgentDirectories.Resolve(_dataDir, _settings.CaCertificate)));
            if (RemotingLog.InputClash(_remotingLogFile, inputs) is { } clash)
            {
                throw new InvalidOperationException(
                    $"'{ConfigKeys.Remoting.LogFilePath}' names the same file as {clash}; the log is rotated before " +
                    "each start, which would move or delete it. Choose another log file.");
            }
        }

        _loggingConfigFile = AgentDirectories.Resolve(_dataDir, remoting.LoggingConfig);
        if (_loggingConfigFile is not null)
        {
            if (!File.Exists(_loggingConfigFile))
            {
                throw new InvalidOperationException(
                    $"'{ConfigKeys.Remoting.LoggingConfigPath}': the file {_loggingConfigFile} does not exist.");
            }

            // A java.util.logging configuration picks the handlers and the files they write, as the service account.
            if (OperatingSystem.IsWindows()
                && ServiceFolderAcl.UntrustedOwnerProblem(ConfigKeys.Remoting.LoggingConfigPath, _loggingConfigFile) is { } owner)
            {
                throw new InvalidOperationException(owner);
            }
        }
        else if (_settings.Logging.DebugMode)
        {
            _loggingConfigFile = Path.Join(_dataDir, RemotingLog.DebugConfigFileName);
            if (_caCertificatePath is not null
                && PathRules.SamePath(_caCertificatePath, _loggingConfigFile))
            {
                throw new InvalidOperationException(
                    $"'{ConfigKeys.CaCertificate}' names {RemotingLog.DebugConfigFileName}, which " +
                    $"'{ConfigKeys.Logging.LevelPath}' overwrites with the generated remoting logging configuration. " +
                    "Move the certificate to another file.");
            }

            // Created new with the secret file's DACL, never written into what is at the name: a file another user
            // left there would keep its owner and DACL, and they could then point a FileHandler anywhere.
            AgentSecretFile.Write(_dataDir, RemotingLog.DebugConfigFileName, RemotingLog.DebugConfig);
            _logger.RemotingDebugLog(_loggingConfigFile);
        }

        if (_remotingLogFile is not null || _loggingConfigFile is not null)
        {
            _logger.RemotingLogFiles(
                _remotingLogFile ?? "(remoting default)", _loggingConfigFile ?? "(remoting default)");
        }
    }

    // Limits:Priority, MemoryMb and CpuPercent (#136): applied to the job holding the whole tree.
    private void ResolveJobLimits()
    {
        _jobLimits = AgentJobLimits.From(_settings);
        if (_jobLimits.Any)
        {
            _logger.ResourceLimits(
                _jobLimits.Priority, _jobLimits.MemoryLimitMb > 0 ? $"{_jobLimits.MemoryLimitMb} MB" : "no cap",
                _jobLimits.CpuRatePercent > 0 ? $"{_jobLimits.CpuRatePercent}%" : "no cap");
        }
    }

    private AgentCommandLine CreateCommandLine() =>
        new(_settings, new AgentLaunchInputs(
            _dataDir, _agentDir, _workDir, _javaExe, _javaMajor, _agentName, _folders, _userJvmArguments,
            _customArguments, _caCertificatePath, _remotingLogFile, _loggingConfigFile, _endpoint, _transportMethod,
            _jvmPlan), _secrets, _logger);

    // The JVM flags derived from the native settings, decided at start and again only when Windows-ROOT-Auto falls
    // back to the account's store (ApplyTrustStoreFallback). Each warning is a conflict with Jvm:Arguments or a
    // setting the JVM cannot express.
    private void PlanJvmOptions()
    {
        _jvmPlan = AgentProxyJvmOptions.Build(_settings, _secrets.HasProxyCredentials, _dataDir, _javaVersion,
            _trustStoreFellBack, _secrets.HasTrustStorePassword);
        foreach (var warning in _jvmPlan.Warnings)
        {
            _logger.RelayedWarning(warning);
        }

        _logger.AgentJvmTrustAndProxy(
            TrustStoreDescription(), _settings.Proxy.ForAgent ? "on" : "off",
            _jvmPlan.PassProxyCredentials ? "passed via argument file" : "not passed");

        if (_jvmPlan.NoProxyHost is { } noProxyHost)
        {
            // Remoting's WebSocket transport goes direct only when NO_PROXY exempts the host too (#119).
            _logger.ControllerBypassesProxy(noProxyHost);
        }
    }

    // The trust store the agent JVM is given, and for Windows-ROOT-Auto which store it chose and why.
    private string TrustStoreDescription()
    {
        var trustStore = _settings.EffectiveTrustStore;
        if (trustStore.JvmType(_javaVersion, _trustStoreFellBack) is not { } type)
        {
            return "JDK cacerts";
        }

        if (!trustStore.IsAuto)
        {
            return _jvmPlan.PassTrustStorePassword ? $"{type} (password passed via argument file)" : type;
        }

        if (_trustStoreFellBack)
        {
            return $"{type} ({TrustStoreSettings.Auto}: {TrustStoreSettings.MachineRoot} did not establish trust)";
        }

        var java = _javaVersion is { } version ? $"Java {version}" : "an undetected Java version";
        return TrustStoreSettings.OpensMachineStore(_javaVersion)
            ? $"{type} ({TrustStoreSettings.Auto}: {java} reads the machine store; {TrustStoreSettings.UserRoot} if it fails trust)"
            : $"{type} ({TrustStoreSettings.Auto}: the machine store needs Java 17.0.17, 21.0.9 or 24 or later, found {java})";
    }

    private void ResolveJavaPath()
    {
        var javaHome = Environment.GetEnvironmentVariable("JAVA_HOME");
        _javaExe = JavaPathResolver.Resolve(_settings.Jvm.Path, javaHome);
        var java = JavaRuntimeInfo.Read(_javaExe, JavaPathResolver.SourceOf(_settings.Jvm.Path, javaHome, _javaExe));
        _logger.JavaFound(java.Describe());
        if (JavaPathResolver.FellBackFrom(_settings.Jvm.Path, _javaExe))
        {
            // Kept for installs whose JavaPath is the JDK root (it worked only through this fallback), but a
            // broken path must not switch JDKs silently.
            _logger.JavaPathFellBack("java.exe", Path.GetDirectoryName(_javaExe));
        }

        // Decides which encoding options the JVM is given; unknown is safe (it gets all of them, see AgentJvmOptions).
        _javaVersion = JavaRuntimeVersion.DetectVersion(_javaExe);
        _javaMajor = _javaVersion?.Feature;
        if (_javaMajor is null)
        {
            _logger.JavaVersionUnknown();
        }
    }

    // Route-aware: when the download reaches the controller through a proxy, the proxy is what must answer. A
    // proxy-only network (no direct route to the controller) would otherwise fail a direct probe forever, and
    // the proxy-aware download and agent would never get to run. Whether the controller answers through the
    // proxy is then the download's to find out, and a failed download is retried just the same.
    private async Task TestConnectivity(CancellationToken ct)
    {
        _directNeedsJvmProbe = _settings.Inbound.DirectProbe == DirectProbe.Jvm;
        var controller = new Uri(_settings.Url);
        var proxy = ProxyResolver.ForReachability(_settings.Proxy.Url, _settings.Proxy.Bypass);
        var (host, port, viaProxy) = ProxyResolver.ReachabilityTarget(controller, proxy);
        if (viaProxy)
        {
            _logger.ProbingProxy(host, port);
        }

        var probes = new List<Task> { _connectivityChecker.Check(host, port, ConnectivityTimeoutMs, ct) };

        // The agent's own endpoint, when it is not the controller URL the download uses. Both probes run at once; when
        // both fail, the controller's failure is the one reported, as when they ran one after another.
        switch (_endpoint)
        {
            case AgentEndpoint.Direct when _settings.Inbound.DirectProbe != DirectProbe.Jvm: // Jvm needs the jar: later
                probes.Add(ProbeDirect((host, port), ct));
                break;
            case AgentEndpoint.JnlpUrl:
                // Through the proxy when the agent JVM is given one (Proxy:ForAgent) and does not bypass it.
                var target = ProxyResolver.ReachabilityTarget(new Uri(_settings.Inbound.JnlpUrl.Trim()),
                    _settings.Proxy.ForAgent ? proxy : null);
                if ((target.Host, target.Port) != (host, port))
                {
                    probes.Add(_connectivityChecker.Check(target.Host, target.Port, ConnectivityTimeoutMs, ct));
                }

                break;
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
    }

    // Inbound:Direct by the agent's route (#191). alreadyProbed is where the controller's probe connects.
    private async Task ProbeDirect((string Host, int Port) alreadyProbed, CancellationToken ct)
    {
        var (host, port) = DirectTarget(_settings.Inbound.Direct);
        try
        {
            var route = AgentDirectRoute.Resolve(RouteJvmOptions(), _customArguments, ArgumentFileCharset(), _workDir,
                _commandLine.AgentEnvironment(), _jvmPlan.PassProxyCredentials ? _secrets.ProxyCredentialPair : null, host, port,
                MachineProxy());
            if (route.ProxyHost is { } proxyHost)
            {
                await _connectivityChecker.CheckThroughProxy(proxyHost, route.ProxyPort, route.ProxyCredentials, host,
                    port, ConnectivityTimeoutMs, ProxyAnswerTimeoutMs, ct);
            }
            else if ((host, port) != alreadyProbed)
            {
                await _connectivityChecker.Check(host, port, ConnectivityTimeoutMs, ct);
            }
        }
        catch (DirectRouteUnknownException ex) when (_settings.Inbound.DirectProbe != DirectProbe.NativeThenJvm)
        {
            _logger.DirectRouteUnknown(ex.Message);
        }
        catch (InvalidOperationException ex) when (_settings.Inbound.DirectProbe == DirectProbe.NativeThenAgent)
        {
            _logger.DirectProbeFailed(ex.Message);
        }
        catch (InvalidOperationException ex) when (_settings.Inbound.DirectProbe == DirectProbe.NativeThenJvm)
        {
            _logger.DirectProbeAsksJvm(ex.Message);
            _directNeedsJvmProbe = true;
        }
    }

    /// <summary>The machine's proxy, or null when it is not known; tests replace it.</summary>
    internal Func<System.Net.IWebProxy?> MachineProxy { get; set; } = AgentDirectRoute.MachineProxy;

    // The agent's JVM options that decide its route and how it reads an @file, in the order it gets them.
    private List<string> RouteJvmOptions()
    {
        List<string> options = [.. _jvmPlan.Arguments];
        if (_settings.Jvm.EffectiveEncoding is { Length: > 0 } encoding)
        {
            options.Add($"-D{AgentJvmOptions.FileEncodingProperty}={encoding.Trim()}");
        }

        options.AddRange(_userJvmArguments);
        return options;
    }

    private System.Text.Encoding ArgumentFileCharset() =>
        AgentDirectRoute.ArgumentFileCharset(RouteJvmOptions(), _commandLine.AgentEnvironment(), _workDir, _javaMajor);

    // Inbound:Direct as host and port (validated: HOST:PORT or [IPv6]:PORT).
    internal static (string Host, int Port) DirectTarget(string direct) =>
        AgentRemotingOptions.ParseHostPort(direct) is { Host.Length: > 0, Port: { } port } target
            ? (target.Host, port)
            : throw new ArgumentException($"'{ConfigKeys.Inbound.DirectPath}' is not HOST:PORT.", nameof(direct));

    // ─── Agent Process ──────────────────────────────────────────────────────

    private async Task<IAgentProcess> StartAgentProcess(CancellationToken ct)
    {
        _folders.EnsureStartingFolder();
        var psi = _commandLine.Build(_effectiveMethod);

        // Once per service run, and over before the agent starts.
        if (_settings.Logging.Level == ServiceLogLevel.Verbose && !_javaReportMade)
        {
            _javaReportMade = true;
            await JavaReport.RunAsync(_launcher, psi, _javaReportFile, _dataDir, _secretPatterns, _logger,
                JavaReport.Timeout, ct);
            ct.ThrowIfCancellationRequested();
        }

        if (_endpoint == AgentEndpoint.Direct && _directNeedsJvmProbe)
        {
            var jarCache = _folders.JarCacheDir ?? Path.Join(_workDir,
                AgentRemotingOptions.EffectiveInternalDir(_settings.Folders.Internal), AgentRemotingOptions.DefaultJarCacheFolderName);
            // Never on the command line: the operator kept them in a file.
            var charset = ArgumentFileCharset();
            var credentialsFile = AgentDirectRoute.CredentialsInAtFile(_customArguments, _workDir, charset) is { } credentials
                ? AgentSecretFile.Write(_dataDir, AgentSecretFile.ProbeCredentialsFileName,
                    $"{AgentProxyJvmOptions.ProxyCredentialsAgentOption}\n{credentials}", charset)
                : null;
            try
            {
                await AgentProbe.RunAsync(_launcher, AgentProbe.StartInfo(psi, _settings.Inbound, jarCache, credentialsFile),
                    _settings.Inbound.Direct.Trim(), _secretPatterns, _logger, AgentProbe.Timeout, ct);
            }
            finally
            {
                AgentSecretFile.Delete(credentialsFile);
            }

            ct.ThrowIfCancellationRequested();
        }

        _currentRunReachedStability = false;
        _trustFailureSeen = false;
        _stdoutRecord.Reset(); // the last run's FINE record must not hide this run's start-up errors
        _stderrRecord.Reset();
        if (_remotingLogFile is not null)
        {
            // Remoting truncates its -agentLog file at start: keep the previous run's, which explains a crash.
            RemotingLog.Rotate(_remotingLogFile, _settings.Logging.Retained, msg => _logger.RelayedWarning(msg));
        }

        // EndWithService: a crash of this service must not leave the agent connected with nobody supervising it.
        var agent = _launcher.Start(psi, ParseAgentStdout, _jobLimits with { EndWithService = true }, ParseAgentOutput);
        if (agent.Identity is { } identity)
        {
            AgentPidFile.Write(_dataDir, identity, msg => _logger.RelayedWarning(msg));
        }
        if (agent.JobLimitError is { } limitError)
        {
            _logger.ResourceLimitsProblem(limitError);
        }

        if (!_connectedLineSeen)
        {
            _crashCleanup.AgentConnected();
        }

        // The agent is up: now the old temp trees can go, without anything waiting for it (C3). Once per run.
        _ = _folders.StartBackgroundCleanup(_cleanupToken);

        return agent;
    }

    // What remoting's Engine reports, at INFO, once it is connected over any transport.
    private const string ConnectedMessage = "Connected";

    // A line on stderr, where java.util.logging writes.
    internal void ParseAgentOutput(string line) => ParseAgentOutput(line, _stderrRecord);

    // A line on stdout: it has a debug record of its own, so it never ends the one on stderr.
    internal void ParseAgentStdout(string line) => ParseAgentOutput(line, _stdoutRecord);

    private void ParseAgentOutput(string line, DebugRecord record)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return;
        }

        // Whatever level it is logged at: Windows-ROOT-Auto's fallback reads it (ApplyTrustStoreFallback).
        if (!_trustFailureSeen && TrustStoreFallback.IsTrustFailure(line))
        {
            _trustFailureSeen = true;
        }

        // Read per line, not from the start-up settings: Logging:Level is live (LogLevelController), so this is
        // what decides whether a Debug line is written at all.
        var debug = _logger.IsEnabled(LogLevel.Debug);

        // The header line of a two-line java.util.logging record goes to Debug; with that off it is neither
        // redacted nor logged. Stack-trace lines are not headers: they stay with their record's visibility below.
        if (!JavaLogLevel.TryParse(line, out _, out _) && JavaLogHeader.Matches(line))
        {
            record.Reset(); // a new record starts: its level line decides
            if (debug)
            {
                _logger.AgentOutputDebug(SecretRedactor.Redact(line, _secretPatterns));
            }

            return;
        }

        // Redact the secret in case Jenkins echoes it on handshake failure — in any form it may come back in.
        line = SecretRedactor.Redact(line, _secretPatterns);

        // The level as SimpleFormatter writes it, in the JVM's locale (JavaLogLevel).
        if (JavaLogLevel.TryParse(line, out var severity, out var message))
        {
            record.InRecord = severity == JavaLogSeverity.Debug;
            record.AtFrame = false;
            switch (severity)
            {
                case JavaLogSeverity.Debug:
                    // Written only while Logging:Level is on, whatever the JVM was started with.
                    _logger.AgentOutputDebug(message);
                    break;
                case JavaLogSeverity.Warning:
                    _logger.AgentOutputWarning(message);
                    break;
                case JavaLogSeverity.Severe:
                    Interlocked.Increment(ref _severeCount);
                    _severeEventCounter.Add(1);
                    _logger.AgentOutputError(message);
                    break;
                default:
                    if (message.Trim() == ConnectedMessage)
                    {
                        _connectedLineSeen = true;
                        _crashCleanup.AgentConnected();
                    }

                    _logger.AgentOutput(message);
                    break;
            }
        }
        else
        {
            // A stack-trace line continues the record before it. Any other line is logged as usual; after a frame it
            // also ends a debug record, so a later exception printed outside java.util.logging (printStackTrace) is
            // not hidden under the last FINE one, while a multi-line exception message keeps its frames at Debug.
            // After a frame, a trace goes on only with a frame, "Caused by:" or "Suppressed:": a bare throwable line
            // there starts a new trace, which ends the record as well.
            var continuesDebugRecord = record.InRecord && StackTraceLine.IsMatch(line)
                && !(record.AtFrame && !StackFrameLine.IsMatch(line) && !NestedTraceLine.IsMatch(line));
            if (record.InRecord)
            {
                if (continuesDebugRecord)
                {
                    record.AtFrame = StackFrameLine.IsMatch(line);
                }
                else if (record.AtFrame)
                {
                    record.Reset();
                }
            }

            if (debug || continuesDebugRecord)
            {
                // Written only while Logging:Level is on: the continuation of a debug-level record stays there.
                _logger.AgentOutputDebug(line);
            }
            else
            {
                _logger.AgentOutput(line);
            }
        }
    }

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
        _logger.WatchdogStarted();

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
                    _logger.WaitingToRestart(crashDelaySec);
                    var owed = crashDelaySec;
                    crashDelaySec = 0;
                    await Task.Delay(TimeSpan.FromSeconds(owed), ct);
                }
                else if (bringUpAttempts > 0)
                {
                    var delay = ComputeBackoffDelaySeconds(bringUpAttempts, _backoffBaseSec, _backoffMaxSec, BackoffMultiplier);
                    if (delay > 0)
                    {
                        _logger.WaitingToConnect(delay);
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

            if (!agent.Exited.IsCompleted && StillRunning(agent))
            {
                // A fixed transport keeps retrying a handshake the machine store cannot trust instead of exiting:
                // relaunch it on the account's store rather than call that run stable.
                if (TrustFallbackDue())
                {
                    await RestartForTrustStoreFallback(agent, ct);
                    continue;
                }

                // Stability window elapsed, agent still running.
                _currentRunReachedStability = true;
                if (crashCount > 0)
                {
                    crashCount = 0;
                    _logger.AgentStable(_stabilityMs / 1000);
                }

                // JarUpdate:Enabled. On a restart onto the new jar the next pass brings it back up, which downloads it.
                await RestartForNewJarIfDue(agent, ct);
                continue;
            }

            // ── Real agent death ──
            // HasExited can be true before Exited completes, which waits (bounded) for the last output lines: the
            // ones that say why the agent died. Read the SEVERE count and dispose only after they are in.
            await WaitForOutputDrain(agent, ct);

            var severeCount = Interlocked.Exchange(ref _severeCount, 0);
            if (severeCount > 0)
            {
                _logger.SevereEventsBeforeExit(severeCount);
            }

            var exitCode = ReadExitCode(agent);
            ReportMemoryLimit(agent);

            // A stop can begin after the check above, while the agent's own exit is being read: StopAsync then
            // kills and disposes it on its thread. The exit is still the stop, not a crash to count or recover.
            // Checked and taken under the lock StopAsync sets _stopping in, so a stop cannot begin between the
            // two and snapshot an agent this path then disposes under its graceful wait.
            IAgentProcess? exited;
            lock (_gracefulOwnerLock)
            {
                if (_stopping)
                {
                    return;
                }

                exited = Interlocked.Exchange(ref _agent, null);
            }

            KillTakenAgent(exited, deliberateStop: false);

            if (TrustFallbackDue())
            {
                // The certificate was not trusted, not the transport: keep it, switch the store, and relaunch at
                // once. Not a crash: the store is tried once and the fallback cannot recur.
                ApplyTrustStoreFallback($"the agent exited with code {exitCode}");
                continue;
            }

            ApplyAutoTransportFallback(agentActuallyExited: true);

            crashCount++;
            _logger.AgentExited(exitCode, crashCount);

            if (HasExceededMaxRetries(crashCount, _settings.Recovery.MaxRetries))
            {
                _logger.MaxRetriesExceeded(_settings.Recovery.MaxRetries);
                StopAsFailed(ct);
                return;
            }

            crashDelaySec = ComputeCrashDelaySeconds(_currentRunReachedStability, crashCount, _backoffBaseSec, _backoffMaxSec);
        }
    }

    /// <summary>
    /// <c>JarUpdate:Enabled</c>, once per watchdog pass over a stable agent: samples the tree, checks the controller
    /// for a new <c>agent.jar</c> when the interval is up, and once one is waiting and no build process has run for
    /// <c>JarUpdate:IdleFor</c>, stops the agent as a service stop would and leaves <c>_agent</c> null for the
    /// bring-up. This is not a crash: nothing is counted, and the transport stays as it is.
    /// </summary>
    private async Task RestartForNewJarIfDue(IAgentProcess agent, CancellationToken ct)
    {
        if (_jarUpdate is not { } update)
        {
            return;
        }

        update.Observe(SampleBuilds(agent), NowForJarUpdate());

        if (update.CheckDue(NowForJarUpdate()))
        {
            var found = false;
            try
            {
                found = await _jarDownloader.IsUpdateAvailable(new Uri(_settings.Url), _agentDir, ct);
            }
            catch (Exception ex) when (!(ex is OperationCanceledException && ct.IsCancellationRequested))
            {
                // A controller that is down right now is checked again next interval; the agent is unaffected.
                _logger.JarCheckFailed(ex, AgentJar.FileName);
            }

            update.CheckCompleted(NowForJarUpdate(), found);
            if (found)
            {
                _logger.NewJarAvailable(
                    AgentJar.FileName, (int)update.IdleWindow.TotalMinutes, ConfigKeys.JarUpdate.IdleForPath);
            }

            // The controller check can take a while: a build that started meanwhile must reset the idle window
            // before it is judged, not one pass later.
            update.Observe(SampleBuilds(agent), NowForJarUpdate());
        }

        if (!update.ShouldApply(NowForJarUpdate()) || _stopping)
        {
            return;
        }

        _logger.RestartingOntoNewJar(AgentJar.FileName, (int)update.IdleFor(NowForJarUpdate())!.Value.TotalMinutes);
        if (await StopForRestart(agent, $"the {AgentJar.FileName} update", ct))
        {
            _jarUpdate = null;
        }
    }

    // Null (= busy) while a step a crashed agent left behind runs on: it is not in this agent's own job.
    private AgentTreeActivity? SampleBuilds(IAgentProcess agent) =>
        _crashCleanup.HasReattachableStep ? null : agent.SampleActivity();

    /// <summary>
    /// Stops <paramref name="agent"/> (graceful, then killed) so the loop brings up a new one. False when a service stop
    /// that began meanwhile owns it, or it is no longer the current agent.
    /// </summary>
    /// <exception cref="LeftoverAgentException">The agent did not exit.</exception>
    private async Task<bool> StopForRestart(IAgentProcess agent, string reason, CancellationToken ct)
    {
        await StopAgentGracefully(agent, ct);

        // A service stop that began during the wait owns the agent now (its own wait, then its kill): leave it alone.
        IAgentProcess? taken;
        lock (_gracefulOwnerLock)
        {
            if (_stopping)
            {
                return false;
            }

            taken = Interlocked.CompareExchange(ref _agent, null, agent);
        }

        if (!ReferenceEquals(taken, agent))
        {
            return false;
        }

        var pid = agent.Id; // read now: KillTakenAgent disposes it, and a disposed Process has no Id
        if (!KillTakenAgent(taken, deliberateStop: true))
        {
            // The bring-up would start a second agent beside this one and overwrite its record. Stop instead,
            // as the start-up guard does; SCM recovery restarts the service, whose guard then tries again.
            throw new LeftoverAgentException(
                $"The agent (PID {pid}) did not exit when stopped for {reason}. Not " +
                "starting a second agent beside it: end that process, then start the service again.");
        }

        return true;
    }

    // Windows-ROOT-Auto on a fixed transport: the agent retries the untrusted handshake instead of exiting.
    private async Task RestartForTrustStoreFallback(IAgentProcess agent, CancellationToken ct)
    {
        if (await StopForRestart(agent, $"the {TrustStoreSettings.Auto} fallback", ct))
        {
            ApplyTrustStoreFallback("the agent kept retrying its connection");
        }
    }

    // JarUpdate:Enabled, honoured over HTTPS only (JENKINS-39237; see ValidateSettings).
    private bool LiveJarUpdateEnabled =>
        _settings.JarUpdate.Enabled
        && Uri.TryCreate(_settings.Url, UriKind.Absolute, out var url) && url.Scheme == Uri.UriSchemeHttps;

    // Test seam: the clock the JarUpdate:Enabled schedule runs on.
    internal Func<DateTimeOffset> NowForJarUpdate { get; set; } = () => DateTimeOffset.UtcNow;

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
        _folders.EnsureWorkDirectoryPresent();
        _folders.EnsureAll();
        DataPaths.EnsureDirectory(_agentDir); // the jar cache: removed since start, every download would fail
        try
        {
            await TestConnectivity(ct);
        }
        catch (InvalidOperationException ex)
        {
            _logger.JenkinsUnreachable(ex.Message);
            return false;
        }

        try
        {
            await _jarDownloader.Download(new Uri(_settings.Url), _agentDir, ct);
            // Logged from the local: a stop may clear or dispose the field meanwhile.
            var started = await StartAgentProcess(ct);
            _agent = started;

            // The first successful start is the initial launch; subsequent ones are restarts (metric).
            if (_hasStartedOnce)
            {
                _restartCounter.Add(1);
            }

            _hasStartedOnce = true;
            _jarUpdate = LiveJarUpdateEnabled
                ? new AgentJarUpdate(_settings.JarUpdate.CheckEvery.Value,
                    _settings.JarUpdate.IdleFor.Value, NowForJarUpdate())
                : null;
            _logger.AgentStarted(started.Id, _effectiveMethod);
            return true;
        }
        catch (AgentProbeFailedException ex)
        {
            DeleteLaunchFiles(); // written for a launch that did not happen; the next attempt writes them again
            _logger.JenkinsUnreachable(ex.Message);
            return false;
        }
        catch (Exception ex) when (!(ex is OperationCanceledException && ct.IsCancellationRequested)
                                   && ex is not WorkDirectoryMissingException)
        {
            // A cancellation that is not the service stopping (an inner timeout) is retried like any failure.
            _logger.AgentStartFailed(ex);
            return false;
        }
    }

    // Not when Jvm:Arguments set the trust store itself: the failure is not the machine store's, and the fallback
    // would change nothing the agent reads.
    private bool TrustFallbackDue() =>
        _jvmPlan.MachineStoreReachesAgent && TrustStoreFallback.ShouldFallback(_settings.EffectiveTrustStore, _javaVersion, _trustStoreFellBack,
            _currentRunReachedStability, _trustFailureSeen);

    /// <summary>
    /// <c>Windows-ROOT-Auto</c>: the machine store did not establish trust, so the next launch and every one after it
    /// in this service run take the account's store (<see cref="TrustStoreFallback"/>).
    /// </summary>
    private void ApplyTrustStoreFallback(string how)
    {
        _trustStoreFellBack = true;
        _logger.TrustStoreFellBack(
            TrustStoreSettings.MachineRoot, how, TrustStoreSettings.Auto, TrustStoreSettings.UserRoot);
        PlanJvmOptions();
        _commandLine = CreateCommandLine();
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
        _logger.TransportFellBack(previous, _effectiveMethod);
    }

    /// <summary>Waits for <paramref name="agent"/>'s <see cref="IAgentProcess.Exited"/>, with a margin over the
    /// launcher's own drain limit so a launcher that never completes it cannot stall the watchdog.</summary>
    private static async Task WaitForOutputDrain(IAgentProcess agent, CancellationToken ct)
    {
        try
        {
            await agent.Exited.WaitAsync(AgentProcessLauncher.OutputDrainTimeout + TimeSpan.FromSeconds(1), ct);
        }
        catch (TimeoutException)
        {
            // Treated as exited all the same: HasExited said so.
        }
    }

    // Whether the agent is still running. A stop that begins after the loop's _stopping check disposes the process
    // on another thread, and HasExited then throws: that counts as exited, and the exit path sees the stop.
    internal static bool StillRunning(IAgentProcess agent)
    {
        try
        {
            return !agent.HasExited;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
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

    // Limits:MemoryMb (#136): a commit over the cap fails, so a JVM that hit it dies of an allocation failure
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
            _logger.MemoryLimitReached(ConfigKeys.Limits.MemoryMbPath, _jobLimits.MemoryLimitMb, peak / (1024 * 1024));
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

    /// <summary>How long a kill waits for the agent to be reported gone before its record is kept.</summary>
    internal TimeSpan KillConfirmWait { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Kills and disposes an agent the caller has already taken out of <c>_agent</c>. True when it is confirmed
    /// gone (or there was none); false when it was still running after <see cref="KillConfirmWait"/>, in which case
    /// its <c>agent.pid</c> record is kept and the caller must not start another.
    /// </summary>
    private bool KillTakenAgent(IAgentProcess? agent, bool deliberateStop)
    {
        if (agent is null)
        {
            return true;
        }

        _logger.KillingAgentTree(agent.Id);
        _crashCleanup.AgentGone();
        // Never throws — handled inside the launcher. A deliberate stop also takes the build processes the agent
        // left behind when it exited on the stop signal; after a crash Jenkins may still reattach to them.
        if (deliberateStop || _stopping)
        {
            agent.KillAll();
        }
        else
        {
            agent.Kill();
            if (!_crashCleanup.TakeOver(agent) && !agent.TryLetSurvivorsRun(out var failure))
            {
                _logger.SurvivorsEndWithAgent(failure);
            }
        }

        // Only once it is gone: Kill never throws, so a tree it could not end would otherwise lose its record, and
        // a service that then died would start a second agent beside it. TerminateProcess returns before the
        // process is gone, so give it a bounded moment.
        var gone = agent.HasExited || WaitForExit(agent);
        agent.Dispose();
        if (gone)
        {
            AgentPidFile.Delete(_dataDir);
        }

        // The SEVERE tally belongs to the run that produced it. The crash path reads and clears it just
        // before calling this; clearing here stops a deliberate kill (shutdown, session migration) from
        // carrying its lines over and inflating the *next* run's crash report.
        Interlocked.Exchange(ref _severeCount, 0);
        return gone;
    }

    private bool WaitForExit(IAgentProcess agent)
    {
        try
        {
            agent.Exited.Wait(KillConfirmWait);
        }
        catch (AggregateException)
        {
            // The exit signal faulted: only HasExited can say.
        }

        return agent.HasExited;
    }

    public override void Dispose()
    {
        _crashCleanup.Dispose();
        _meter.Dispose();
        base.Dispose();
    }
}
