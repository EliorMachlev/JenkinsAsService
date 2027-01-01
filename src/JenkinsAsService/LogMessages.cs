// Copyright (c) 2024 All rights reserved

using Serilog.Events;

namespace JenkinsAsService;

/// <summary>
/// Every message the service logs, as source-generated methods: nothing is formatted or boxed for a level that is off.
/// The event log's event ids are hashes of the message templates, so changing a template changes its id.
/// </summary>
internal static partial class LogMessages
{
    // ─── AgentFolderResolver ───

    [LoggerMessage(LogLevel.Information, "Agent folders: jar cache {JarCache}, temp {Temp}, home {Home}")]
    internal static partial void AgentFolders(this ILogger logger, string jarCache, string temp, string home);

    [LoggerMessage(LogLevel.Warning, "{Warning}")]
    internal static partial void RelayedWarning(this ILogger logger, string warning);

    [LoggerMessage(LogLevel.Warning,
        "{Setting}: the new folder's access could not be restricted to the service ({Error}).")]
    internal static partial void TempFolderNotRestricted(this ILogger logger, string setting, string error);

    [LoggerMessage(LogLevel.Information,
        "{Setting} is not a folder of its own inside the data directory, so it is not emptied at start")]
    internal static partial void TempFolderNotEmptied(this ILogger logger, string setting);

    [LoggerMessage(LogLevel.Information, "Removed {Count} old temp folder(s) in the background")]
    internal static partial void OldTempFoldersRemoved(this ILogger logger, int count);

    [LoggerMessage(LogLevel.Warning,
        "{Setting}: the folder {Folder} does not exist and could not be created; the agent may fail " +
        "to start. Check that the service account may create it.")]
    internal static partial void FolderNotCreated(this ILogger logger, string setting, string folder);

    // ─── HttpJarDownloader ───

    [LoggerMessage(LogLevel.Information, "Checking {Jar} against {Uri}")]
    internal static partial void CheckingJar(this ILogger logger, string jar, Uri uri);

    [LoggerMessage(LogLevel.Information,
        "{Jar} is up to date (unchanged on the server) and SHA-256 verified — skipping download")]
    internal static partial void JarUpToDate(this ILogger logger, string jar);

    [LoggerMessage(LogLevel.Warning,
        "{Jar} failed SHA-256 verification (tampered or corrupt) — forcing a fresh download")]
    internal static partial void JarFailedVerification(this ILogger logger, string jar);

    [LoggerMessage(LogLevel.Information, "The controller serves a new {Jar} (cached {Header}: {Value})")]
    internal static partial void NewJarServed(this ILogger logger, string jar, ValidatorKind header, string value);

    [LoggerMessage(LogLevel.Debug, "Conditional GET for {Jar} with {Header}: {Value}")]
    internal static partial void ConditionalGet(this ILogger logger, string jar, string header, string value);

    [LoggerMessage(LogLevel.Debug,
        "{Jar} on the server has the cached Last-Modified ({Value}) and size — not downloading")]
    internal static partial void JarHasCachedLastModified(this ILogger logger, string jar, string value);

    [LoggerMessage(LogLevel.Information, "{Jar} downloaded successfully ({Bytes} bytes, sha256 {Hash})")]
    internal static partial void JarDownloaded(this ILogger logger, string jar, long bytes, string hash);

    [LoggerMessage(LogLevel.Debug, "No usable cache validator for {Jar} — requesting the full jar")]
    internal static partial void NoCacheValidator(this ILogger logger, string jar);

    [LoggerMessage(LogLevel.Warning,
        "Controller sent neither ETag nor Last-Modified for {Jar} — it cannot be cached and will be " +
        "re-downloaded on every start")]
    internal static partial void NoValidatorSent(this ILogger logger, string jar);

    [LoggerMessage(LogLevel.Debug, "Saving {Kind} validator {Value} for {Jar}")]
    internal static partial void SavingValidator(this ILogger logger, ValidatorKind kind, string value, string jar);

    [LoggerMessage(LogLevel.Debug, "Saved SHA-256 {Hash} for {Jar}")]
    internal static partial void SavedJarHash(this ILogger logger, string hash, string jar);

    // ─── TcpConnectivityChecker ───

    [LoggerMessage(LogLevel.Debug,
        "Testing TCP connectivity to {Host}:{Port} (timeout {Timeout}ms per address)")]
    internal static partial void TestingConnectivity(this ILogger logger, string host, int port, int timeout);

    [LoggerMessage(LogLevel.Information, "Jenkins reachable at {Host}:{Port} ({LatencyMs}ms)")]
    internal static partial void JenkinsReachable(this ILogger logger, string host, int port, long latencyMs);

    [LoggerMessage(LogLevel.Warning, "Connectivity test to {Host}:{Port} timed out after {Timeout}ms")]
    internal static partial void ConnectivityTimedOut(this ILogger logger, string host, int port, int timeout);

    [LoggerMessage(LogLevel.Debug, "Asking the proxy {ProxyHost}:{ProxyPort} for a connection to {Host}:{Port}")]
    internal static partial void AskingProxy(this ILogger logger, string proxyHost, int proxyPort, string host, int port);

    [LoggerMessage(LogLevel.Information, "The proxy {ProxyHost}:{ProxyPort} connects to {Host}:{Port}")]
    internal static partial void ProxyConnects(this ILogger logger, string proxyHost, int proxyPort, string host, int port);

    [LoggerMessage(LogLevel.Warning, "Connectivity test to {Host}:{Port} failed: {Reason}")]
    internal static partial void ConnectivityFailed(this ILogger logger, string host, int port, string reason);

    // ─── AgentCommandLine ───

    [LoggerMessage(LogLevel.Warning, "{Setting} is overridden by {Flag} in {Source}; that value is used")]
    internal static partial void SettingOverriddenByFlag(
        this ILogger logger, string setting, string flag, string source);

    [LoggerMessage(LogLevel.Debug, "Launching agent ({Transport}): {Command}")]
    internal static partial void LaunchingAgent(this ILogger logger, ConnectionMethod transport, string command);

    // ─── SshHealthWorker ───

    [LoggerMessage(LogLevel.Information,
        "{Key} = Ssh: the controller starts the agent over SSH. This service starts no agent; it checks the " +
        "OpenSSH Server service ({Service}) and Java every {Seconds} s and logs when either changes.")]
    internal static partial void SshModeActive(this ILogger logger, string key, string service, int seconds);

    [LoggerMessage(LogLevel.Information, "Java for SSH-launched agents: {Java}")]
    internal static partial void SshJavaFound(this ILogger logger, string java);

    [LoggerMessage(LogLevel.Warning,
        "{Problem} The controller's SSH launch will fail unless its node configuration " +
        "names a JDK on this machine.")]
    internal static partial void SshJavaProblem(this ILogger logger, string problem);

    [LoggerMessage(LogLevel.Debug, "Probing {Service} failed.")]
    internal static partial void SshProbeFailed(this ILogger logger, Exception exception, string service);

    [LoggerMessage(LogLevel.Information, "OpenSSH Server ({Service}) is running.")]
    internal static partial void SshServerRunning(this ILogger logger, string service);

    [LoggerMessage(LogLevel.Warning,
        "OpenSSH Server ({Service}) is not running: the controller cannot connect. Start it, and set its " +
        "startup type to Automatic.")]
    internal static partial void SshServerNotRunning(this ILogger logger, string service);

    [LoggerMessage(LogLevel.Warning,
        "OpenSSH Server is not installed ({Service} service not found): the controller cannot connect. " +
        "Add the Windows capability OpenSSH.Server.")]
    internal static partial void SshServerNotInstalled(this ILogger logger, string service);

    [LoggerMessage(LogLevel.Warning, "The state of OpenSSH Server ({Service}) could not be read.")]
    internal static partial void SshServerStateUnreadable(this ILogger logger, string service);

    // ─── LogLevelController ───

    [LoggerMessage(LogLevel.Warning,
        "appsettings.json changed and has values the service refuses; the service will not start "
        + "with them. {Problems}")]
    internal static partial void ChangedSettingsRefused(this ILogger logger, string problems);

    [LoggerMessage(LogLevel.Warning,
        $"{ConfigKeys.Logging.LevelPath} changed — log level is now {{Level}}. No restart required.")]
    internal static partial void LogLevelChanged(this ILogger logger, LogEventLevel level);

    // ─── JavaReport ───

    [LoggerMessage(LogLevel.Information, "The Java report was written to {Path}. It can hold secrets from JVM options: do not send it to monitoring. It is deleted when Logging:Level is no longer Verbose.")]
    internal static partial void JavaReportWritten(this ILogger logger, string path);

    [LoggerMessage(LogLevel.Warning, "The Java report {Path} could not be deleted; another program may have it open. It can hold secrets from JVM options: close that program and delete the file.")]
    internal static partial void JavaReportNotDeleted(this ILogger logger, string path);

    [LoggerMessage(LogLevel.Warning, "The Java report could not be made: {Reason}. The agent is started without it.")]
    internal static partial void JavaReportFailed(this ILogger logger, string reason);

    // ─── AgentProbe ───

    [LoggerMessage(LogLevel.Debug, "Starting the agent's Java once to check that it reaches {Direct}")]
    internal static partial void DirectProbeStarting(this ILogger logger, string direct);

    [LoggerMessage(LogLevel.Information, "The agent's Java reaches {Direct}")]
    internal static partial void DirectProbeConnected(this ILogger logger, string direct);

    [LoggerMessage(LogLevel.Warning,
        $"{ConfigKeys.Inbound.DirectProbePath}: the check with the agent's Java gave no result: {{Reason}}. The agent is started anyway.")]
    internal static partial void DirectProbeInconclusive(this ILogger logger, string reason);

    // ─── JenkinsAgentWorker ───

    [LoggerMessage(LogLevel.Warning,
        $"{ConfigKeys.Inbound.DirectPath} did not pass the check: {{Reason}}. The agent is started anyway and tries for itself; "
        + $"{ConfigKeys.Inbound.DirectProbePath} can hold it back instead.")]
    internal static partial void DirectProbeFailed(this ILogger logger, string reason);

    [LoggerMessage(LogLevel.Warning,
        $"{ConfigKeys.Inbound.DirectPath} was not checked: {{Reason}}. The agent is started anyway and tries for itself.")]
    internal static partial void DirectRouteUnknown(this ILogger logger, string reason);

    [LoggerMessage(LogLevel.Information,
        $"{ConfigKeys.Inbound.DirectPath} did not pass the service's check: {{Reason}}. Checking again with the agent's Java, which decides.")]
    internal static partial void DirectProbeAsksJvm(this ILogger logger, string reason);

    [LoggerMessage(LogLevel.Warning,
        "Stopped the agent a previous run of this service left running ({Name}, PID {Pid}).")]
    internal static partial void LeftoverAgentStopped(this ILogger logger, string name, int pid);

    [LoggerMessage(LogLevel.Warning,
        "Could not let the processes of the crashed agent run on ({Reason}); its running builds are ended with it.")]
    internal static partial void SurvivorsEndWithAgent(this ILogger logger, string? reason);

    [LoggerMessage(LogLevel.Warning,
        "The crashed agent left {Count} process(es) running: {Processes}. Those Jenkins cannot reattach to are ended.")]
    internal static partial void CrashedAgentLeftProcesses(this ILogger logger, int count, string processes);

    [LoggerMessage(LogLevel.Warning,
        "The agent is back. Left running for Jenkins to reattach to: {Count} process(es): {Processes}. If their " +
        "build was cancelled meanwhile, end them by hand.")]
    internal static partial void ProcessesLeftForReattach(this ILogger logger, int count, string processes);

    [LoggerMessage(LogLevel.Warning, "Ended {Name} (PID {Pid}), left running by a crashed agent: {Reason}.{Log}")]
    internal static partial void OrphanEnded(this ILogger logger, string name, int pid, string reason, string log);

    [LoggerMessage(LogLevel.Warning, "Could not end {Name} (PID {Pid}), left running by a crashed agent: {Reason}")]
    internal static partial void OrphanNotEnded(this ILogger logger, string name, int pid, string? reason);

    [LoggerMessage(LogLevel.Warning, "Could not check what a crashed agent left running; trying again.")]
    internal static partial void OrphanSweepFailed(this ILogger logger, Exception ex);

    [LoggerMessage(LogLevel.Error, "{Reason} Stopping the service.")]
    internal static partial void ServiceStopping(this ILogger logger, string reason);

    [LoggerMessage(LogLevel.Error, "Service failed — shutting down")]
    internal static partial void ServiceFailed(this ILogger logger, Exception exception);

    [LoggerMessage(LogLevel.Warning, "Service stop requested")]
    internal static partial void StopRequested(this ILogger logger);

    [LoggerMessage(LogLevel.Warning, "Graceful stop failed; killing the agent")]
    internal static partial void GracefulStopFailed(this ILogger logger, Exception exception);

    [LoggerMessage(LogLevel.Warning, "Jenkins Agent stopped")]
    internal static partial void AgentStopped(this ILogger logger);

    [LoggerMessage(LogLevel.Information, "{Setting} is 0: killing the agent without a stop signal.")]
    internal static partial void KillingWithoutStopSignal(this ILogger logger, string setting);

    [LoggerMessage(LogLevel.Warning,
        "Could not send the stop signal to the agent ({Reason}); killing it now.")]
    internal static partial void StopSignalNotSent(this ILogger logger, string? reason);

    [LoggerMessage(LogLevel.Information,
        "Sent CTRL+C to the agent (PID: {Pid}); waiting up to {Seconds}s for it and its build processes to exit.")]
    internal static partial void StopSignalSent(this ILogger logger, int pid, int seconds);

    [LoggerMessage(LogLevel.Warning,
        "The host's shutdown deadline arrived during the stop wait; killing what is left.")]
    internal static partial void ShutdownDeadlineReached(this ILogger logger);

    [LoggerMessage(LogLevel.Information, "The agent and its build processes exited within the stop timeout.")]
    internal static partial void AgentExitedInTime(this ILogger logger);

    [LoggerMessage(LogLevel.Warning,
        "Stop timeout ({Seconds}s) reached; killing {Count} process(es) still running: {Processes}. " +
        "A build they belong to is cut off; raise {Setting} to give builds longer.")]
    internal static partial void StopTimeoutReached(
        this ILogger logger, int seconds, int count, string processes, string setting);

    [LoggerMessage(LogLevel.Information, "{Sep}")]
    internal static partial void BannerLine(this ILogger logger, string sep);

    [LoggerMessage(LogLevel.Information, "=== SERVICE STARTING (PID: {Pid}) ===")]
    internal static partial void ServiceStarting(this ILogger logger, int pid);

    [LoggerMessage(LogLevel.Information, "Base directory: {BasePath}")]
    internal static partial void BaseDirectory(this ILogger logger, string basePath);

    [LoggerMessage(LogLevel.Warning,
        $"{ConfigKeys.Url} uses {{Scheme}} — {{Sent}} will be sent unencrypted. Consider HTTPS.")]
    internal static partial void UnencryptedUrl(this ILogger logger, string scheme, string sent);

    [LoggerMessage(LogLevel.Warning,
        "{Setting} is ignored: {Url} uses {Scheme}, and a new agent.jar is only applied to a running agent " +
        "over HTTPS. The jar is still refreshed whenever the agent starts.")]
    internal static partial void JarUpdateIgnored(this ILogger logger, string setting, string url, string scheme);

    [LoggerMessage(LogLevel.Debug, "AgentName is empty. Using hostname '{Name}'")]
    internal static partial void AgentNameDefaulted(this ILogger logger, string name);

    [LoggerMessage(LogLevel.Information, "Secret resolved via {Mode} mode")]
    internal static partial void SecretResolved(this ILogger logger, SecretMode mode);

    [LoggerMessage(LogLevel.Information,
        "Data directory: {DataDir} (agent cache: {AgentDir}, work dir: {WorkDir})")]
    internal static partial void DataDirectories(this ILogger logger, string dataDir, string agentDir, string workDir);

    [LoggerMessage(LogLevel.Information, "Connection method: {Configured} (starting transport: {Effective})")]
    internal static partial void ConnectionMethodChosen(
        this ILogger logger, ConnectionMethod configured, ConnectionMethod effective);

    [LoggerMessage(LogLevel.Warning,
        "{Setting} is ignored with {Method} = Auto: the service starts the agent with {NoReconnect} and " +
        "reconnects it itself, and remoting refuses both options together. Set a fixed method to use it.")]
    internal static partial void NoReconnectIgnored(
        this ILogger logger, string setting, string method, string noReconnect);

    [LoggerMessage(LogLevel.Information,
        "{Setting} is passed only on direct-TCP attempts; WebSocket attempts connect to the controller URL")]
    internal static partial void TunnelOnlyOnTcp(this ILogger logger, string setting);

    [LoggerMessage(LogLevel.Information,
        "{Setting} is passed only on direct-TCP attempts: remoting refuses -credentials with -webSocket")]
    internal static partial void HttpAuthOnlyOnTcp(this ILogger logger, string setting);

    [LoggerMessage(LogLevel.Information, "{Setting} is passed only on WebSocket attempts")]
    internal static partial void HeadersOnlyOnWebSocket(this ILogger logger, string setting);

    [LoggerMessage(LogLevel.Information,
        "Connecting directly to the TCP agent port {Direct} ({Setting}); {Url} is used for the agent.jar download only")]
    internal static partial void ConnectingDirectly(this ILogger logger, string direct, string setting, string url);

    [LoggerMessage(LogLevel.Warning,
        "Connecting through {Setting}, a legacy endpoint remoting deprecates; {Url} is used for the " +
        "agent.jar download only. Prefer {Url} alone.")]
    internal static partial void ConnectingThroughJnlpUrl(this ILogger logger, string setting, string url);

    [LoggerMessage(LogLevel.Information,
        "{Setting}: the agent also trusts {Subject} (expires {Expiry:yyyy-MM-dd}) for the controller connection, besides the JVM trust store")]
    internal static partial void ExtraCaTrusted(this ILogger logger, string setting, string subject, DateTime expiry);

    [LoggerMessage(LogLevel.Warning,
        "{Setting} holds more than one certificate; remoting uses only the first")]
    internal static partial void ExtraCaCertificatesIgnored(this ILogger logger, string setting);

    [LoggerMessage(LogLevel.Information, "Debug mode: remoting logs at FINE through {File}")]
    internal static partial void RemotingDebugLog(this ILogger logger, string? file);

    [LoggerMessage(LogLevel.Information, "Remoting log file {Log}, logging configuration {Config}")]
    internal static partial void RemotingLogFiles(this ILogger logger, string log, string config);

    [LoggerMessage(LogLevel.Information,
        "Agent resource limits (the agent and every build process under it): priority {Priority}, " +
        "memory {Memory}, CPU {Cpu}")]
    internal static partial void ResourceLimits(this ILogger logger, AgentPriority priority, string memory, string cpu);

    [LoggerMessage(LogLevel.Information,
        $"Agent JVM: trust store {{TrustStore}}, proxy from {ConfigKeys.Proxy.UrlPath} {{Proxy}}, proxy credentials {{Credentials}}")]
    internal static partial void AgentJvmTrustAndProxy(
        this ILogger logger, string trustStore, string proxy, string credentials);

    [LoggerMessage(LogLevel.Information,
        $"Agent JVM: the controller host {{Host}} bypasses the proxy, so it is added to the agent's {AgentProxyJvmOptions.NoProxyVariable}")]
    internal static partial void ControllerBypassesProxy(this ILogger logger, string host);

    [LoggerMessage(LogLevel.Warning,
        $"{ConfigKeys.Jvm.ArgumentsPath}: {{Property}}={{Value}} is not a port from 1 to 65535, so the agent is given {{Port}}")]
    internal static partial void ProxyPortReplaced(this ILogger logger, string property, string value, int port);

    [LoggerMessage(LogLevel.Warning,
        $"The {AgentProxyPorts.HttpProxyVariable} variable has the port {{Value}}, which is not from 1 to 65535, so the agent is given {{Port}}")]
    internal static partial void ProxyVariablePortReplaced(this ILogger logger, string value, int port);

    [LoggerMessage(LogLevel.Information, "Java: {Java}")]
    internal static partial void JavaFound(this ILogger logger, string java);

    [LoggerMessage(LogLevel.Warning,
        $"{ConfigKeys.Jvm.PathPath} has no {{Exe}}; using '{{Path}}' from JAVA_HOME instead. Set it to the folder that contains java.exe")]
    internal static partial void JavaPathFellBack(this ILogger logger, string exe, string? path);

    [LoggerMessage(LogLevel.Information,
        "Java runtime version could not be detected (no readable 'release' file); " +
        "version-specific JVM options fall back to the set every JVM accepts")]
    internal static partial void JavaVersionUnknown(this ILogger logger);

    [LoggerMessage(LogLevel.Debug,
        "Connectivity check: probing the proxy {Host}:{Port} the controller is reached through")]
    internal static partial void ProbingProxy(this ILogger logger, string host, int port);

    [LoggerMessage(LogLevel.Warning, "Agent resource limits: {Reason}")]
    internal static partial void ResourceLimitsProblem(this ILogger logger, string reason);

    [LoggerMessage(LogLevel.Debug, "{Output}")]
    internal static partial void AgentOutputDebug(this ILogger logger, string output);

    [LoggerMessage(LogLevel.Warning, "{Output}")]
    internal static partial void AgentOutputWarning(this ILogger logger, string output);

    [LoggerMessage(LogLevel.Error, "{Output}")]
    internal static partial void AgentOutputError(this ILogger logger, string output);

    [LoggerMessage(LogLevel.Information, "{Output}")]
    internal static partial void AgentOutput(this ILogger logger, string output);

    [LoggerMessage(LogLevel.Information, "Watchdog started")]
    internal static partial void WatchdogStarted(this ILogger logger);

    [LoggerMessage(LogLevel.Information, "Watchdog: waiting {Delay}s before restarting the agent...")]
    internal static partial void WaitingToRestart(this ILogger logger, int delay);

    [LoggerMessage(LogLevel.Information, "Watchdog: waiting {Delay}s before the next connect attempt...")]
    internal static partial void WaitingToConnect(this ILogger logger, int delay);

    [LoggerMessage(LogLevel.Information, "Watchdog: Agent stable for {Seconds}s. Crash counter reset.")]
    internal static partial void AgentStable(this ILogger logger, int seconds);

    [LoggerMessage(LogLevel.Warning, "Watchdog: Agent emitted {Count} SEVERE event(s) before exiting.")]
    internal static partial void SevereEventsBeforeExit(this ILogger logger, int count);

    [LoggerMessage(LogLevel.Warning, "Watchdog: Agent exited (code: {Code}). Crash {Count}.")]
    internal static partial void AgentExited(this ILogger logger, int? code, int count);

    [LoggerMessage(LogLevel.Error,
        "Watchdog: Max retries ({Max}) exceeded — the agent keeps crashing. Stopping the service.")]
    internal static partial void MaxRetriesExceeded(this ILogger logger, int max);

    [LoggerMessage(LogLevel.Debug, "Could not check the controller for a new {Jar}")]
    internal static partial void JarCheckFailed(this ILogger logger, Exception exception, string jar);

    [LoggerMessage(LogLevel.Information,
        "A new {Jar} is available. The agent restarts onto it once no build process has run under it for " +
        "{Minutes} min ({Setting}).")]
    internal static partial void NewJarAvailable(this ILogger logger, string jar, int minutes, string setting);

    [LoggerMessage(LogLevel.Warning,
        "Watchdog: restarting the agent onto the new {Jar}: no build process has run under it for {Minutes} min.")]
    internal static partial void RestartingOntoNewJar(this ILogger logger, string jar, int minutes);

    [LoggerMessage(LogLevel.Warning, "Watchdog: Jenkins unreachable — will keep retrying. {Reason}")]
    internal static partial void JenkinsUnreachable(this ILogger logger, string reason);

    [LoggerMessage(LogLevel.Information, "Jenkins Agent started (Java PID: {Pid}, transport: {Transport})")]
    internal static partial void AgentStarted(this ILogger logger, int pid, ConnectionMethod transport);

    [LoggerMessage(LogLevel.Error, "Watchdog: Failed to download or start the agent — will retry")]
    internal static partial void AgentStartFailed(this ILogger logger, Exception exception);

    [LoggerMessage(LogLevel.Warning,
        "Watchdog: the controller's certificate was not trusted with {Machine} ({How}). {Auto} falls back to " +
        $"{{User}}, the service account's roots, until the service restarts; set {ConfigKeys.TrustStore.TypePath} " +
        "to choose a store yourself.")]
    internal static partial void TrustStoreFellBack(
        this ILogger logger, string machine, string how, string auto, string user);

    [LoggerMessage(LogLevel.Warning,
        "Watchdog: {Previous} transport failed to stabilise — falling back to {Next}.")]
    internal static partial void TransportFellBack(
        this ILogger logger, ConnectionMethod previous, ConnectionMethod next);

    [LoggerMessage(LogLevel.Warning,
        "Watchdog: the agent's processes reached {Setting} ({Limit} MB, peak {Peak} MB); an allocation over it " +
        "fails, which can end the agent or a build. Raise the limit if this is expected.")]
    internal static partial void MemoryLimitReached(this ILogger logger, string setting, long limit, long peak);

    [LoggerMessage(LogLevel.Debug, "Killing agent process tree (PID: {Pid})")]
    internal static partial void KillingAgentTree(this ILogger logger, int pid);
}
