// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// Root of the <c>Jenkins</c> configuration section. Settings are grouped into topic sub-sections
/// (<c>Connection</c>, <c>Secret</c>, <c>Agent</c>, <c>Hardening</c>, <c>Logging</c>, <c>Recovery</c>, <c>Service</c>)
/// that bind from the matching nested objects in appsettings.json.
/// </summary>
public sealed class ServiceSettings
{
    public ConnectionSettings Connection { get; set; } = new();
    public SecretSettings Secret { get; set; } = new();
    public AgentSettings Agent { get; set; } = new();
    public HardeningSettings Hardening { get; set; } = new();
    public LoggingSettings Logging { get; set; } = new();
    public RemotingSettings Remoting { get; set; } = new();
    public RecoverySettings Recovery { get; set; } = new();
    public WindowsServiceSettings Service { get; set; } = new();
}

/// <summary>Controller connection and identity (<c>Jenkins:Connection</c>).</summary>
public sealed class ConnectionSettings
{
    /// <summary>
    /// Who starts the agent: <c>Inbound</c> (default — this service runs <c>agent.jar</c>) or <c>Ssh</c> (the
    /// controller connects over SSH and starts it; the service only monitors <c>sshd</c> and Java). In <c>Ssh</c>
    /// mode <c>Url</c>, the secret and the inbound connection settings are neither required nor used.
    /// </summary>
    public ConnectionMode Mode { get; set; } = ConnectionMode.Inbound;

    /// <summary>Full Jenkins URL including port. Example: https://jenkins.example.com:8443</summary>
    public string Url { get; set; } = "";

    /// <summary>
    /// Agent transport: <c>Auto</c> (default — WebSocket first, fall back to direct TCP inbound),
    /// <c>WebSocket</c> (always <c>-webSocket</c>), or <c>Https</c> (always direct TCP inbound).
    /// </summary>
    public ConnectionMethod Method { get; set; } = ConnectionMethod.Auto;

    /// <summary>Agent/node name in Jenkins (case-sensitive). Defaults to machine hostname.</summary>
    public string AgentName { get; set; } = "";

    /// <summary>
    /// Optional SHA-256 thumbprint (hex, colons/spaces ignored) of the Jenkins controller's TLS
    /// certificate. When set, the agent.jar download pins the server certificate to this value,
    /// rejecting any other certificate even if chain-trusted. Empty = standard chain validation only.
    /// </summary>
    public string ControllerCertThumbprint { get; set; } = "";

    /// <summary>
    /// Proxy for the <c>agent.jar</c> download. Empty (default) inherits the machine/WinHTTP proxy
    /// configuration; <c>direct</c> (or <c>none</c>) bypasses proxies entirely; anything else is an explicit
    /// proxy address (<c>host:port</c>, or a full URL such as <c>http://proxy.example.com:8080</c>).
    /// <para>
    /// When <see cref="AgentSettings.UseConnectionProxy"/> is on, the Java agent's own connection to the
    /// controller is given the matching JVM proxy flags too (see <see cref="AgentProxyJvmOptions"/>); otherwise it
    /// covers the .NET-side download only.
    /// </para>
    /// </summary>
    public string Proxy { get; set; } = "";

    /// <summary>
    /// Hosts that bypass an explicit <see cref="Proxy"/> — semicolon- or comma-separated, with <c>*</c>
    /// wildcards (e.g. <c>*.corp.local;jenkins.internal</c>). Ignored unless <see cref="Proxy"/> names an
    /// explicit proxy. Local addresses always bypass.
    /// </summary>
    public string ProxyBypass { get; set; } = "";

    /// <summary>
    /// User name for an explicit <see cref="Proxy"/> that requires authentication (HTTP Basic). Empty (default)
    /// = no proxy authentication. Only valid together with <see cref="ProxyPassword"/> and an explicit proxy.
    /// </summary>
    public string ProxyUsername { get; set; } = "";

    /// <summary>
    /// Password for <see cref="ProxyUsername"/>, protected exactly like the agent secret: stored under
    /// <see cref="SecretSettings.Mode"/> (and <see cref="SecretSettings.DpapiScope"/>), so the value here is
    /// the ciphertext, environment variable name or Credential Manager target for that mode. Never logged.
    /// </summary>
    public string ProxyPassword { get; set; } = "";

    /// <summary>
    /// Route the agent's direct-TCP (inbound) connection through this endpoint instead of the one the controller
    /// advertises, for a controller behind a load balancer or TCP reverse proxy: <c>HOST:PORT</c>, or
    /// <c>HOST:</c> / <c>:PORT</c> to replace only one half, or <c>[IPv6]:PORT</c>. Emitted as <c>-tunnel</c>.
    /// Applies to direct TCP only: rejected with <c>Method = WebSocket</c>, and passed in <c>Auto</c> only on the
    /// attempts that use direct TCP (remoting refuses <c>-tunnel</c> together with <c>-webSocket</c>). Empty
    /// (default) = no tunnel.
    /// </summary>
    public string Tunnel { get; set; } = "";

    /// <summary>
    /// The certificate to trust for the controller's HTTPS (<c>-cert</c>), for a controller behind a private CA: one
    /// PEM or DER certificate under 64 KB (the issuing CA, or the controller's own); relative = under
    /// <c>Agent:DataDirectory</c>. Added to the trust, not a replacement for it: remoting trusts it besides the JVM's
    /// trust store, and the service's <c>agent.jar</c> download besides the Windows trust. It does not pin the
    /// controller certificate. Not with <c>Agent:UseWindowsTrustStore</c>
    /// (import the CA into Windows instead). Empty (default) = none.
    /// </summary>
    public string CaCertificate { get; set; } = "";

    /// <summary>
    /// Extra WebSocket handshake headers (<c>-webSocketHeader</c>), e.g. for a reverse proxy that authenticates:
    /// one <c>NAME=VALUE</c> per line. A secret: protected with <see cref="SecretSettings.Mode"/> like the agent
    /// secret, passed through an access-restricted argument file and never logged. WebSocket attempts only.
    /// </summary>
    public string WebSocketHeaders { get; set; } = "";

    /// <summary>
    /// Connect straight to the controller's TCP agent port, <c>HOST:PORT</c> (<c>-direct</c>), skipping the HTTP(S)
    /// connection-info request. Needs <see cref="InstanceIdentity"/>; always direct TCP (no WebSocket, no tunnel).
    /// <see cref="Url"/> is still used to download <c>agent.jar</c>. Empty (default) = connect through <see cref="Url"/>.
    /// </summary>
    public string Direct { get; set; } = "";

    /// <summary>The controller's instance identity (<c>-instanceIdentity</c>): its base64 RSA public key, from
    /// <c>/instance-identity/</c>. Required with <see cref="Direct"/> and only with it.</summary>
    public string InstanceIdentity { get; set; } = "";

    /// <summary>
    /// Legacy: the agent's JNLP file URL (<c>-jnlpUrl</c>), e.g. <c>https://ci:8443/computer/NAME/jenkins-agent.jnlp</c>.
    /// Replaces <c>-url</c> and <c>-name</c> (the URL names the agent); direct TCP only. <see cref="Url"/> is still used
    /// to download <c>agent.jar</c>. Empty (default) = the modern <c>-url</c> connection.
    /// </summary>
    public string JnlpUrl { get; set; } = "";

    /// <summary>HTTP Basic user name for the controller (<c>-credentials</c>), e.g. for a reverse proxy in front of
    /// it. Also sent by the <c>agent.jar</c> download. Remoting refuses it on WebSocket attempts.</summary>
    public string HttpUsername { get; set; } = "";

    /// <summary>The password for <see cref="HttpUsername"/>: protected with <see cref="SecretSettings.Mode"/> like
    /// the agent secret, passed through an access-restricted argument file, never logged.</summary>
    public string HttpPassword { get; set; } = "";
}

/// <summary>Agent secret storage and protection (<c>Jenkins:Secret</c>).</summary>
public sealed class SecretSettings
{
    /// <summary>The JNLP secret, or (depending on <see cref="Mode"/>) the ciphertext, env var name, or
    /// credential target that resolves to it.</summary>
    public string Value { get; set; } = "";

    /// <summary>Secret protection mode: Unprotected, Dpapi, Tpm, EnvironmentVariable, CredentialManager.</summary>
    public SecretMode Mode { get; set; } = SecretMode.Unprotected;

    /// <summary>
    /// DPAPI protection scope (only used when <see cref="Mode"/> is <c>Dpapi</c>): <c>Machine</c>
    /// (default, any local process can decrypt) or <c>User</c> (only the encrypting identity can
    /// decrypt). User-scope requires the secret to be written by the service account.
    /// </summary>
    public DpapiScope DpapiScope { get; set; } = DpapiScope.Machine;

    /// <summary>
    /// When <c>true</c> (default), the resolved secret is written to an ACL-restricted file and passed to
    /// the Java agent as <c>-secret @&lt;file&gt;</c> instead of inline on the command line, keeping it out
    /// of the process table. Set <c>false</c> to pass the secret directly as a command-line argument.
    /// </summary>
    public bool ViaFile { get; set; } = true;
}

/// <summary>Java agent process and runtime data (<c>Jenkins:Agent</c>).</summary>
public sealed class AgentSettings
{
    /// <summary>Path to JDK/OpenJDK bin folder. Falls back to JAVA_HOME if empty.</summary>
    public string JavaPath { get; set; } = "";

    /// <summary>
    /// Extra arguments for the Jenkins remoting agent, appended <em>after</em> <c>-jar agent.jar</c>
    /// (e.g. <c>-noCertificateCheck</c>, <c>-cert</c>, <c>-tunnel</c>). JVM options do not belong here: after
    /// <c>-jar</c> the JVM hands them to the agent as program arguments. Use <see cref="JvmArguments"/>.
    /// </summary>
    public string CustomArguments { get; set; } = "";

    /// <summary>
    /// Extra options for the JVM itself (e.g. <c>-Dhttps.proxyHost=proxy -Dhttps.proxyPort=8080</c>,
    /// <c>-Xmx512m</c>), placed <em>before</em> <c>-jar</c>. Same syntax as <see cref="CustomArguments"/>:
    /// space-separated, quoted values and escaped quotes allowed.
    /// </summary>
    public string JvmArguments { get; set; } = "";

    /// <summary>
    /// Writable data directory root for runtime artifacts the service produces — log files and the secret
    /// file at the root, the cached <c>agent.jar</c> (+ ETag and SHA-256 sidecars) under <c>agent\</c>, and
    /// the Jenkins <c>-workDir</c> under <c>work\</c> (so build/workspace churn can't clobber the binary).
    /// Kept separate from the read-only install folder so the binary can't be overwritten by the agent
    /// identity. Environment variables are expanded. Empty (default) resolves to
    /// <c>%ProgramData%\JenkinsAsService</c>.
    /// </summary>
    public string DataDirectory { get; set; } = "";

    /// <summary>
    /// When <c>true</c>, the agent JVM trusts the Windows certificate store instead of the JDK's own
    /// <c>cacerts</c> (<c>-Djavax.net.ssl.trustStoreType=Windows-ROOT -Djavax.net.ssl.trustStore=NONE</c>), so a
    /// corporate CA deployed to Windows by GPO is trusted by the agent as it already is by the jar download.
    /// <para>
    /// The POCO default is <c>false</c> so an upgrade, which adds missing keys at these defaults, does not
    /// change what an existing agent trusts. A fresh install writes <c>true</c> (see
    /// <see cref="SecretWriter.FreshInstallUseWindowsTrustStore"/>).
    /// </para>
    /// </summary>
    public bool UseWindowsTrustStore { get; set; }

    /// <summary>
    /// When <c>true</c>, the agent JVM is given proxy flags derived from <see cref="ConnectionSettings.Proxy"/> /
    /// <see cref="ConnectionSettings.ProxyBypass"/> (and the proxy credentials), so one setting drives both the
    /// jar download and the agent's own connection. Empty proxy = <c>-Djava.net.useSystemProxies=true</c>;
    /// <c>direct</c> = no proxy flags; an explicit proxy = <c>-Dhttp(s).proxyHost/Port</c> + <c>-Dhttp.nonProxyHosts</c>.
    /// <para>
    /// The POCO default is <c>false</c> for the same reason as <see cref="UseWindowsTrustStore"/>: an upgraded
    /// config keeps the agent's previous (JVM default) proxy behaviour. A fresh install writes <c>true</c>.
    /// </para>
    /// </summary>
    public bool UseConnectionProxy { get; set; }

    /// <summary>
    /// Opt-in (default <c>false</c>, fresh installs included): hand <see cref="ConnectionSettings.ProxyUsername"/> /
    /// <see cref="ConnectionSettings.ProxyPassword"/> to the agent JVM as well, for an authenticating <c>http://</c>
    /// proxy. Remoting accepts proxy credentials only as <c>-proxyCredentials user:pass</c> or the
    /// <c>proxyCredentials</c> system property, neither with a file form, so they travel as
    /// <c>-DproxyCredentials</c> inside an ACL-restricted java argument file - off the process table - but are then
    /// a system property of the agent JVM: readable by any code running in it, shown on the controller's System
    /// Information page for the node, and offered by remoting's process-wide authenticator to every HTTP
    /// authentication challenge the agent JVM receives, not only the proxy's. Never passed when the controller
    /// host is bypassed or loopback. Off: the jar download still authenticates; the agent does not.
    /// </summary>
    public bool PassProxyCredentials { get; set; }

    /// <summary>
    /// Maximum JVM heap, emitted as <c>-Xmx&lt;value&gt;</c> before <c>-jar</c>: a whole number followed by
    /// <c>k</c>, <c>m</c>, <c>g</c> or <c>t</c> (e.g. <c>512m</c>, <c>1g</c>), at least <c>2m</c>. Empty
    /// (default) leaves the JVM's own ergonomic default (a quarter of physical memory).
    /// </summary>
    public string MaxHeap { get; set; } = "";

    /// <summary>
    /// When <c>true</c>, the agent JVM is started with <c>-XX:+ExitOnOutOfMemoryError</c>, so an
    /// out-of-memory error ends the process instead of leaving a half-alive agent, and the watchdog's
    /// auto-recovery restarts it. Default <c>false</c> (opt-in: it changes what an OOM does).
    /// </summary>
    public bool ExitOnOutOfMemory { get; set; }

    /// <summary>
    /// When <c>true</c>, the agent JVM writes a heap dump on its first out-of-memory error
    /// (<c>-XX:+HeapDumpOnOutOfMemoryError</c>) into the <c>heapdumps\</c> folder of the data directory,
    /// which is ACL-restricted (a dump holds the agent secret) and pruned to the newest dumps at every agent
    /// start. Default <c>false</c> (opt-in: a dump is as large as the heap).
    /// </summary>
    public bool HeapDumpOnOutOfMemory { get; set; }

    /// <summary>
    /// Character encoding for the agent JVM (e.g. <c>UTF-8</c>), emitted as <c>-Dfile.encoding</c> plus
    /// whichever of <c>-Dsun.jnu.encoding</c> / <c>-Dstdout.encoding</c> / <c>-Dstderr.encoding</c> the
    /// detected JDK honours. Empty leaves the JVM default (the Windows ANSI code page before JDK 18).
    /// <para>
    /// The POCO default is empty so an existing configuration keeps its behaviour across an upgrade (the
    /// upgrade reconcile adds a missing key at this value); new configurations are written with
    /// <c>UTF-8</c> (the shipped <c>appsettings.json</c> and a first <c>update-secret</c> write).
    /// </para>
    /// </summary>
    public string Encoding { get; set; } = "";

    /// <summary>
    /// Name of remoting's metadata folder inside the work directory (<c>-internalDir</c>): one folder name of
    /// letters, digits and <c>. _ -</c>, so it stays under the work directory and its ACL. Empty (default) keeps
    /// remoting's own <c>remoting</c>.
    /// </summary>
    public string InternalDir { get; set; } = "";

    /// <summary>
    /// When <c>true</c>, the agent is started with <c>-failIfWorkDirIsMissing</c> and the service does not create
    /// the work directory itself: a missing <c>work\</c> (for instance a volume that did not mount) stops the
    /// service at start with an error naming this setting, instead of the agent silently building into a fresh,
    /// empty folder. The installer's <c>grant-data-access</c> creates <c>work\</c> with the data folder's ACL, so a
    /// fresh install starts. Default <c>false</c>.
    /// </summary>
    public bool FailIfWorkDirIsMissing { get; set; }

    /// <summary>
    /// Bound remoting's own reconnect loop (<c>-noReconnectAfter</c>): after this long without a connection the
    /// agent exits, and the service's auto-recovery takes over with a fresh JVM and a re-downloaded jar. A whole
    /// number with a unit (<c>ns ms s m h d</c>, e.g. <c>10m</c>) or ISO-8601 (<c>PT10M</c>). Only meaningful with
    /// a fixed <c>Connection:Method</c>: <c>Auto</c> already starts the agent with <c>-noReconnect</c>, which
    /// remoting refuses alongside this option, so it is skipped there with a warning. Empty (default) = remoting
    /// retries for ever.
    /// </summary>
    public string NoReconnectAfter { get; set; } = "";

    /// <summary>
    /// Folder for the jars the controller sends the agent (<c>-jar-cache</c>). Relative = under
    /// <see cref="DataDirectory"/>; fully qualified = used as written (see <see cref="AgentDirectories"/>). Empty
    /// (default) keeps remoting's default, which with the service's <c>-workDir</c> is already inside the data
    /// folder (<c>work\remoting\jarCache</c>).
    /// </summary>
    public string JarCacheDirectory { get; set; } = "";

    /// <summary>
    /// Temp folder for the agent JVM (<c>-Djava.io.tmpdir</c>) and, as <c>TEMP</c>/<c>TMP</c>, for the build
    /// steps it starts. Relative = under <see cref="DataDirectory"/>, e.g. <c>temp</c>. Emptied at every service
    /// start when it is a folder of its own inside the data directory. Empty (default) keeps the account's temp
    /// folder (for <c>NT SERVICE\Jenkins</c>, under the system profile).
    /// </summary>
    public string TempDirectory { get; set; } = "";

    /// <summary>
    /// Home folder for the agent JVM (<c>-Duser.home</c>): what Jenkins and plugins running inside the agent
    /// resolve <c>~</c> to (tool caches such as <c>.m2</c> and <c>.gradle</c> used in-process). Build steps that start
    /// their own JVM or tool keep the account's profile; point those at the folder with their own settings (e.g.
    /// <c>GRADLE_USER_HOME</c>, <c>-Dmaven.repo.local</c>). Relative = under <see cref="DataDirectory"/>, e.g.
    /// <c>home</c>. Empty (default) keeps the account's profile: switching it moves every cache and setting found
    /// there, so it is opt-in.
    /// </summary>
    public string HomeDirectory { get; set; } = "";

    /// <summary>
    /// A file for remoting's own error log (<c>-agentLog</c>), e.g. <c>logs\remoting.log</c>. Relative = under
    /// <see cref="DataDirectory"/>. Remoting rewrites it at every agent start, so the service first keeps the
    /// previous one as <c>NAME.1.EXT</c> and so on, <c>Logging:RetainedLogs</c> deep. It also stops remoting's
    /// <c>work\remoting\logs</c> files. Empty (default) = remoting's own logs under the work directory.
    /// </summary>
    public string RemotingLogFile { get; set; } = "";

    /// <summary>
    /// A <c>java.util.logging</c> properties file for remoting (<c>-loggingConfig</c>). Relative = under
    /// <see cref="DataDirectory"/>; must exist. Empty (default): remoting's defaults, or, with
    /// <c>Logging:DebugMode</c> on, a generated configuration that logs remoting at FINE to the service log.
    /// </summary>
    public string LoggingConfig { get; set; } = "";

    /// <summary>
    /// CPU priority of the agent and every build process under it (Normal, BelowNormal, Idle), applied through the
    /// agent's job object. Default Normal.
    /// </summary>
    public AgentPriority PriorityClass { get; set; } = AgentPriority.Normal;

    /// <summary>
    /// Commit-memory cap, in MB, for the agent and every build process under it together (job object). An
    /// allocation over it fails, so a build may die with an out-of-memory error; the service says so when the
    /// tree ends at the cap. 0 (default) = no cap.
    /// </summary>
    public int JobMemoryLimitMb { get; set; }

    /// <summary>
    /// Hard CPU cap for the agent and every build process under it together, in percent of the whole machine
    /// (1-100). 0 (default) = no cap.
    /// </summary>
    public int CpuRatePercent { get; set; }

    /// <summary>
    /// Whether a running agent picks up a new <c>agent.jar</c> from the controller (after a Jenkins upgrade) without a
    /// service restart: the controller is checked every <see cref="JarCheckIntervalMinutes"/>, and once a new jar is
    /// there and no build process has run under the agent for <see cref="JarUpdateIdleMinutes"/>, the agent is
    /// stopped, the jar downloaded and the agent started again. Default true.
    /// </summary>
    public bool AutoUpdateJar { get; set; } = true;

    /// <summary>How often a running agent checks the controller for a new <c>agent.jar</c>, in minutes. Default 15.</summary>
    public int JarCheckIntervalMinutes { get; set; } = AgentJarUpdate.DefaultCheckIntervalMinutes;

    /// <summary>
    /// How long no build process may have run under the agent before it is restarted onto a new <c>agent.jar</c>, in
    /// minutes. 0 = as soon as none is running. Default 30.
    /// </summary>
    public int JarUpdateIdleMinutes { get; set; } = AgentJarUpdate.DefaultIdleMinutes;
}

/// <summary>Process-hardening toggles for the spawned agent (<c>Jenkins:Hardening</c>).</summary>
public sealed class HardeningSettings
{
    /// <summary>
    /// When <c>true</c> (default), the Java agent child process is launched with a sanitized environment
    /// containing only a curated allow-list plus <see cref="AllowedEnvironmentVariables"/>, preventing the
    /// service's own environment block (and any secrets in it) from leaking into untrusted pipeline scripts.
    /// </summary>
    public bool SanitizeEnvironment { get; set; } = true;

    /// <summary>
    /// Additional environment variable names (semicolon- or comma-separated) to pass through to the Java
    /// agent child when <see cref="SanitizeEnvironment"/> is enabled. Use for build tooling that needs
    /// specific host variables (e.g. <c>GRADLE_USER_HOME;MAVEN_OPTS</c>). Names are case-insensitive.
    /// </summary>
    public string AllowedEnvironmentVariables { get; set; } = "";

    /// <summary>
    /// Which DLL-load process mitigations the service applies to itself: <c>All</c> (default), <c>Off</c>, or a
    /// comma-separated list of <c>BlockRemoteDlls</c>, <c>BlockLowLabelDlls</c>, <c>PreferSystem32Dlls</c>.
    /// <c>BlockLowLabelDlls, PreferSystem32Dlls</c> drops only the network-DLL block, the one a build loading tooling
    /// or a native DLL from a share most often trips over.
    /// <para>
    /// These policies are <strong>inherited by child processes</strong>, so they reach <c>java.exe</c> and
    /// every compiler, test runner and script the agent spawns beneath it. Windows offers no way to undo
    /// that per-child, which is why each is a separate decision about what the <em>service</em> takes —
    /// see <see cref="ExternalDllExeProtectionMask"/>. An earlier build's format (three digits such as <c>011</c>, or the level
    /// names <c>Full</c> / <c>AllowNetworkImages</c>) is honoured with a warning and rewritten on upgrade, as is
    /// the setting's earlier name, <c>ProcessMitigations</c>; any other value fails the start.
    /// </para>
    /// Typed as a string so the configuration binder needs no converter; parse it with
    /// <see cref="ExternalDllExeProtectionMask.TryParse"/>.
    /// </summary>
    public string ExternalDllExeProtection { get; set; } = ExternalDllExeProtectionMask.AllName;
}

/// <summary>Logging output options (<c>Jenkins:Logging</c>).</summary>
public sealed class LoggingSettings
{
    /// <summary>Enable verbose Java agent output in logs.</summary>
    public bool DebugMode { get; set; }

    /// <summary>Use compact JSON format for log file (Serilog CompactJsonFormatter). Default: false.</summary>
    public bool CompactLog { get; set; }

    /// <summary><see cref="RetainedLogs"/> when the setting is absent; also read by Program.cs before the host binds.</summary>
    internal const int DefaultRetainedLogs = 3;

    /// <summary>Number of rolled log files to keep. Oldest are permanently deleted. Default: 3.</summary>
    public int RetainedLogs { get; set; } = DefaultRetainedLogs;

    /// <summary>What <see cref="RetainedLogs"/> accepts, in the validator's and <c>update-secret</c>'s messages.</summary>
    internal const string RetainedLogsFormat = "a whole number of at least 1";

    /// <summary>
    /// At least one file: Serilog's file sink throws for zero or less while the logger is being built, before
    /// anything can be logged, so such a value is refused where it is written and at start.
    /// </summary>
    internal static bool IsValidRetainedLogs(int retainedLogs) => retainedLogs >= 1;
}

/// <summary>
/// Remoting's tuning knobs (<c>Jenkins:Remoting</c>): JVM system properties of <c>agent.jar</c>. The defaults are
/// remoting's own, and a value equal to its default is not passed. A property set by hand in
/// <c>Agent:JvmArguments</c> wins over the setting here. (Remoting's <c>pingIntervalSec</c>/<c>pingTimeoutSec</c>
/// are not here: an inbound agent never reads them; the controller pings it, configured on the controller.)
/// </summary>
public sealed class RemotingSettings
{
    /// <summary>Socket read timeout, ms (<c>hudson.remoting.Engine.socketTimeout</c>). Default 30 minutes.</summary>
    public int SocketTimeoutMs { get; set; } = AgentRemotingProperties.DefaultSocketTimeoutMs;

    /// <summary>Break the channel on any socket read timeout
    /// (<c>hudson.remoting.SynchronousCommandTransport.failOnSocketTimeoutInReader</c>). Default off.</summary>
    public bool FailOnSocketTimeout { get; set; }

    /// <summary>Classic blocking IO instead of the NIO channel hub
    /// (<c>org.jenkinsci.remoting.nio.NioChannelHub.disabled</c>), to isolate a network problem. Default off.</summary>
    public bool DisableNioChannelHub { get; set; }
}

/// <summary>Auto-recovery behaviour (<c>Jenkins:Recovery</c>).</summary>
public sealed class RecoverySettings
{
    /// <summary>Max auto-recovery attempts. 0 = infinite (default).</summary>
    public int MaxRetries { get; set; }

    /// <summary>0 (infinite) or more; a negative count would silently mean infinite too.</summary>
    internal static bool IsValidMaxRetries(int value) => value >= 0;

    internal const string MaxRetriesFormat = "0 (retry forever) or a positive whole number";
}

/// <summary>
/// How the Windows service itself stops and starts (<c>Jenkins:Service</c>). Separate from
/// <see cref="RecoverySettings"/>, which is the watchdog's crash budget for the <em>agent</em>: these are
/// properties of the service's lifecycle, and all but the stop timeout live in the Service Control Manager
/// rather than in this process. The service cannot change its own SCM configuration (its account lacks
/// SERVICE_CHANGE_CONFIG), so <c>configure-recovery</c> applies them - the MSI runs it on install, upgrade and
/// repair, and an operator re-runs it after editing them. See <see cref="ServiceLifecycle"/>.
/// </summary>
public sealed class WindowsServiceSettings
{
    /// <summary>
    /// Seconds a stop (service stop, or system shutdown via SERVICE_CONTROL_PRESHUTDOWN) waits for the agent
    /// and the processes its builds started to exit after the agent is sent CTRL+C, before the rest of the
    /// tree is killed. <c>0</c> kills at once, without a signal. Default 10, at most
    /// <see cref="ServiceLifecycle.MaxStopTimeoutSeconds"/>. Also sizes the SCM pre-shutdown timeout.
    /// </summary>
    public int StopTimeoutSeconds { get; set; } = ServiceLifecycle.DefaultStopTimeoutSeconds;

    /// <summary>Start the automatic-start service after the other auto-start services (delayed auto-start).</summary>
    public bool DelayedAutoStart { get; set; }

    /// <summary>
    /// Services this one depends on (semicolon- or comma-separated service names, e.g. <c>Tcpip;OpenVPNService</c>):
    /// SCM starts them first and will not start this one if one of them fails. Empty = no dependencies.
    /// </summary>
    public string Dependencies { get; set; } = "";
}
