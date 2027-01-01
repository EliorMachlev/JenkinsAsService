// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The settings in <c>appsettings.json</c>, format version 2 (#190). The file is sparse: it holds only what the
/// operator set, and a missing key, or one set to <c>null</c>, takes the default written here. Each default exists
/// once, in this file, so a default changed in a release reaches every install that did not set the value. A feature
/// is turned off with an explicit value: <c>false</c>, <c>"Off"</c>, or <c>"Enabled": false</c> for a group.
/// <para>
/// Bound from the file's root (<see cref="JenkinsConfigFile"/> loads it under the <see cref="ConfigKeys.Section"/>
/// prefix, so environment overrides are <c>Jenkins__Proxy__Url</c>). A version 1 file (a <c>Jenkins</c> section)
/// is read through <see cref="ConfigFormatUpgrade"/> and rewritten as version 2 by the next write or upgrade.
/// </para>
/// </summary>
public sealed class ServiceSettings
{
    /// <summary>The current format version; the only one a file may state.</summary>
    internal const int CurrentVersion = 2;

    /// <summary>The format of the file: <c>2</c>. Optional; any other number fails the start.</summary>
    public int Version { get; set; } = CurrentVersion;

    /// <summary>
    /// Who starts the agent: <c>Inbound</c> (default — this service runs <c>agent.jar</c>) or <c>Ssh</c> (the
    /// controller connects over SSH and starts it; the service only monitors <c>sshd</c> and Java). In <c>Ssh</c>
    /// mode <c>Url</c>, the secret and the <c>Inbound</c> settings are neither required nor used.
    /// </summary>
    public ConnectionMode Mode { get; set; } = ConnectionMode.Inbound;

    /// <summary>Full Jenkins URL including port. Example: https://jenkins.example.com:8443</summary>
    public string Url { get; set; } = "";

    /// <summary>Agent/node name in Jenkins (case-sensitive). Defaults to machine hostname.</summary>
    public string AgentName { get; set; } = "";

    /// <summary>
    /// The agent secret, as a <see cref="SecretReference"/>: <c>dpapi:…</c>, <c>tpm:…</c>, <c>credman:…</c>,
    /// <c>env:…</c>, or the plaintext. Required in <c>Inbound</c> mode.
    /// </summary>
    public string Secret { get; set; } = "";

    /// <summary>
    /// Optional SHA-256 thumbprint (hex, colons/spaces ignored) of the Jenkins controller's TLS
    /// certificate. When set, the agent.jar download pins the server certificate to this value,
    /// rejecting any other certificate even if chain-trusted. Empty = standard chain validation only.
    /// </summary>
    public string ControllerCertThumbprint { get; set; } = "";

    /// <summary>
    /// The certificate to trust for the controller's HTTPS (<c>-cert</c>), for a controller behind a private CA: one
    /// PEM or DER certificate under 64 KB (the issuing CA, or the controller's own); relative = under
    /// <c>Folders:Data</c>. Added to the trust, not a replacement for it: remoting trusts it besides the JVM's
    /// trust store, and the service's <c>agent.jar</c> download besides the Windows trust. It does not pin the
    /// controller certificate. Not with a Windows <c>TrustStore:Type</c> (import the CA into Windows instead).
    /// Empty (default) = none.
    /// </summary>
    public string CaCertificate { get; set; } = "";

    public ProxySettings Proxy { get; set; } = new();

    public HttpAuthSettings HttpAuth { get; set; } = new();

    public InboundSettings Inbound { get; set; } = new();

    public JvmSettings Jvm { get; set; } = new();

    public TrustStoreSettings TrustStore { get; set; } = new();

    /// <summary><see cref="TrustStore"/> as the agent uses it, its unset type resolved next to <see cref="CaCertificate"/>.</summary>
    internal TrustStoreSettings EffectiveTrustStore => TrustStore.For(CaCertificate);

    public RemotingSettings Remoting { get; set; } = new();

    public FolderSettings Folders { get; set; } = new();

    public LimitSettings Limits { get; set; } = new();

    public JarUpdateSettings JarUpdate { get; set; } = new();

    public EnvironmentSettings Environment { get; set; } = new();

    /// <summary>
    /// Which DLL-load process mitigations the service applies to itself: <c>All</c> (default), <c>Off</c>, or a
    /// comma-separated list of <c>BlockRemoteDlls</c>, <c>BlockLowLabelDlls</c>, <c>PreferSystem32Dlls</c>.
    /// <c>BlockLowLabelDlls, PreferSystem32Dlls</c> drops only the network-DLL block, the one a build loading tooling
    /// or a native DLL from a share most often trips over.
    /// <para>
    /// These policies are <strong>inherited by child processes</strong>, so they reach <c>java.exe</c> and
    /// every compiler, test runner and script the agent spawns beneath it. Windows offers no way to undo
    /// that per-child, which is why each is a separate decision about what the <em>service</em> takes —
    /// see <see cref="ExternalDllExeProtectionMask"/>. An earlier build's format (three digits such as <c>011</c>, or
    /// the level names <c>Full</c> / <c>AllowNetworkImages</c>) is honoured with a warning and rewritten on upgrade;
    /// any other value fails the start.
    /// </para>
    /// Typed as a string so the configuration binder needs no converter; parse it with
    /// <see cref="ExternalDllExeProtectionMask.TryParse"/>.
    /// </summary>
    public string ExternalDllExeProtection { get; set; } = ExternalDllExeProtectionMask.AllName;

    public LoggingSettings Logging { get; set; } = new();

    public RecoverySettings Recovery { get; set; } = new();

    public OrphanCleanupSettings OrphanCleanup { get; set; } = new();

    public WindowsServiceSettings Service { get; set; } = new();

    public TelemetrySettings Telemetry { get; set; } = new();
}

/// <summary>The proxy for the controller connection (<c>Proxy</c>).</summary>
public sealed class ProxySettings
{
    /// <summary>
    /// Proxy for the <c>agent.jar</c> download. Empty (default) inherits the machine/WinHTTP proxy
    /// configuration; <c>direct</c> (or <c>none</c>) bypasses proxies entirely; anything else is an explicit
    /// proxy address (<c>host:port</c>, or a full URL such as <c>http://proxy.example.com:8080</c>).
    /// <para>
    /// With <see cref="ForAgent"/> on (the default), the Java agent's own connection to the controller is given the
    /// matching JVM proxy flags too (see <see cref="AgentProxyJvmOptions"/>); off, it covers the .NET-side download
    /// only.
    /// </para>
    /// </summary>
    public string Url { get; set; } = "";

    /// <summary>
    /// Hosts that bypass an explicit <see cref="Url"/>, with <c>*</c> wildcards (e.g. <c>["*.corp.local",
    /// "jenkins.internal"]</c>). Ignored unless <see cref="Url"/> names an explicit proxy. Local addresses always
    /// bypass.
    /// </summary>
    public string[] Bypass { get; set; } = [];

    /// <summary>
    /// User name for an explicit proxy that requires authentication (HTTP Basic). Empty (default)
    /// = no proxy authentication. Only valid together with <see cref="Password"/> and an explicit proxy.
    /// </summary>
    public string Username { get; set; } = "";

    /// <summary>
    /// Password for <see cref="Username"/>, a <see cref="SecretReference"/> like the agent secret (written with the
    /// agent secret's protection). Never logged.
    /// </summary>
    public string Password { get; set; } = "";

    /// <summary>
    /// When <c>true</c> (default), the agent JVM is given proxy flags derived from <see cref="Url"/> /
    /// <see cref="Bypass"/>, so one setting drives both the jar download and the agent's own connection. Empty proxy =
    /// <c>-Djava.net.useSystemProxies=true</c>; <c>direct</c> = no proxy flags; an explicit proxy =
    /// <c>-Dhttp(s).proxyHost/Port</c> + <c>-Dhttp.nonProxyHosts</c>. <c>false</c> leaves the JVM's own default.
    /// </summary>
    public bool ForAgent { get; set; } = true;

    /// <summary>
    /// Opt-in (default <c>false</c>): hand <see cref="Username"/> / <see cref="Password"/> to the agent JVM as well,
    /// for an authenticating <c>http://</c> proxy. Remoting accepts proxy credentials only as
    /// <c>-proxyCredentials user:pass</c> or the <c>proxyCredentials</c> system property, neither with a file form, so
    /// they travel as <c>-DproxyCredentials</c> inside an ACL-restricted java argument file - off the process table -
    /// but are then a system property of the agent JVM: readable by any code running in it, shown on the controller's
    /// System Information page for the node, and offered by remoting's process-wide authenticator to every HTTP
    /// authentication challenge the agent JVM receives, not only the proxy's. Never passed when the controller host is
    /// bypassed or loopback. Off: the jar download still authenticates; the agent does not.
    /// </summary>
    public bool PassCredentials { get; set; }
}

/// <summary>HTTP Basic authentication to the controller (<c>HttpAuth</c>).</summary>
public sealed class HttpAuthSettings
{
    /// <summary>HTTP Basic user name for the controller (<c>-credentials</c>), e.g. for a reverse proxy in front of
    /// it. Also sent by the <c>agent.jar</c> download. Remoting refuses it on WebSocket attempts.</summary>
    public string Username { get; set; } = "";

    /// <summary>The password for <see cref="Username"/>: a <see cref="SecretReference"/>, passed through an
    /// access-restricted argument file, never logged.</summary>
    public string Password { get; set; } = "";
}

/// <summary>Settings of the <c>Inbound</c> mode only (<c>Inbound</c>).</summary>
public sealed class InboundSettings
{
    /// <summary>
    /// Agent transport: <c>Auto</c> (default — WebSocket first, fall back to direct TCP inbound),
    /// <c>WebSocket</c> (always <c>-webSocket</c>), or <c>Https</c> (always direct TCP inbound).
    /// </summary>
    public ConnectionMethod Method { get; set; } = ConnectionMethod.Auto;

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
    /// Connect straight to the controller's TCP agent port, <c>HOST:PORT</c> (<c>-direct</c>), skipping the HTTP(S)
    /// connection-info request. Needs <see cref="InstanceIdentity"/>; always direct TCP (no WebSocket, no tunnel).
    /// <c>Url</c> is still used to download <c>agent.jar</c>. Empty (default) = connect through <c>Url</c>.
    /// </summary>
    public string Direct { get; set; } = "";

    /// <summary>How <see cref="Direct"/> is checked before the agent is started. Unused without it.</summary>
    public DirectProbe DirectProbe { get; set; } = DirectProbe.NativeThenJvm;

    /// <summary>The controller's instance identity (<c>-instanceIdentity</c>): its base64 RSA public key, from
    /// <c>/instance-identity/</c>. Required with <see cref="Direct"/> and only with it.</summary>
    public string InstanceIdentity { get; set; } = "";

    /// <summary>
    /// Legacy: the agent's JNLP file URL (<c>-jnlpUrl</c>), e.g. <c>https://ci:8443/computer/NAME/jenkins-agent.jnlp</c>.
    /// Replaces <c>-url</c> and <c>-name</c> (the URL names the agent); direct TCP only. <c>Url</c> is still used
    /// to download <c>agent.jar</c>. Empty (default) = the modern <c>-url</c> connection.
    /// </summary>
    public string JnlpUrl { get; set; } = "";

    /// <summary>
    /// Extra WebSocket handshake headers (<c>-webSocketHeader</c>), e.g. for a reverse proxy that authenticates. In the
    /// file an object (<c>{"X-Token": "…"}</c>) or, protected, a <see cref="SecretReference"/> of one
    /// <c>NAME=VALUE</c> per line; bound as the lines (<see cref="JenkinsConfigFile"/> turns the object into them).
    /// A secret: passed through an access-restricted argument file and never logged. WebSocket attempts only.
    /// </summary>
    public string WebSocketHeaders { get; set; } = "";

    /// <summary>
    /// When <c>true</c> (default), the resolved secret is written to an ACL-restricted file and passed to
    /// the Java agent as <c>-secret @&lt;file&gt;</c> instead of inline on the command line, keeping it out
    /// of the process table. Set <c>false</c> to pass the secret directly as a command-line argument.
    /// </summary>
    public bool SecretViaFile { get; set; } = true;
}

/// <summary>How <c>Inbound:Direct</c> is checked before each agent start (<c>Inbound:DirectProbe</c>).</summary>
public enum DirectProbe
{
    /// <summary>The service connects by the agent's route (through its HTTP proxy, if it has one). When it cannot,
    /// <see cref="Jvm"/> decides.</summary>
    NativeThenJvm,

    /// <summary>The service's check, but a failure is a warning and the agent is started anyway, to try for
    /// itself.</summary>
    NativeThenAgent,

    /// <summary>The service's check, and the agent is not started until it passes. When the service cannot tell the
    /// agent's route, that is a warning and the agent is started.</summary>
    Native,

    /// <summary>A short run of <c>agent.jar</c> with the agent's own Java, options and environment connects under a
    /// made-up name. A failure to connect holds the agent back; a run that shows no result is a warning, and the agent is
    /// started.</summary>
    Jvm,
}

/// <summary>What the agent does on an out-of-memory error (<c>Jvm:OnOutOfMemory</c>).</summary>
public enum OutOfMemoryAction
{
    /// <summary>The JVM's default: the error is thrown and the agent may live on, half working.</summary>
    Off,

    /// <summary><c>-XX:+ExitOnOutOfMemoryError</c>: the agent exits and the watchdog restarts it.</summary>
    Exit,

    /// <summary><c>-XX:+HeapDumpOnOutOfMemoryError</c> into the data folder's ACL-restricted <c>heapdumps\</c>.</summary>
    HeapDump,

    /// <summary>A heap dump, then exit.</summary>
    Both,
}

/// <summary>The agent JVM (<c>Jvm</c>).</summary>
public sealed class JvmSettings
{
    /// <summary>Path to the JDK/OpenJDK <c>bin</c> folder (the one holding <c>java.exe</c>). Falls back to JAVA_HOME
    /// if empty.</summary>
    public string Path { get; set; } = "";

    /// <summary>
    /// Extra options for the JVM itself (e.g. <c>["-Dhttps.proxyHost=proxy", "-Xss4m"]</c>), placed <em>before</em>
    /// <c>-jar</c>, one option per list item.
    /// </summary>
    public string[] Arguments { get; set; } = [];

    /// <summary>
    /// Maximum JVM heap, emitted as <c>-Xmx&lt;value&gt;</c> before <c>-jar</c>: a whole number followed by
    /// <c>k</c>, <c>m</c>, <c>g</c> or <c>t</c> (e.g. <c>512m</c>, <c>1g</c>), at least <c>2m</c>. Empty
    /// (default) leaves the JVM's own ergonomic default (a quarter of physical memory).
    /// </summary>
    public string MaxHeap { get; set; } = "";

    /// <summary>
    /// What an out-of-memory error does: <c>Off</c> (default, the JVM's own behaviour), <c>Exit</c> (the agent exits
    /// and the watchdog restarts it), <c>HeapDump</c> (a dump into the ACL-restricted <c>heapdumps\</c> folder of the
    /// data directory, pruned at every agent start; a dump holds the agent secret and is as large as the heap), or
    /// <c>Both</c>.
    /// </summary>
    public OutOfMemoryAction OnOutOfMemory { get; set; } = OutOfMemoryAction.Off;

    /// <summary>
    /// Character encoding for the agent JVM, emitted as <c>-Dfile.encoding</c> plus whichever of
    /// <c>-Dsun.jnu.encoding</c> / <c>-Dstdout.encoding</c> / <c>-Dstderr.encoding</c> the detected JDK honours.
    /// Default <c>UTF-8</c>; <c>Off</c> leaves the JVM default (the Windows ANSI code page before JDK 18).
    /// </summary>
    public string Encoding { get; set; } = DefaultEncoding;

    internal const string DefaultEncoding = "UTF-8";

    /// <summary>The encoding to pass, or empty for the JVM's default (<c>Off</c>).</summary>
    internal string EffectiveEncoding =>
        string.Equals(Encoding.Trim(), SettingValues.Off, StringComparison.OrdinalIgnoreCase) ? "" : Encoding;

    internal bool ExitOnOutOfMemory => OnOutOfMemory is OutOfMemoryAction.Exit or OutOfMemoryAction.Both;

    internal bool HeapDumpOnOutOfMemory => OnOutOfMemory is OutOfMemoryAction.HeapDump or OutOfMemoryAction.Both;
}

/// <summary>Which certificates the agent JVM trusts (<c>TrustStore</c>, #189).</summary>
public sealed class TrustStoreSettings
{
    /// <summary>
    /// The machine's trusted roots when the agent's Java can open them from the service account
    /// (<see cref="OpensMachineStore"/>), else the account's own (<c>Windows-ROOT</c>). On such a Java the machine store
    /// is tried first: a run that fails certificate trust with it falls back to the account's store for the rest of the
    /// service run (<see cref="TrustStoreFallback"/>). Not a JVM type: resolved by <see cref="JvmType"/>.
    /// </summary>
    internal const string Auto = "Windows-ROOT-Auto";

    internal const string DefaultType = Auto;

    /// <summary>The machine's trusted roots (Java 17.0.5, 11.0.18, 19 and later; JDK-6782021).</summary>
    internal const string MachineRoot = "Windows-ROOT-LOCALMACHINE";

    /// <summary>The account's trusted roots: what every Java with SunMSCAPI reads.</summary>
    internal const string UserRoot = "Windows-ROOT";

    /// <summary>What a version 1 <c>UseWindowsTrustStore: true</c> meant, kept on upgrade.</summary>
    internal const string Version1On = UserRoot;

    /// <summary>
    /// The KeyStore type the agent JVM reads its trusted certificates from (<c>javax.net.ssl.trustStoreType</c>):
    /// <c>Windows-ROOT-Auto</c> (default: <c>Windows-ROOT-LOCALMACHINE</c>, the machine's trusted roots where a CA
    /// deployed by GPO lands, when the agent's Java can open it from a service account that is not elevated, else
    /// <c>Windows-ROOT</c>; see <see cref="OpensMachineStore"/>), <c>Windows-ROOT-LOCALMACHINE</c>,
    /// <c>Windows-ROOT</c>, <c>Windows-ROOT-CURRENTUSER</c>, <c>Windows-MY</c>, <c>Windows-MY-CURRENTUSER</c>,
    /// <c>Windows-MY-LOCALMACHINE</c>, or a file store (<c>PKCS12</c>, <c>JKS</c>, <c>CaseExactJKS</c>, <c>DKS</c>,
    /// <c>JCEKS</c>, <c>BCFKS</c>) read from <see cref="Path"/>, or <c>PKCS11</c> (a token configured in the JVM). <c>Off</c> = the JDK's own
    /// <c>cacerts</c>. Unset = <c>Windows-ROOT-Auto</c>, or <c>Off</c> when <c>CaCertificate</c> is set: remoting
    /// adds that certificate to the trust store, and added to a Windows store it would land in the machine's store.
    /// </summary>
    public string? Type { get; set; }

    /// <summary>The trust-store file for a file store type; relative = under <c>Folders:Data</c>. Not used with a
    /// Windows type.</summary>
    public string Path { get; set; } = "";

    /// <summary>
    /// The password of the file store, or the PIN of a <c>PKCS11</c> token (#231): a secret as <c>scheme:value</c>,
    /// protected like <c>Proxy:Password</c>. Java reads a password-protected <c>PKCS12</c> file without its password as
    /// holding no certificates, with no error. Not used with a Windows type.
    /// </summary>
    public string Password { get; set; } = "";

    /// <summary>The Windows certificate-store types: read by SunMSCAPI, no file and no password
    /// (<see cref="Auto"/> is one of the two root stores).</summary>
    internal static readonly IReadOnlyList<string> WindowsTypes =
    [
        Auto, UserRoot, "Windows-ROOT-CURRENTUSER", MachineRoot,
        "Windows-MY", "Windows-MY-CURRENTUSER", "Windows-MY-LOCALMACHINE",
    ];

    /// <summary>The file-based KeyStore types: need <see cref="Path"/>.</summary>
    internal static readonly IReadOnlyList<string> FileTypes =
        [Pkcs12, "JKS", "CaseExactJKS", "DKS", "JCEKS", "BCFKS"];

    internal const string Pkcs12 = "PKCS12";

    /// <summary>A hardware token configured in the JVM's security providers: no file.</summary>
    internal const string Pkcs11 = "PKCS11";

    /// <summary>Every accepted <see cref="Type"/> except <c>Off</c>.</summary>
    internal static readonly IReadOnlyList<string> AllTypes = [.. WindowsTypes, .. FileTypes, Pkcs11];

    /// <summary>Every accepted <see cref="Type"/>, for messages and the schema.</summary>
    internal static string TypeNames => string.Join(", ", AllTypes.Append(SettingValues.Off));

    /// <summary><see cref="Type"/> in its canonical spelling (<see cref="Auto"/> unresolved), <see langword="null"/>
    /// when off or unknown.</summary>
    internal string? EffectiveType => Canonical(TypeOrDefault);

    /// <summary>Whether the type is <see cref="Auto"/>, set or by default.</summary>
    internal bool IsAuto => EffectiveType == Auto;

    /// <summary>
    /// The KeyStore type handed to a JVM of version <paramref name="java"/> (null when undetected): <see cref="EffectiveType"/>,
    /// with <see cref="Auto"/> resolved to <see cref="MachineRoot"/> or <see cref="UserRoot"/>. <paramref name="fellBack"/>:
    /// the machine store failed to establish trust this service run, so <see cref="Auto"/> takes the account's store.
    /// </summary>
    internal string? JvmType(JavaVersion? java, bool fellBack = false) =>
        IsAuto ? TriesMachineStore(java) && !fellBack ? MachineRoot : UserRoot : EffectiveType;

    /// <summary>Whether <see cref="Auto"/> starts with the machine store on Java <paramref name="java"/>, so a trust
    /// failure can fall back to <see cref="UserRoot"/>.</summary>
    internal bool TriesMachineStore(JavaVersion? java) => IsAuto && OpensMachineStore(java);

    /// <summary>
    /// Whether Java <paramref name="java"/> opens a <c>Windows-*-LOCALMACHINE</c> store from a process that is not
    /// elevated, as a service account is. The type arrived in 19 (17.0.5, 11.0.18; JDK-6782021), but opened the store
    /// for writing, which only an administrator may; read-only opening came in 24, 21.0.9 and 17.0.17
    /// (JDK-8313367; not in 11 as of 11.0.29). Unknown (null) = no: the account's store is what every Java reads.
    /// </summary>
    internal static bool OpensMachineStore(JavaVersion? java) =>
        java is { } version
        && (version.Feature >= 24 || version.OnLineAtLeast(21, 9) || version.OnLineAtLeast(17, 17));

    /// <summary>Whether the type names a <c>Windows-*-LOCALMACHINE</c> store explicitly.</summary>
    internal bool IsMachineStore =>
        EffectiveType?.EndsWith("-LOCALMACHINE", StringComparison.Ordinal) == true;

    /// <summary>Whether the JVM keeps its own <c>cacerts</c>: <see cref="Type"/> is <c>Off</c>.</summary>
    internal bool IsOff => string.Equals(TypeOrDefault.Trim(), SettingValues.Off, StringComparison.OrdinalIgnoreCase);

    private string TypeOrDefault => string.IsNullOrWhiteSpace(Type) ? DefaultType : Type;

    /// <summary>
    /// These settings as they apply next to <paramref name="caCertificate"/>: an unset <see cref="Type"/> is
    /// <c>Off</c> when a CA certificate is set, so the certificate never lands in a Windows store.
    /// </summary>
    internal TrustStoreSettings For(string? caCertificate) =>
        string.IsNullOrWhiteSpace(Type) && !string.IsNullOrWhiteSpace(caCertificate)
            ? new() { Type = SettingValues.Off, Path = Path, Password = Password }
            : this;

    /// <summary>Whether the type is one of the Windows certificate stores.</summary>
    internal bool IsWindows => EffectiveType is { } type && WindowsTypes.Contains(type);

    /// <summary>Whether the type reads a file (<see cref="Path"/>).</summary>
    internal bool IsFile => EffectiveType is { } type && FileTypes.Contains(type);

    /// <summary>Whether the JVM opens the type with <see cref="Password"/>: a file store, or a PKCS11 token's PIN.</summary>
    internal bool TakesPassword => IsFile || EffectiveType == Pkcs11;

    /// <summary>Whether the type is a store outside the agent's files (Windows or PKCS11): certificates added to
    /// it land in that store.</summary>
    internal bool IsSystemStore => EffectiveType is { } type && !FileTypes.Contains(type);

    /// <summary>Whether <paramref name="type"/> is unset, <c>Off</c> or a known KeyStore type (any case).</summary>
    internal static bool IsValidType(string? type) =>
        string.IsNullOrWhiteSpace(type) || string.Equals(type?.Trim(), SettingValues.Off, StringComparison.OrdinalIgnoreCase) || Canonical(type) is not null;

    private static string? Canonical(string? type)
    {
        var trimmed = type?.Trim();
        return AllTypes.FirstOrDefault(t => string.Equals(t, trimmed, StringComparison.OrdinalIgnoreCase));
    }
}

/// <summary>The remoting agent's own options (<c>Remoting</c>).</summary>
public sealed class RemotingSettings
{
    /// <summary>
    /// Extra arguments for the Jenkins remoting agent, appended <em>after</em> <c>-jar agent.jar</c>, one per list
    /// item. JVM options do not belong here: after <c>-jar</c> the JVM hands them to the agent as program arguments.
    /// Use <c>Jvm:Arguments</c>.
    /// </summary>
    public string[] Arguments { get; set; } = [];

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
    /// a fixed <c>Inbound:Method</c>: <c>Auto</c> already starts the agent with <c>-noReconnect</c>, which
    /// remoting refuses alongside this option, so it is skipped there with a warning. Empty (default) = remoting
    /// retries for ever.
    /// </summary>
    public string NoReconnectAfter { get; set; } = "";

    /// <summary>
    /// A file for remoting's own error log (<c>-agentLog</c>), e.g. <c>logs\remoting.log</c>. Relative = under
    /// <c>Folders:Data</c>. Remoting rewrites it at every agent start, so the service first keeps the
    /// previous one as <c>NAME.1.EXT</c> and so on, <c>Logging:Retained</c> deep. It also stops remoting's
    /// <c>work\remoting\logs</c> files. Empty (default) = remoting's own logs under the work directory.
    /// </summary>
    public string LogFile { get; set; } = "";

    /// <summary>
    /// A <c>java.util.logging</c> properties file for remoting (<c>-loggingConfig</c>). Relative = under
    /// <c>Folders:Data</c>; must exist. Empty (default): remoting's defaults, or, with <c>Logging:Level</c>
    /// <c>Debug</c>, a generated configuration that logs remoting at FINE to the service log.
    /// </summary>
    public string LoggingConfig { get; set; } = "";

    /// <summary>Socket read timeout (<c>hudson.remoting.Engine.socketTimeout</c>). Default 30m, remoting's own; a
    /// value equal to the default is not passed.</summary>
    public Duration SocketTimeout { get; set; } = AgentRemotingProperties.DefaultSocketTimeout;

    /// <summary>Break the channel on any socket read timeout
    /// (<c>hudson.remoting.SynchronousCommandTransport.failOnSocketTimeoutInReader</c>). Default off.</summary>
    public bool FailOnSocketTimeout { get; set; }

    /// <summary>Classic blocking IO instead of the NIO channel hub
    /// (<c>org.jenkinsci.remoting.nio.NioChannelHub.disabled</c>), to isolate a network problem. Default off.</summary>
    public bool DisableNioChannelHub { get; set; }
}

/// <summary>Where the service and the agent keep their files (<c>Folders</c>).</summary>
public sealed class FolderSettings
{
    /// <summary>
    /// Writable data directory root for runtime artifacts the service produces — log files and the secret
    /// file at the root, the cached <c>agent.jar</c> (+ ETag and SHA-256 sidecars) under <c>agent\</c>, and
    /// the Jenkins <c>-workDir</c> under <c>work\</c> (so build/workspace churn can't clobber the binary).
    /// Kept separate from the read-only install folder so the binary can't be overwritten by the agent
    /// identity. Environment variables are expanded. Empty (default) resolves to
    /// <c>%ProgramData%\JenkinsAsService</c>.
    /// </summary>
    public string Data { get; set; } = "";

    /// <summary>
    /// Folder for the jars the controller sends the agent (<c>-jar-cache</c>). Relative = under
    /// <see cref="Data"/>; fully qualified = used as written (see <see cref="AgentDirectories"/>). Empty
    /// (default) keeps remoting's default, which with the service's <c>-workDir</c> is already inside the data
    /// folder (<c>work\remoting\jarCache</c>).
    /// </summary>
    public string JarCache { get; set; } = "";

    /// <summary>
    /// Temp folder for the agent JVM (<c>-Djava.io.tmpdir</c>) and, as <c>TEMP</c>/<c>TMP</c>, for the build
    /// steps it starts. Relative = under <see cref="Data"/>, e.g. <c>temp</c>. Emptied at every service
    /// start when it is a folder of its own inside the data directory. Empty (default) keeps the account's temp
    /// folder (for <c>NT SERVICE\Jenkins</c>, under the system profile).
    /// </summary>
    public string Temp { get; set; } = "";

    /// <summary>
    /// Home folder for the agent JVM (<c>-Duser.home</c>): what Jenkins and plugins running inside the agent
    /// resolve <c>~</c> to (tool caches such as <c>.m2</c> and <c>.gradle</c> used in-process). Build steps that start
    /// their own JVM or tool keep the account's profile; point those at the folder with their own settings (e.g.
    /// <c>GRADLE_USER_HOME</c>, <c>-Dmaven.repo.local</c>). Relative = under <see cref="Data"/>, e.g.
    /// <c>home</c>. Empty (default) keeps the account's profile: switching it moves every cache and setting found
    /// there, so it is opt-in.
    /// </summary>
    public string Home { get; set; } = "";

    /// <summary>
    /// Name of remoting's metadata folder inside the work directory (<c>-internalDir</c>): one folder name of
    /// letters, digits and <c>. _ -</c>, so it stays under the work directory and its ACL. Empty (default) keeps
    /// remoting's own <c>remoting</c>.
    /// </summary>
    public string Internal { get; set; } = "";
}

/// <summary>Resource limits on the agent and every build process under it, through its job object (<c>Limits</c>).</summary>
public sealed class LimitSettings
{
    /// <summary>
    /// Commit-memory cap, in MB, for the agent and every build process under it together. An allocation over it
    /// fails, so a build may die with an out-of-memory error; the service says so when the tree ends at the cap.
    /// 0 (default) = no cap.
    /// </summary>
    public int MemoryMb { get; set; }

    /// <summary>Hard CPU cap for the agent and every build process under it together, in percent of the whole
    /// machine (1-100). 0 (default) = no cap.</summary>
    public int CpuPercent { get; set; }

    /// <summary>CPU priority of the agent and every build process under it (Normal, BelowNormal, Idle). Default
    /// Normal.</summary>
    public AgentPriority Priority { get; set; } = AgentPriority.Normal;
}

/// <summary>Picking up a new <c>agent.jar</c> without a service restart (<c>JarUpdate</c>).</summary>
public sealed class JarUpdateSettings
{
    /// <summary>
    /// Whether a running agent picks up a new <c>agent.jar</c> from the controller (after a Jenkins upgrade) without a
    /// service restart: the controller is checked every <see cref="CheckEvery"/>, and once a new jar is there and no
    /// build process has run under the agent for <see cref="IdleFor"/>, the agent is stopped, the jar downloaded and
    /// the agent started again. Default true.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>How often a running agent checks the controller for a new <c>agent.jar</c>. Default 15m, at least
    /// 1m.</summary>
    public Duration CheckEvery { get; set; } = AgentJarUpdate.DefaultCheckInterval;

    /// <summary>How long no build process may have run under the agent before it is restarted onto a new
    /// <c>agent.jar</c>. 0 = as soon as none is running. Default 30m.</summary>
    public Duration IdleFor { get; set; } = AgentJarUpdate.DefaultIdle;
}

/// <summary>The environment the agent is started with (<c>Environment</c>).</summary>
public sealed class EnvironmentSettings
{
    /// <summary>
    /// When <c>true</c> (default), the Java agent child process is launched with a sanitized environment
    /// containing only a curated allow-list plus <see cref="Allowed"/>, preventing the service's own environment
    /// block (and any secrets in it) from leaking into untrusted pipeline scripts.
    /// </summary>
    public bool Sanitize { get; set; } = true;

    /// <summary>
    /// Additional environment variable names to pass through to the Java agent child when <see cref="Sanitize"/> is
    /// on. Use for build tooling that needs specific host variables (e.g. <c>["GRADLE_USER_HOME",
    /// "MAVEN_OPTS"]</c>). Names are case-insensitive.
    /// </summary>
    public string[] Allowed { get; set; } = [];
}

/// <summary>How much the service logs (<c>Logging:Level</c>).</summary>
public enum ServiceLogLevel
{
    /// <summary>The default: what the service and the agent do, warnings and errors.</summary>
    Information,

    /// <summary>Verbose service and Java agent output; applied live, without a restart.</summary>
    Debug,

    /// <summary><see cref="Debug"/>, plus the agent JVM's flags and settings in a file of their own once per start (<see cref="JavaReport"/>).</summary>
    Verbose,
}

/// <summary>Logging output options (<c>Logging</c>).</summary>
public sealed class LoggingSettings
{
    /// <summary><c>Information</c> (default), <c>Debug</c> (verbose service and agent output) or <c>Verbose</c>
    /// (<c>Debug</c> plus the agent JVM's flags and settings, at start). Applied live, except that report.</summary>
    public ServiceLogLevel Level { get; set; } = ServiceLogLevel.Information;

    /// <summary>Use compact JSON format for log file (Serilog CompactJsonFormatter). Default: false.</summary>
    public bool Compact { get; set; }

    /// <summary><see cref="Retained"/> when the setting is absent; also read by Program.cs before the host binds.</summary>
    internal const int DefaultRetained = 3;

    /// <summary>Number of rolled log files to keep. Oldest are permanently deleted. Default: 3.</summary>
    public int Retained { get; set; } = DefaultRetained;

    /// <summary>What <see cref="Retained"/> accepts, in the validator's and <c>update-secret</c>'s messages.</summary>
    internal const string RetainedFormat = "a whole number of at least 1";

    internal bool DebugMode => IsDebug(Level);

    /// <summary>Whether <paramref name="level"/> writes Debug lines: every level but the default.</summary>
    internal static bool IsDebug(ServiceLogLevel level) => level >= ServiceLogLevel.Debug;

    /// <summary>
    /// At least one file: Serilog's file sink throws for zero or less while the logger is being built, before
    /// anything can be logged, so such a value is refused where it is written and at start.
    /// </summary>
    internal static bool IsValidRetained(int retained) => retained >= 1;
}

/// <summary>Auto-recovery behaviour (<c>Recovery</c>).</summary>
public sealed class RecoverySettings
{
    /// <summary>Max auto-recovery attempts. 0 = infinite (default).</summary>
    public int MaxRetries { get; set; }

    /// <summary>0 (infinite) or more; a negative count would silently mean infinite too.</summary>
    internal static bool IsValidMaxRetries(int value) => value >= 0;

    internal const string MaxRetriesFormat = "0 (retry forever) or a positive whole number";
}

/// <summary>Ending what a crashed agent left running (<c>OrphanCleanup</c>). See <see cref="CrashedAgentCleanup"/>.</summary>
public sealed class OrphanCleanupSettings
{
    /// <summary>False: everything a crashed agent left behind runs on. Default true.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// How long an agent that crashed has to come back before everything it left running is ended. What Jenkins cannot
    /// reattach to is ended before that. Shorter than the controller's own wait (5 minutes by default) also ends steps
    /// Jenkins still waits for; <c>0</c> ends everything at once. Default 6m, at most 7d.
    /// </summary>
    public Duration After { get; set; } = CrashedAgentCleanup.DefaultLimit;
}

/// <summary>
/// How the Windows service itself stops and starts (<c>Service</c>). Separate from
/// <see cref="RecoverySettings"/>, which is the watchdog's crash budget for the <em>agent</em>: these are
/// properties of the service's lifecycle, and all but the stop timeout live in the Service Control Manager
/// rather than in this process. The service cannot change its own SCM configuration (its account lacks
/// SERVICE_CHANGE_CONFIG), so <c>configure-recovery</c> applies them - the MSI runs it on install, upgrade and
/// repair, and an operator re-runs it after editing them. See <see cref="ServiceLifecycle"/>.
/// </summary>
public sealed class WindowsServiceSettings
{
    /// <summary>
    /// How long a stop (service stop, or system shutdown via SERVICE_CONTROL_PRESHUTDOWN) waits for the agent
    /// and the processes its builds started to exit after the agent is sent CTRL+C, before the rest of the
    /// tree is killed. <c>0</c> kills at once, without a signal. Default 10s, at most
    /// <see cref="ServiceLifecycle.MaxStopTimeout"/>. Also sizes the SCM pre-shutdown timeout.
    /// </summary>
    public Duration StopTimeout { get; set; } = ServiceLifecycle.DefaultStopTimeout;

    /// <summary>Start the automatic-start service after the other auto-start services (delayed auto-start).</summary>
    public bool DelayedAutoStart { get; set; }

    /// <summary>
    /// Services this one depends on (e.g. <c>["Tcpip", "OpenVPNService"]</c>): SCM starts them first and will not
    /// start this one if one of them fails. Empty = no dependencies.
    /// </summary>
    public string[] Dependencies { get; set; } = [];
}

/// <summary>Values shared by several settings.</summary>
internal static class SettingValues
{
    /// <summary>The explicit "turned off" value of a text setting whose default does something.</summary>
    internal const string Off = "Off";
}
