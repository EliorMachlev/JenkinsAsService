// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

public static class UpdateSecretCommand
{
    internal const string Name = "update-secret";

    // One row per option: the single place a name, its value parser and its target field are stated. The
    // aliases below are derived from these names, so an option cannot be parseable yet have no short form.
    // Raw is null when the value was missing (already reported by Next) and empty when the installer field
    // was untouched; ParseOrFail is the one statement of what each means.
    private delegate void ValueHandler(ParseState state, string option, string? raw);

    // mitigations is first, deliberately: allocation order decides who gets the shorter alias (see
    // CliAliases), and this puts --m on mitigations ahead of --mode and --method.
    private static readonly (string Name, ValueHandler Apply)[] ValueOptions =
    [
        ("--mitigations", (s, o, v) => s.Mitigations = ParseOrFail(s, o, v, ParseMitigations)),
        ("--secret", (s, _, v) => s.SecretArg = v),
        ("--secret-file", (s, _, v) => s.SecretFile = v),
        ("--secret-env", (s, _, v) => s.SecretEnv = v),
        ("--url", (s, _, v) => s.Url = v),
        ("--mode", (s, o, v) => s.Mode = ParseOrFail(s, o, v, ParseMode)),
        ("--dpapi-scope", (s, o, v) => s.DpapiScope = ParseOrFail(s, o, v, ParseDpapiScope)),
        ("--thumbprint", (s, _, v) => s.Thumbprint = v),
        ("--service-account", (s, _, v) => s.ServiceAccount = v),
        ("--set-data-dir", (s, _, v) => s.SetDataDir = SanitizePathArgument(v)),
        ("--agent-name", (s, _, v) => s.AgentName = v),
        ("--java-path", (s, _, v) => s.JavaPath = SanitizePathArgument(v)),
        ("--username", (s, _, v) => s.Username = v),
        ("--method", (s, o, v) => s.Method = ParseOrFail(s, o, v, ParseMethod)),
        ("--via-file", (s, o, v) => s.ViaFile = ParseOrFail(s, o, v, ParseBool, TrueOrFalse)),
        ("--custom-args", (s, _, v) => s.CustomArgs = v),
        ("--sanitize-env", (s, o, v) => s.SanitizeEnv = ParseOrFail(s, o, v, ParseBool, TrueOrFalse)),
        ("--allowed-env", (s, _, v) => s.AllowedEnv = v),
        ("--debug", (s, o, v) => s.DebugMode = ParseOrFail(s, o, v, ParseBool, TrueOrFalse)),
        ("--compact-log", (s, o, v) => s.CompactLog = ParseOrFail(s, o, v, ParseBool, TrueOrFalse)),
        ("--retained-logs", (s, o, v) => s.RetainedLogs = ParseOrFail(s, o, v, ParseInt, WholeNumber)),
        ("--max-retries", (s, o, v) => s.MaxRetries = ParseOrFail(s, o, v, ParseInt, WholeNumber)),
        // Appended, never inserted: allocation order decides aliases, so nothing above moves.
        ("--proxy", (s, o, v) => s.Proxy = ParseProxyOption(s, o, v)),
        ("--proxy-bypass", (s, _, v) => s.ProxyBypass = ParseProxyBypassOption(v)),
        ("--proxy-username", (s, o, v) => s.ProxyUsername = CheckedOrFail(s, o, NullIfBlank(v), ProxyCredentialRules.CheckUsername)),
        ("--proxy-password", (s, o, v) => s.ProxyPasswordArg = CheckedOrFail(s, o, NullIfBlank(v), ProxyCredentialRules.CheckPassword)),
        ("--proxy-password-env", (s, _, v) => s.ProxyPasswordEnv = NullIfBlank(v)),
        ("--windows-trust-store", (s, o, v) => s.UseWindowsTrustStore = ParseOrFail(s, o, v, ParseOptionalBool, TrueOrFalse)),
        ("--use-connection-proxy", (s, o, v) => s.UseConnectionProxy = ParseOrFail(s, o, v, ParseOptionalBool, TrueOrFalse)),
        // A plain bool: off is its default everywhere, so an empty (unticked) value may mean false.
        ("--pass-proxy-credentials", (s, o, v) => s.PassProxyCredentials = ParseOrFail(s, o, v, ParseBool, TrueOrFalse)),
        ("--max-heap", (s, o, v) => s.MaxHeap = ParseJvmSetting(s, o, v, AgentJvmOptions.IsValidMaxHeap, MaxHeapExpected)),
        ("--exit-on-oom", (s, o, v) => s.ExitOnOutOfMemory = ParseOrFail(s, o, v, ParseBool, TrueOrFalse)),
        ("--heap-dump-on-oom", (s, o, v) => s.HeapDumpOnOutOfMemory = ParseOrFail(s, o, v, ParseBool, TrueOrFalse)),
        ("--encoding", (s, o, v) => s.Encoding = ParseJvmSetting(s, o, v, AgentJvmOptions.IsValidEncoding, EncodingExpected)),
        ("--stop-timeout", (s, o, v) => s.StopTimeout = ParseOrFail(s, o, v, ParseStopTimeout, StopTimeoutRange)),
        ("--delayed-auto-start", (s, o, v) => s.DelayedAutoStart = ParseOrFail(s, o, v, ParseBool, TrueOrFalse)),
        ("--dependencies", (s, o, v) => s.Dependencies = ParseDependenciesOrFail(s, o, v)),
        ("--internal-dir", (s, o, v) => s.InternalDir = ParseJvmSetting(s, o, v, AgentRemotingOptions.IsValidInternalDir, InternalDirExpected)),
        ("--fail-if-workdir-missing", (s, o, v) => s.FailIfWorkDirIsMissing = ParseOrFail(s, o, v, ParseBool, TrueOrFalse)),
        ("--no-reconnect-after", (s, o, v) => s.NoReconnectAfter = ParseJvmSetting(s, o, v, AgentRemotingOptions.IsValidNoReconnectAfter, DurationExpected)),
        ("--jar-cache", (s, o, v) => s.JarCacheDirectory = ParseFolderSetting(s, o, v)),
        ("--temp-dir", (s, o, v) => s.TempDirectory = ParseFolderSetting(s, o, v)),
        ("--home-dir", (s, o, v) => s.HomeDirectory = ParseFolderSetting(s, o, v)),
        ("--tunnel", (s, o, v) => s.Tunnel = ParseJvmSetting(s, o, v, AgentRemotingOptions.IsValidTunnel, TunnelExpected)),
        // Connection options (#114/#115/#120/#121/#127). The WebSocket headers are read from a file or a variable,
        // never from this command line; the HTTP Basic password, a secret, keeps its full name like the others.
        ("--ca-certificate", (s, o, v) => s.CaCertificate = ParseFileSetting(s, o, v)),
        ("--direct", (s, o, v) => s.Direct = ParseJvmSetting(s, o, v, AgentConnectionOptions.IsValidDirect, DirectExpected)),
        ("--instance-identity", (s, o, v) => s.InstanceIdentity =
            ParseJvmSetting(s, o, v, AgentConnectionOptions.IsValidInstanceIdentity, InstanceIdentityExpected)),
        ("--jnlp-url", (s, o, v) => s.JnlpUrl = ParseJvmSetting(s, o, v, AgentConnectionOptions.IsValidJnlpUrl, JnlpUrlExpected)),
        ("--websocket-headers-file", (s, _, v) => s.WebSocketHeadersFile = SanitizePathArgument(v)),
        ("--websocket-headers-env", (s, _, v) => s.WebSocketHeadersEnv = NullIfBlank(v)),
        ("--basic-auth-user", (s, o, v) => s.HttpUsername =
            ParseJvmSetting(s, o, v, AgentConnectionOptions.IsValidHttpUsername, HttpUsernameExpected)),
        ("--basic-auth-password", (s, _, v) => s.HttpPasswordArg = NullIfBlank(v)),
        ("--basic-auth-password-env", (s, _, v) => s.HttpPasswordEnv = NullIfBlank(v)),
        // Agent logging and resource controls (#125/#136), and the Remoting section (#119).
        ("--remoting-log", (s, o, v) => s.RemotingLogFile = ParseFileSetting(s, o, v)),
        ("--logging-config", (s, o, v) => s.LoggingConfig = ParseFileSetting(s, o, v)),
        ("--priority-class", (s, o, v) => s.PriorityClass = ParseOrFail(s, o, v, ParsePriority)),
        ("--job-memory-limit-mb", (s, o, v) => s.JobMemoryLimitMb =
            ParseOrFail(s, o, v, ParseMemoryLimit, MemoryLimitExpected)),
        ("--cpu-rate-percent", (s, o, v) => s.CpuRatePercent =
            ParseOrFail(s, o, v, ParseCpuRate, CpuRateExpected)),
        ("--socket-timeout-ms", (s, o, v) => s.SocketTimeoutMs =
            ParseOrFail(s, o, v, ParseSocketTimeout, SocketTimeoutExpected)),
        ("--fail-on-socket-timeout", (s, o, v) => s.FailOnSocketTimeout = ParseOrFail(s, o, v, ParseBool, TrueOrFalse)),
        ("--disable-nio-hub", (s, o, v) => s.DisableNioChannelHub = ParseOrFail(s, o, v, ParseBool, TrueOrFalse)),
    ];

    private static readonly (string Name, Action<ParseState> Apply)[] FlagOptions =
    [
        ("--silent", s => s.Silent = true),
        ("--impersonate", s => s.Impersonate = true),
        ("--merge", s => s.Merge = true),
        ("--upgrade", s => s.Upgrade = true),
        ("--skip-verification-steps", s => s.SkipVerification = true),
        ("--defer-reachability", s => s.DeferReachability = true),
    ];

    // The one option whose alias is chosen rather than allocated. The shortest free prefix would be --sk:
    // one keystroke from the reserved --s of the --secret* family, and a flag that turns safety checks off is
    // the last one that should be reachable by a near-miss. --svs reads as its initials instead.
    // The proxy options are chosen too, for a different reason: the --proxy-password* pair is a secret and keeps
    // its full name (reserving --p/--pr/--pro, as the --secret* family reserves --s/--se/--sec), which leaves no
    // allocatable prefix for its non-secret siblings. Their initials it is; --pass-proxy-credentials gets its
    // initials too, rather than an allocated --pa that reads like the start of "password". --use-connection-proxy
    // would be allocated --use, one letter from --us (username), so it is --ucp.
    // --heap-dump-on-oom is chosen too: allocated, it would take --h from --help, which is allocated last.
    // --home-dir likewise (--hom). The #114-#136 options with a chosen alias are explained at their entries. --internal-dir would be allocated --i, which --impersonate (a flag, allocated after
    // the value options) has always had, so it is --in.
    private static readonly Dictionary<string, string> ExplicitAliases =
        new(StringComparer.Ordinal)
        {
            ["--skip-verification-steps"] = "--svs",
            ["--heap-dump-on-oom"] = "--hd",
            ["--home-dir"] = "--hom",
            ["--internal-dir"] = "--in",
            ["--proxy"] = "--px",
            ["--proxy-bypass"] = "--pb",
            ["--proxy-username"] = "--pu",
            ["--pass-proxy-credentials"] = "--ppc",
            ["--use-connection-proxy"] = "--ucp",
            // Allocated, these would take --i from --impersonate and --p* is reserved by --proxy-password.
            ["--instance-identity"] = "--ii",
            ["--priority-class"] = "--pc",
            // --b/--ba/--bas are reserved by the --basic-auth-password pair; the user name gets its initials.
            ["--basic-auth-user"] = "--bau",
            ["--websocket-headers-file"] = "--whf",
            ["--websocket-headers-env"] = "--whe",
        };

    // The installer's hand-off from WriteConfig to WriteNetwork1 (#112). Full name only: it is not an operator
    // option, and an allocated alias would take a prefix from the options an operator does type.
    internal const string DeferReachabilityOption = "--defer-reachability";

    // The options whose value may legitimately read like a help flag: free-form text. For every other value
    // option a help token in the value position is not a value (a URL, a mode, a path is never "--help"), so
    // `--url --help` still prints usage instead of writing "--help" as the URL and reporting success.
    private static readonly HashSet<string> FreeFormValueOptions =
        new(["--custom-args", "--secret", "--proxy-password", "--basic-auth-password"], StringComparer.Ordinal);

    private static readonly Dictionary<string, ValueHandler> ValueHandlers =
        ValueOptions.ToDictionary(o => o.Name, o => o.Apply, StringComparer.Ordinal);

    private static readonly Dictionary<string, Action<ParseState>> FlagHandlers =
        FlagOptions.ToDictionary(o => o.Name, o => o.Apply, StringComparer.Ordinal);

    // The secret inputs keep their full names only. Three options sharing one prefix made the short forms
    // (--s / --se / --sec) easy to swap, and the one carrying a plaintext secret is the last place to guess.
    // The proxy and HTTP Basic passwords are secrets by the same reasoning.
    private static bool IsSecretOption(string name) =>
        name.StartsWith("--secret", StringComparison.Ordinal) || name.StartsWith("--proxy-password", StringComparison.Ordinal)
        || name.StartsWith("--basic-auth-password", StringComparison.Ordinal);

    // Long option -> short alias (--m for --mitigations), allocated in table order. The --secret* options
    // are reserved but get no alias - see CliAliases.
    internal static readonly CliAliases Aliases = new(
        ValueOptions.Select(o => o.Name).Concat(FlagOptions.Select(o => o.Name)).Append("--help")
            .Where(name => !IsSecretOption(name) && name != DeferReachabilityOption),
        ValueOptions.Select(o => o.Name).Where(IsSecretOption),
        ExplicitAliases);

    internal const string UsageText = """
        Usage: JenkinsAsService update-secret [options]

        Options:
          --secret <value>                        The Jenkins agent secret (plaintext)
          --secret-file <path>                    Read secret from file (file is deleted after reading)
          --secret-env <var>                      Read secret from named environment variable
                                                  The three secret options have no short alias, deliberately.
          --u, --url <value>                      Jenkins controller address (include port). Verified before it is
                                                  written: absolute URL with an explicit port, and reachable by TCP.
          --mo, --mode <value>                    Protection mode: Dpapi, Tpm, EnvironmentVariable, CredentialManager, Unprotected
                                                  Tpm encrypts with a non-exportable TPM-resident key (pass --service-account
                                                  so the service can decrypt at runtime).
          --d, --dpapi-scope <value>              DPAPI scope when --mode Dpapi: Machine (default) or User.
                                                  User-scope requires writing as the service account (see --impersonate).
          --t, --thumbprint <value>               SHA-256 thumbprint of the Jenkins controller cert to pin (jar download)
          --ser, --service-account <acct>         Service account (e.g. 'NT SERVICE\Jenkins') granted read on the
                                                  written config; appsettings.json ACL is hardened to deny Users.
          --set, --set-data-dir <path>            Only set Jenkins:DataDirectory in appsettings.json, then exit (used
                                                  by the installer; the writable data dir, separate from the binary).
          --a, --agent-name <value>               Agent node label (default: hostname)
          --j, --java-path <value>                Folder containing java.exe, i.e. a JDK's bin folder (default:
                                                  JAVA_HOME at service start). Verified before it is written.
          --i, --impersonate                      Run Credential Manager write as a different user account.
                                                  Interactive: prompts for username and password.
                                                  Silent: requires --username; password from env JAS_IMPERSONATE_PASSWORD.
          --us, --username <value>                Windows account for impersonation (DOMAIN\account)
          --si, --silent                          Non-interactive; requires --secret/--secret-file/--secret-env, --url, --mode
          --mer, --merge                          Merge only the optional fields below, plus --url, --agent-name and
                                                  --java-path when given, into an existing appsettings.json (no secret
                                                  written). Used by the installer's advanced custom actions.
                                                  Without --merge, the optional fields below are applied by the full
                                                  write too (silent or interactive). --set-data-dir, and --upgrade when
                                                  it preserves an existing secret, change nothing else.
          --me, --method <value>                  Connection transport: Auto, WebSocket, Https
          --v, --via-file <bool>                  Pass secret to agent via file (true/false)
          --c, --custom-args <value>              Extra java.exe arguments
          --sa, --sanitize-env <bool>             Sanitize the agent child environment (true/false)
          --al, --allowed-env <value>             Extra env var names to pass through (semicolon/comma separated)
          --m, --mitigations <digits>             Image-load mitigations applied to the service, and inherited by the
                                                  build, as three 0/1 digits: no-remote, no-low-label, prefer-System32.
                                                  "111" (default) applies all three; "011" drops only the network-DLL
                                                  block (a build loading tools or DLLs from a share); "101" drops only
                                                  the low-integrity block; "000" applies none.
          --up, --upgrade                         Reconcile appsettings.json to the current schema on MSI upgrade:
                                                  add new settings at their defaults, prune settings the schema no longer
                                                  defines, and preserve existing values and the secret. If no secret is
                                                  present, falls back to a full write from --secret/--url/--mode.
          --de, --debug <bool>                    Verbose Java agent logging (true/false)
          --co, --compact-log <bool>              Compact JSON log format (true/false)
          --r, --retained-logs <int>              Number of rolled log files to keep
          --ma, --max-retries <int>               Max auto-recovery attempts (0 = infinite)
          --max, --max-heap <size>                Agent:MaxHeap - maximum JVM heap (-Xmx), e.g. 512m or 1g;
                                                  "default" clears it (JVM default).
          --e, --exit-on-oom <bool>               Agent:ExitOnOutOfMemory - end the JVM on OutOfMemoryError so the
                                                  watchdog restarts it (true/false)
          --hd, --heap-dump-on-oom <bool>         Agent:HeapDumpOnOutOfMemory - heap dump into <data dir>\heapdumps
                                                  on OutOfMemoryError (true/false)
          --en, --encoding <charset>              Agent:Encoding - JVM character encoding, e.g. UTF-8 (the default
                                                  for a new config); "default" clears it (JVM default).
          --st, --stop-timeout <seconds>          How long a stop waits for the agent's processes to exit after the
                                                  stop signal before killing them, 0-600 (default 10; 0 = kill at once)
          --del, --delayed-auto-start <bool>      Delayed automatic start (true/false)
          --dep, --dependencies <names>           Services that must start first (semicolon/comma separated);
                                                  "none" clears the list
                                                  These three are applied to the service by configure-recovery,
                                                  which the MSI runs; run it yourself after changing them here.
          --svs, --skip-verification-steps        Skip the reachability and java.exe checks. By default a value that is
                                                  being written is checked first, and any failure exits 1 without
                                                  writing: the URL must be absolute with an explicit port and no
                                                  credentials, and answer a TCP connect within 5 s; an explicit
                                                  --java-path must contain java.exe. Needed when the controller is
                                                  unreachable from here - the check runs as SYSTEM at install time
                                                  (through Connection:Proxy when one applies), and the controller
                                                  may be down for maintenance. The URL's format is still enforced.
          --defer-reachability                    Installer use: skip only the URL's TCP check, because a later --merge
                                                  that writes --proxy checks the stored URL through that proxy. Any
                                                  --merge writing --proxy or --proxy-bypass does that check.
          --px, --proxy <value>                   Connection:Proxy: host:port or http://host:port (no credentials in it),
                                                  'system' (write empty: the system proxy) or 'direct'. Format-checked
                                                  before it is written; --svs does not skip that.
          --pb, --proxy-bypass <value>            Hosts that skip an explicit proxy (semicolon/comma separated, * wildcards);
                                                  'none' empties the list. An empty value leaves it unchanged.
          --pu, --proxy-username <value>          User name for an authenticated explicit proxy (printable ASCII, no ':')
          --proxy-password <value>                Proxy password (plaintext), stored protected with the --mode in force.
          --proxy-password-env <var>              Read the proxy password from the named environment variable (keeps it
                                                  off this command line). The proxy-password options have no short alias.
          --w, --windows-trust-store <bool>       Agent JVM trusts the Windows certificate store (true/false)
          --ucp, --use-connection-proxy <bool>    Agent JVM gets proxy flags derived from Connection:Proxy (true/false)
          --ppc, --pass-proxy-credentials <bool>  Also hand the proxy credentials to the agent JVM (default false). They
                                                  stay off the process table (java argument file) but become a JVM
                                                  system property: readable by code in the agent, shown on the
                                                  controller's node System Information page, and offered to any HTTP
                                                  auth challenge the agent receives. Never for a bypassed controller.
          --in, --internal-dir <name>             Agent:InternalDir - remoting's metadata folder in the work directory
                                                  (-internalDir): one name of letters, digits and . _ -; "default"
                                                  clears it (remoting's own "remoting").
          --f, --fail-if-workdir-missing <bool>   Agent:FailIfWorkDirIsMissing - stop instead of starting the agent
                                                  in a fresh work\ when it is missing, e.g. an unmounted volume
          --n, --no-reconnect-after <duration>    Agent:NoReconnectAfter - stop retrying after this long without a
                                                  connection, at least 1m, e.g. 10m or PT10M (fixed --method only;
                                                  Auto ignores it); "default" clears it (retry for ever).
          --ja, --jar-cache <folder>              Agent:JarCacheDirectory - folder for the jars the controller sends
          --te, --temp-dir <folder>               Agent:TempDirectory - temp folder for the agent JVM and its build
                                                  steps (TEMP/TMP), emptied at each service start when it is a
                                                  folder of its own inside the data directory
          --hom, --home-dir <folder>              Agent:HomeDirectory - user.home of the agent JVM
                                                  The three folders: relative = under the data directory (e.g. temp),
                                                  or fully qualified; "default" clears it (the agent's default).
          --tu, --tunnel <host:port>              Connection:Tunnel - route direct-TCP connections through HOST:PORT
                                                  (also HOST: or :PORT); not with --method WebSocket; "default"
                                                  clears it.
          --ca, --ca-certificate <file>           Connection:CaCertificate - one PEM or DER X.509 certificate the agent
                                                  trusts for the controller (-cert), besides the JVM trust store, and
                                                  that the agent.jar download trusts too. Under 64 KB; not with
                                                  --jnlp-url.
          --di, --direct <host:port>              Connection:Direct - connect straight to the controller's TCP agent
                                                  port (-direct) instead of resolving it from --url, which then serves
                                                  the agent.jar download only. Needs --instance-identity; direct TCP,
                                                  so not with --method WebSocket or --tunnel.
          --ii, --instance-identity <base64>      Connection:InstanceIdentity - the controller's RSA public key, as its
                                                  X-Instance-Identity header shows it; required with --direct.
          --jn, --jnlp-url <url>                  Connection:JnlpUrl - legacy: read the connection from the agent's
                                                  .jnlp file (-jnlpUrl). Deprecated by remoting; prefer --url.
          --whf, --websocket-headers-file <file>  Connection:WebSocketHeaders - extra headers on the WebSocket handshake
                                                  (-webSocketHeader), one NAME=VALUE per line, read from the file and
                                                  stored protected with the --mode in force; "none" clears them.
                                                  WebSocket only (--method Auto or WebSocket, no --direct/--jnlp-url).
          --whe, --websocket-headers-env <var>    The same, read from the named environment variable.
          --bau, --basic-auth-user <name>         Connection:HttpUsername - HTTP Basic user for the controller
                                                  (-credentials, and the agent.jar download); "default" clears it and
                                                  the password. Direct TCP only: not with --method WebSocket.
          --basic-auth-password <value>           Connection:HttpPassword (plaintext), stored protected like the secret.
          --basic-auth-password-env <var>         Read it from the named environment variable. No short alias.
          --re, --remoting-log <file>             Agent:RemotingLogFile - remoting's own log (-agentLog); the previous
                                                  runs' files are kept per Logging:RetainedLogs. "default" clears it.
          --l, --logging-config <file>            Agent:LoggingConfig - a java.util.logging properties file for the
                                                  agent (-loggingConfig). Without it, --debug true logs remoting at FINE.
          --pc, --priority-class <value>          Agent:PriorityClass - Normal, BelowNormal or Idle, for the agent and
                                                  every build process it starts.
          --jo, --job-memory-limit-mb <n>         Agent:JobMemoryLimitMb - memory cap for the agent and all its build
                                                  processes together (0 = none, else 64 or more). An allocation over it
                                                  fails, which can end a build or the agent.
          --cp, --cpu-rate-percent <n>            Agent:CpuRatePercent - hard CPU cap for the same tree (0 = none, 1-100)
          --so, --socket-timeout-ms <n>           Remoting:SocketTimeoutMs - the agent's socket read timeout (default
                                                  1800000, 30 minutes)
          --fa, --fail-on-socket-timeout <bool>   Remoting:FailOnSocketTimeout - end the connection on that timeout
          --dis, --disable-nio-hub <bool>         Remoting:DisableNioChannelHub - one thread per channel instead of NIO
          --h, --help                            Show this help
        """;

    // Env var used to pass impersonation password in silent mode (avoids command-line exposure)
    private const string ImpersonatePasswordEnv = "JAS_IMPERSONATE_PASSWORD";

    // What an option accepts, for the two parsers that do not name their own valid values. Each is used
    // by several options, and this text is what an operator sees on a typo.
    private const string TrueOrFalse = "true or false";
    private const string WholeNumber = "a whole number";
    private const string MaxHeapExpected = "a size such as 512m or 1g (a whole number and k, m, g or t; at least 2m), or default";
    private const string EncodingExpected = "a charset name such as UTF-8, or default";
    private const string InternalDirExpected = "one folder name of letters, digits and . _ - (not . or ..), or default";
    private const string DurationExpected = "a duration of at least one minute such as 10m, 2h or PT10M, or default";
    private const string FolderExpected =
        "a folder under the data directory (e.g. temp) or a fully qualified path, without \" < > | * ? or a .. climbing out, or default";
    private const string TunnelExpected = "HOST:PORT, HOST: or :PORT (port 1-65535), or default";
    private const string FileExpected =
        "a file under the data directory (e.g. ca.pem) or a fully qualified path, without \" < > | * ? or a .. climbing out, or default";
    private const string DirectExpected = "HOST:PORT or [IPv6]:PORT (port 1-65535), or default";
    private const string InstanceIdentityExpected =
        "the controller's instance identity: the base64 RSA public key from its X-Instance-Identity header, or default";
    private const string JnlpUrlExpected = "an absolute http(s) URL without credentials (the agent's jenkins-agent.jnlp), or default";
    private const string HttpUsernameExpected = "a user name without ':' or control characters, or default";
    private static readonly string MemoryLimitExpected =
        $"0 (no cap) or a whole number of MB from {AgentJobLimits.MinMemoryLimitMb} to {AgentJobLimits.MaxMemoryLimitMb}";
    private const string CpuRateExpected = "0 (no cap) or a whole number from 1 to 100";
    private const string SocketTimeoutExpected = "a whole number of milliseconds greater than 0";
    private static readonly string StopTimeoutRange = $"a whole number from 0 to {ServiceLifecycle.MaxStopTimeoutSeconds}";

    private const string ConfigFileName = ConfigKeys.FileName;
    private const string ConfigSectionName = ConfigKeys.Section;
    private const string EventLogSource = EventLogSourceInstaller.DefaultSource;
    private const string EventLogName = EventLogSourceInstaller.DefaultLogName;

    // Mutable accumulator used by ParseArgs; returned directly to avoid a 10-parameter constructor.
    // Internal so tests can assert what was parsed rather than how the argument array looks afterwards.
    internal sealed class ParseState
    {
        public string? SecretArg;
        public string? SecretFile;
        public string? SecretEnv;
        public string? Url;
        public SecretMode? Mode;
        public DpapiScope? DpapiScope;
        public string? Thumbprint;
        public string? ServiceAccount;
        public string? SetDataDir;
        public string? AgentName;
        public string? JavaPath;
        public string? Username;
        public bool Silent;
        public bool Impersonate;
        public bool Merge;
        public bool Upgrade;
        public bool SkipVerification;

        /// <summary>
        /// --defer-reachability: skip only the URL's TCP check, because a later merge writes the proxy the
        /// controller is reached through and checks the URL through it then (the installer, #112).
        /// </summary>
        public bool DeferReachability;

        public ConnectionMethod? Method;
        public bool? ViaFile;
        public string? CustomArgs;
        public bool? SanitizeEnv;
        public string? AllowedEnv;
        public MitigationMask? Mitigations;
        public bool? DebugMode;
        public bool? CompactLog;
        public int? RetainedLogs;
        public int? MaxRetries;
        public string? Proxy;
        public string? ProxyBypass;
        public string? ProxyUsername;
        public string? ProxyPasswordArg;
        public string? ProxyPasswordEnv;
        public bool? UseWindowsTrustStore;
        public bool? UseConnectionProxy;
        public bool? PassProxyCredentials;

        /// <summary>
        /// The plaintext proxy password from --proxy-password or --proxy-password-env, resolved once by
        /// <see cref="TryResolveProxyPassword"/> before any write path runs; null when neither was given.
        /// </summary>
        public string? ProxyPassword;

        public string? MaxHeap;
        public bool? ExitOnOutOfMemory;
        public bool? HeapDumpOnOutOfMemory;
        public string? Encoding;
        public int? StopTimeout;
        public bool? DelayedAutoStart;
        public string? Dependencies;
        public string? InternalDir;
        public bool? FailIfWorkDirIsMissing;
        public string? NoReconnectAfter;
        public string? JarCacheDirectory;
        public string? TempDirectory;
        public string? HomeDirectory;
        public string? Tunnel;
        public string? CaCertificate;
        public string? Direct;
        public string? InstanceIdentity;
        public string? JnlpUrl;
        public string? WebSocketHeadersFile;
        public string? WebSocketHeadersEnv;

        /// <summary>
        /// PLAINTEXT <c>Connection:WebSocketHeaders</c> from --websocket-headers-file or --websocket-headers-env,
        /// checked and resolved once by <see cref="TryResolveConnectionSecrets"/>; "" clears; null leaves it.
        /// </summary>
        public string? WebSocketHeaders;

        public string? HttpUsername;
        public string? HttpPasswordArg;
        public string? HttpPasswordEnv;

        /// <summary>PLAINTEXT <c>Connection:HttpPassword</c>, resolved like <see cref="WebSocketHeaders"/>.</summary>
        public string? HttpPassword;

        public string? RemotingLogFile;
        public string? LoggingConfig;
        public AgentPriority? PriorityClass;
        public int? JobMemoryLimitMb;
        public int? CpuRatePercent;
        public int? SocketTimeoutMs;
        public bool? FailOnSocketTimeout;
        public bool? DisableNioChannelHub;

        /// <summary>
        /// Set when an option was supplied with a value that could not be used. Parsing continues so the
        /// operator sees every bad option at once rather than one per run, but the command then exits 1.
        /// </summary>
        public bool Failed;
    }

    public static int Run(string[] args)
    {
        return Run(args, null);
    }

    public static int Run(string[] args, string? basePath)
    {
        return Run(args, basePath, UpdateSecretVerifier.CreateDefault());
    }

    /// <param name="args">The command line, verb included.</param>
    /// <param name="basePath">The folder holding appsettings.json; the exe's own folder when null.</param>
    /// <param name="verifier">The checks run before a URL or Java path is written. Tests inject a loopback one.</param>
    /// <param name="input">
    /// Where the interactive Retry / Skip / Cancel answer is read from after a failed check; the console when
    /// null. The other interactive prompts still read the console directly.
    /// </param>
    internal static int Run(string[] args, string? basePath, UpdateSecretVerifier verifier, TextReader? input = null)
    {
        basePath ??= AppContext.BaseDirectory;

        if (CliCommands.WantsHelp(args, arg => FreeFormValueOptions.Contains(Aliases.Resolve(arg))))
        {
            Console.WriteLine(UsageText);
            return 0;
        }

        var parsed = ParseArgs(args);
        if (parsed is null || !TryResolveProxyPassword(parsed) || !TryResolveConnectionSecrets(parsed))
        {
            return 1;
        }

        // Focused operation: just persist the data directory and exit. Used by the installer's second
        // custom action — the value can't be appended to the main write command (MSI 255-char CA limit).
        if (parsed.SetDataDir is not null)
        {
            if (DataPaths.DataDirectoryProblem(parsed.SetDataDir) is { } dataDirectoryProblem)
            {
                Console.Error.WriteLine($"Error: --set-data-dir: {dataDirectoryProblem} Nothing was written.");
                return 1;
            }

            SecretWriter.SetDataDirectory(basePath, parsed.SetDataDir);
            Console.WriteLine($"Data directory set to {parsed.SetDataDir}");
            return 0;
        }

        // Installer-only path: surgically merge optional fields into an already-written config, then exit.
        // A --url or --java-path given here is written too, so it is verified first, as on a full write.
        if (parsed.Merge)
        {
            // A merge that verifies may fail, and a failure is recorded in the event log - so make sure the
            // source exists first, as RunSilent does (best effort: only possible when elevated). A merge with
            // nothing to verify, i.e. every one the installer runs, skips it.
            if (VerifiedOptionNames(parsed.Url, parsed.JavaPath).Length > 0 || ChangesRoute(parsed))
            {
                EventLogSourceInstaller.Ensure(EventLogSource, EventLogName);
            }

            if (!VerifyBeforeWrite(basePath, parsed, verifier, parsed.Url, parsed.JavaPath)
                || !VerifyRouteBeforeWrite(basePath, parsed, verifier)
                || !CheckCombinationsBeforeWrite(basePath, parsed, verifier))
            {
                return 1;
            }

            try
            {
                SecretWriter.MergeConfig(basePath, OptionalFields(parsed) with
                {
                    Url = NullIfBlank(parsed.Url),
                    AgentName = NullIfBlank(parsed.AgentName),
                    JavaPath = parsed.JavaPath
                });
            }
            catch (InvalidOperationException ex)
            {
                // Protecting a merged proxy password can fail (no secret mode in the file, a TPM or vault error).
                // The message names the setting and the reason, never the value.
                Console.Error.WriteLine($"Error: {ex.Message}");
                verifier.Record(ex.Message);
                return 1;
            }

            Console.WriteLine("Optional configuration merged into appsettings.json.");
            return 0;
        }

        // Installer-only path: reconcile the config to the current schema on MSI upgrade, then decide
        // whether the secret must be (re)written. Runs as SYSTEM; never resolves/decrypts the secret. Nothing
        // is verified while the existing config is kept: no new value is written then.
        if (parsed.Upgrade)
        {
            return RunUpgrade(basePath, parsed, verifier);
        }

        return parsed.Silent
            ? RunSilent(basePath, parsed, verifier)
            : RunInteractive(basePath, parsed, verifier, input ?? Console.In);
    }

    private static string? NullIfBlank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;

    /// <summary>The <c>--proxy-bypass</c> value that empties <c>Connection:ProxyBypass</c>.</summary>
    internal const string ClearProxyBypass = "none";

    /// <summary>
    /// <c>--proxy-bypass</c>: blank leaves the stored list as it is (the installer passes its property even when
    /// empty), <see cref="ClearProxyBypass"/> (any case) empties it, anything else replaces it. A host literally
    /// named <c>none</c> cannot be bypassed alone; it never resolves as a bare name behind a proxy anyway.
    /// </summary>
    internal static string? ParseProxyBypassOption(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null
        : value.Trim().Equals(ClearProxyBypass, StringComparison.OrdinalIgnoreCase) ? ""
        : value;

    // ─── Verification ────────────────────────────────────────────────────────

    /// <summary>
    /// The non-interactive verification gate: true when the write may go ahead. Checks only what is being
    /// written - a blank URL or Java path is not - and with --skip-verification-steps says what went unchecked
    /// instead. Every failure is printed (option, reason and value; see <see cref="UpdateSecretVerifier"/>)
    /// and also recorded through the verifier, because an EXE custom action's stderr never reaches the MSI log.
    /// </summary>
    private static bool VerifyBeforeWrite(string basePath, ParseState args, UpdateSecretVerifier verifier, string? url, string? javaPath)
    {
        var options = VerifiedOptionNames(url, javaPath);
        if (options.Length == 0)
        {
            return true;
        }

        // --skip-verification-steps drops the reachability and java.exe checks, which depend on this machine
        // and this moment. The URL's format does not, so it is still enforced: skipping it would write a URL
        // the service refuses at start, or credentials in clear text.
        // --defer-reachability drops the TCP check alone: the URL is checked through the proxy by the merge
        // that writes it (VerifyRouteBeforeWrite), and the Java path is checked here as usual.
        var skipReachability = args.SkipVerification || args.DeferReachability;
        var failures = verifier.Verify(url, javaPath, skipReachability, args.SkipVerification,
            skipReachability || string.IsNullOrWhiteSpace(url) ? null : ReachabilityRoute(basePath, args));
        foreach (var failure in failures)
        {
            Console.Error.WriteLine($"Error: {failure.Message}");
            verifier.Record(failure);
        }

        if (failures.Count > 0)
        {
            Console.Error.WriteLine("Error: verification failed; nothing was written.");
            return false;
        }

        Console.WriteLine(args.SkipVerification ? SkippedMessage(options)
            : args.DeferReachability && !string.IsNullOrWhiteSpace(url) ? DeferredMessage(options)
            : $"Verified {options}.");
        return true;
    }

    // A merge that writes the proxy or its bypass list changes the route to the controller.
    private static bool ChangesRoute(ParseState args) => args.Proxy is not null || args.ProxyBypass is not null;

    /// <summary>
    /// A merge that changes the route to the controller (--proxy / --proxy-bypass) and writes no --url checks
    /// the STORED Connection:Url through the new route: the URL is not new, but whether it can be reached is.
    /// This is where a fresh install's reachability check happens when it has a proxy (#112): WriteConfig
    /// writes the URL before WriteNetwork1 writes the proxy, so it passes --defer-reachability and this merge
    /// does the check. A --url on the same merge was already checked through the new route by
    /// <see cref="VerifyBeforeWrite"/>. Nothing stored, a stored URL that does not parse (the service's
    /// startup validation reports that), or --skip-verification-steps: nothing to check here.
    /// </summary>
    private static bool VerifyRouteBeforeWrite(string basePath, ParseState args, UpdateSecretVerifier verifier)
    {
        if (!ChangesRoute(args) || args.SkipVerification || !string.IsNullOrWhiteSpace(args.Url))
        {
            return true;
        }

        var stored = InstalledConfig.TryReadJenkinsSection(basePath, _ => { })?[ConfigKeys.Connection.UrlPath];
        if (string.IsNullOrWhiteSpace(stored) || ControllerUrl.Check(stored) != ControllerUrl.Problem.None)
        {
            return true;
        }

        if (verifier.VerifyUrl(stored, route: ReachabilityRoute(basePath, args)) is not { } failure)
        {
            Console.WriteLine("Verified Connection:Url through the proxy route being written.");
            return true;
        }

        Console.Error.WriteLine($"Error: {failure.Message}");
        verifier.Record(failure);
        Console.Error.WriteLine("Error: Connection:Url is not reachable through the proxy route being written; nothing was written.");
        return false;
    }

    private static string DeferredMessage(string options) =>
        $"Verified {options}; the reachability check is deferred to the merge that writes the proxy ({DeferReachabilityOption}).";

    /// <summary>
    /// The proxy the service's download will use once this write is in place - the proxy and bypass list being
    /// written, else the ones already stored - so the reachability check probes what the service will probe
    /// (#112). A proxy value that does not parse is not this check's to report (the proxy check and the
    /// service's startup validation do): the probe then goes direct.
    /// </summary>
    private static System.Net.IWebProxy? ReachabilityRoute(string basePath, ParseState args)
    {
        var existing = InstalledConfig.TryReadJenkinsSection(basePath, _ => { });
        var proxy = args.Proxy ?? existing?[ConfigKeys.Connection.ProxyPath];
        var bypass = args.ProxyBypass ?? existing?[ConfigKeys.Connection.ProxyBypassPath];
        try
        {
            return ProxyResolver.ForReachability(proxy, bypass);
        }
        catch (Exception ex) when (ex is InvalidOperationException or UriFormatException or ArgumentException)
        {
            return null;
        }
    }

    private static string SkippedMessage(string options) =>
        "Verification skipped (--skip-verification-steps): the reachability and java.exe checks were not run for "
        + $"{options}; the URL's format is still enforced.";

    // "--url and --java-path", or whichever of them is being written; empty when neither is.
    private static string VerifiedOptionNames(string? url, string? javaPath) =>
        string.Join(" and ", new[]
        {
            string.IsNullOrWhiteSpace(url) ? null : "--url",
            string.IsNullOrWhiteSpace(javaPath) ? null : "--java-path"
        }.OfType<string>());

    // The optional fields as one value, for --merge AND the full write. Built in one place so an option
    // cannot be honoured by one path and parsed-then-dropped by the other, which is what --mitigations did.
    private static ConfigMergeFields OptionalFields(ParseState s) => new()
    {
        Method = s.Method,
        DpapiScope = s.DpapiScope,
        ViaFile = s.ViaFile,
        CustomArguments = s.CustomArgs,
        SanitizeEnvironment = s.SanitizeEnv,
        AllowedEnvironmentVariables = s.AllowedEnv,
        ProcessMitigations = s.Mitigations,
        DebugMode = s.DebugMode,
        CompactLog = s.CompactLog,
        RetainedLogs = s.RetainedLogs,
        MaxRetries = s.MaxRetries,
        Proxy = s.Proxy,
        ProxyBypass = s.ProxyBypass,
        ProxyUsername = s.ProxyUsername,
        ProxyPassword = s.ProxyPassword,
        UseWindowsTrustStore = s.UseWindowsTrustStore,
        UseConnectionProxy = s.UseConnectionProxy,
        PassProxyCredentials = s.PassProxyCredentials,
        MaxHeap = s.MaxHeap,
        ExitOnOutOfMemory = s.ExitOnOutOfMemory,
        HeapDumpOnOutOfMemory = s.HeapDumpOnOutOfMemory,
        Encoding = s.Encoding,
        StopTimeoutSeconds = s.StopTimeout,
        DelayedAutoStart = s.DelayedAutoStart,
        Dependencies = s.Dependencies,
        InternalDir = s.InternalDir,
        FailIfWorkDirIsMissing = s.FailIfWorkDirIsMissing,
        NoReconnectAfter = s.NoReconnectAfter,
        JarCacheDirectory = s.JarCacheDirectory,
        TempDirectory = s.TempDirectory,
        HomeDirectory = s.HomeDirectory,
        Tunnel = s.Tunnel,
        CaCertificate = s.CaCertificate,
        Direct = s.Direct,
        InstanceIdentity = s.InstanceIdentity,
        JnlpUrl = s.JnlpUrl,
        WebSocketHeaders = s.WebSocketHeaders,
        HttpUsername = s.HttpUsername,
        HttpPassword = s.HttpPassword,
        RemotingLogFile = s.RemotingLogFile,
        LoggingConfig = s.LoggingConfig,
        PriorityClass = s.PriorityClass,
        JobMemoryLimitMb = s.JobMemoryLimitMb,
        CpuRatePercent = s.CpuRatePercent,
        SocketTimeoutMs = s.SocketTimeoutMs,
        FailOnSocketTimeout = s.FailOnSocketTimeout,
        DisableNioChannelHub = s.DisableNioChannelHub
    };

    // ─── Argument parsing ────────────────────────────────────────────────────

    internal static ParseState? ParseArgs(string[] args)
    {
        var state = new ParseState();
        for (int i = 1; i < args.Length; i++)
        {
            // An empty argument where an option is expected is neither an option nor a misplaced value: it is
            // what a quoted, unset MSI property expands to when it stands on its own. The installer passes
            // "[JasSkipVerificationArg]", which is "--svs" when JENKINS_SKIP_VERIFICATION=1 and "" otherwise -
            // the 255-character custom-action limit leaves no room for a second, flag-less copy of WriteConfig.
            // An empty VALUE never reaches this line: the option before it has already consumed it.
            if (args[i].Length == 0)
            {
                continue;
            }

            // Resolved here, at an option position only: a value that happens to read "--m" is
            // consumed by Next() and never reaches this line. Resolved into a local, never written back:
            // the array belongs to the caller.
            var option = Aliases.Resolve(args[i]);
            if (!TryApplyValueArg(option, args, ref i, state) && !TryApplyFlagArg(option, state))
            {
                // The token is not echoed: an unrecognised argument is as likely to be a misplaced value
                // (a secret passed without its option) as a misspelled option.
                Console.Error.WriteLine($"Error: argument {i} is not a recognised option.");
                Console.Error.WriteLine(UsageText);
                return null;
            }
        }

        // A rejected value is fatal, not something to shrug off and carry on from. These run as MSI
        // deferred custom actions whose Return is the default "check", so exiting 0 after ignoring a
        // mistyped option installs a configuration the operator did not ask for and reports success -
        // the one outcome worse than a failed install, because nothing prompts anyone to look.
        return state.Failed ? null : state;
    }

    private static bool TryApplyValueArg(string option, string[] args, ref int i, ParseState state)
    {
        // The resolved name is passed in, read ONCE before Next() advances i: it is what the error message
        // must report, and re-reading it per message is how "--debug" ends up reporting itself as "--method".
        if (!ValueHandlers.TryGetValue(option, out var apply))
        {
            return false;
        }

        apply(state, option, Next(option, args, ref i, state));
        return true;
    }

    private static bool TryApplyFlagArg(string arg, ParseState state)
    {
        if (!FlagHandlers.TryGetValue(arg, out var apply))
        {
            return false;
        }

        apply(state);
        return true;
    }

    // ─── Silent mode ─────────────────────────────────────────────────────────

    private static int RunSilent(string basePath, ParseState args, UpdateSecretVerifier verifier, bool alreadyVerified = false)
    {
        // Installer-only path: runs elevated (SYSTEM) during install, so pre-create the event source
        // here while we have the privilege. The low-privilege service account cannot do this later. It is
        // also where a verification failure below is recorded, so it has to exist first.
        EventLogSourceInstaller.Ensure(EventLogSource, EventLogName);

        // Before the secret is resolved: --secret-file deletes its file once read, and a run that is about to
        // fail on a mistyped URL must not consume it. A blank URL is not checked here; it is reported as
        // missing below, after the secret, exactly as before.
        if ((!alreadyVerified && !VerifyBeforeWrite(basePath, args, verifier, args.Url, args.JavaPath))
            || !CheckCombinationsBeforeWrite(basePath, args, verifier))
        {
            return 1;
        }

        var secret = ResolveSecretInput(args.SecretArg, args.SecretFile, args.SecretEnv);

        if (string.IsNullOrWhiteSpace(secret))
        {
            Console.Error.WriteLine("Error: --secret, --secret-file, or --secret-env is required in --silent mode.");
            return 1;
        }

        if (string.IsNullOrWhiteSpace(args.Url))
        {
            Console.Error.WriteLine("Error: --url is required in --silent mode.");
            return 1;
        }

        if (args.Mode is null)
        {
            Console.Error.WriteLine("Error: --mode is required in --silent mode.");
            return 1;
        }

        if (args.Impersonate)
        {
            return RunSilentImpersonated(basePath, secret, args);
        }

        try
        {
            SecretWriter.WriteConfig(basePath, secret, args.Mode.Value, args.Url, args.AgentName, args.JavaPath,
                args.DpapiScope ?? DpapiScope.Machine, args.Thumbprint, args.ServiceAccount, OptionalFields(args));
        }
        catch (InvalidOperationException ex)
        {
            // A refused write (the config DACL for --service-account, a TPM or vault error): stderr is lost by an
            // EXE custom action, so the reason also goes to the event log. Names options, never values.
            Console.Error.WriteLine($"Error: {ex.Message}");
            verifier.Record(ex.Message);
            return 1;
        }

        return ReportConfigWritten(basePath, args.Mode.Value);
    }

    private static int RunSilentImpersonated(string basePath, string secret, ParseState args)
    {
        if (string.IsNullOrWhiteSpace(args.Username))
        {
            Console.Error.WriteLine("Error: --username is required with --impersonate in --silent mode.");
            return 1;
        }

        var password = Environment.GetEnvironmentVariable(ImpersonatePasswordEnv);
        if (string.IsNullOrWhiteSpace(password))
        {
            Console.Error.WriteLine($"Error: env var {ImpersonatePasswordEnv} must be set with --impersonate in --silent mode.");
            return 1;
        }

        try
        {
            ImpersonationRunner.Run(args.Username, password, () =>
                SecretWriter.WriteConfig(basePath, secret, args.Mode!.Value, args.Url!, args.AgentName, args.JavaPath,
                    args.DpapiScope ?? DpapiScope.Machine, args.Thumbprint, args.ServiceAccount, OptionalFields(args)));
        }
        catch (InvalidOperationException ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return 1;
        }

        return ReportConfigWritten(basePath, args.Mode!.Value);
    }

    // Shared success tail for the two non-interactive write paths.
    private static int ReportConfigWritten(string basePath, SecretMode mode)
    {
        var configPath = Path.Combine(basePath, ConfigFileName);
        Console.WriteLine($"Configuration written to {configPath} (mode: {mode})");
        WarnAboutMode(mode);
        return 0;
    }

    // Written, not refused: the mode is the operator's choice, but one that exposes the secret says so where they
    // chose it. The service repeats it at every start.
    private static void WarnAboutMode(SecretMode mode)
    {
        if (ServiceSettingsValidator.SecretModeWarning(mode) is { } warning)
        {
            Console.Error.WriteLine($"Warning: {warning}");
        }
    }

    // ─── Upgrade mode ────────────────────────────────────────────────────────

    // Distinguishes the three states RunUpgrade must react to: a present secret is preserved, no secret is
    // a safe repair-write, and an unreadable file is left alone (it may hold a secret we simply can't parse).
    private enum ConfigState { HasSecret, NoSecret, Unreadable }

    private static ConfigState InspectConfig(string basePath)
    {
        var configPath = Path.Combine(basePath, ConfigFileName);
        if (!File.Exists(configPath))
        {
            return ConfigState.NoSecret; // nothing to lose -> repair is safe
        }

        try
        {
            var config = new ConfigurationBuilder()
                .SetBasePath(basePath)
                .AddJsonFile(ConfigFileName, optional: true)
                .Build();
            var value = config.GetSection(ConfigSectionName)[ConfigKeys.Secret.ValuePath];
            return string.IsNullOrWhiteSpace(value) ? ConfigState.NoSecret : ConfigState.HasSecret;
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or IOException
                                       or InvalidOperationException or InvalidDataException)
        {
            // InvalidDataException: ConfigurationBuilder wraps a malformed JSON file's JsonException here.
            return ConfigState.Unreadable;
        }
    }

    private static int RunUpgrade(string basePath, ParseState args, UpdateSecretVerifier verifier)
    {
        // 0. Inspect first, and when the repair-write is coming, verify before anything touches the file:
        //    a failed verification promises "nothing was written", which normalizing first would break.
        //    Normalization preserves the secret and never changes this state, so inspecting early is equivalent.
        var state = InspectConfig(basePath);
        if (state == ConfigState.NoSecret)
        {
            // Pre-create the event source (SYSTEM, elevated): a verification failure is recorded there.
            EventLogSourceInstaller.Ensure(EventLogSource, EventLogName);
            if (!VerifyBeforeWrite(basePath, args, verifier, args.Url, args.JavaPath))
            {
                return 1;
            }
        }

        // 1. Reconcile appsettings.json to the current schema (add new keys, prune obsolete ones).
        //    Secret-agnostic — the secret's value, being an in-schema key, is preserved untouched.
        //    Best-effort: a normalize failure must not roll back the upgrade (the service still runs on
        //    whatever config is already on disk / its own defaults).
        try
        {
            var (added, removed) = SecretWriter.NormalizeConfig(basePath);
            foreach (var path in added)
            {
                Console.WriteLine($"Added missing setting: {path}");
            }
            foreach (var path in removed)
            {
                Console.WriteLine($"Removed obsolete setting: {path}");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                       or System.Text.Json.JsonException or InvalidOperationException)
        {
            Console.Error.WriteLine($"Warning: could not reconcile appsettings.json ({ex.Message}); continuing without changes.");
        }

        // 2. Decryption-free, identity-independent secret-presence check: only inspect the raw string.
        //    A present-but-undecryptable secret (User-DPAPI / TPM / Credential Manager under any identity)
        //    counts as present and is left alone. A broken/incorrect secret likewise keeps failing, as
        //    it did before the upgrade.
        switch (state)
        {
            case ConfigState.HasSecret:
                Console.WriteLine("Existing secret present — configuration preserved.");
                return 0;
            case ConfigState.Unreadable:
                // Do NOT repair-write over an unparseable file — it may hold a secret we cannot read.
                Console.Error.WriteLine("Warning: existing appsettings.json is unreadable — leaving it untouched. Re-run update-secret to repair.");
                return 0;
            default: // NoSecret (missing or parseable-empty): repair by writing from the supplied args.
                     // Fails when none were supplied, exactly as a fresh silent install with no secret fails.
                Console.WriteLine("No existing secret found — writing configuration from supplied arguments.");
                return RunSilent(basePath, args, verifier, alreadyVerified: true);
        }
    }

    // ─── Interactive mode ─────────────────────────────────────────────────────

    private static int RunInteractive(string basePath, ParseState args, UpdateSecretVerifier verifier, TextReader input)
    {
        // Before any prompt: a proxy-credential combination the service would refuse is not worth typing a secret for.
        if (!CheckCombinationsBeforeWrite(basePath, args, verifier))
        {
            return 1;
        }

        var configPath = Path.Combine(basePath, ConfigFileName);
        TryReadExistingConfig(basePath, configPath,
            out var existingServer, out var existingAgentName, out var existingJavaPath, out var existingMode);

        var server = InteractiveConfigPrompts.PromptServer(args.Url, existingServer);
        if (server is null)
        {
            return 1;
        }

        var selectedMode = InteractiveConfigPrompts.PromptMode(args.Mode, existingMode);
        var agentName = InteractiveConfigPrompts.PromptText("Agent name", args.AgentName, existingAgentName, "hostname");
        var javaPath = InteractiveConfigPrompts.PromptText("Java path", args.JavaPath, existingJavaPath, "JAVA_HOME");

        // After the prompts and before anything is written - and before the secret, which is therefore the last
        // prompt: a run cancelled here must not have consumed a --secret-file (deleted once read), nor have had
        // the operator type a secret for a write that is not going to happen.
        if (args.SkipVerification)
        {
            var skipped = VerifiedOptionNames(server, javaPath);
            if (skipped.Length > 0)
            {
                Console.WriteLine(SkippedMessage(skipped));
            }
        }

        var verified = InteractiveConfigPrompts.VerifyWithRetry(
            verifier, server, javaPath, input, Console.Out, Console.Error, args.SkipVerification,
            args.SkipVerification ? null : ReachabilityRoute(basePath, args));
        if (!verified.Proceed)
        {
            return 1;
        }

        (server, javaPath) = (verified.Url, verified.JavaPath);

        var secret = InteractiveConfigPrompts.PromptSecret(
            ResolveSecretInput(args.SecretArg, args.SecretFile, args.SecretEnv));
        if (secret is null)
        {
            return 1;
        }

        return WriteInteractiveConfig(basePath, secret, selectedMode, server, agentName, javaPath, args);
    }

    private static int WriteInteractiveConfig(string basePath,
        string secret, SecretMode selectedMode, string server,
        string? agentName, string? javaPath, ParseState args)
    {
        var configPath = Path.Combine(basePath, ConfigFileName);
        try
        {
            if (args.Impersonate)
            {
                var credentials = InteractiveConfigPrompts.PromptImpersonationCredentials(args.Username);
                if (credentials is null)
                {
                    return 1;
                }

                ImpersonationRunner.Run(credentials.Value.Username, credentials.Value.Password, () =>
                    SecretWriter.WriteConfig(basePath, secret, selectedMode, server, agentName, javaPath,
                        args.DpapiScope ?? DpapiScope.Machine, args.Thumbprint, args.ServiceAccount, OptionalFields(args)));
            }
            else
            {
                SecretWriter.WriteConfig(basePath, secret, selectedMode, server, agentName, javaPath,
                    args.DpapiScope ?? DpapiScope.Machine, args.Thumbprint, args.ServiceAccount, OptionalFields(args));
            }
        }
        catch (InvalidOperationException ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return 1;
        }

        Console.WriteLine();
        Console.WriteLine($"Configuration saved to {configPath}");
        Console.WriteLine($"  Mode: {selectedMode}");
        Console.WriteLine($"  URL:  {ControllerUrl.WithoutUserInfo(server)}");
        WarnAboutMode(selectedMode);
        return 0;
    }

    // ─── Shared helpers ───────────────────────────────────────────────────────

    // Reads existing appsettings.json so interactive prompts can offer defaults.
    // Falls back to empty strings / Dpapi on a missing or corrupt file.
    private static void TryReadExistingConfig(string basePath, string configPath,
        out string existingServer, out string existingAgentName, out string existingJavaPath,
        out SecretMode existingMode)
    {
        existingServer = "";
        existingAgentName = "";
        existingJavaPath = "";
        existingMode = SecretMode.Dpapi;

        if (!File.Exists(configPath))
        {
            return;
        }

        try
        {
            var config = new ConfigurationBuilder()
                .SetBasePath(basePath)
                .AddJsonFile(ConfigFileName, optional: true)
                .Build();
            var section = config.GetSection(ConfigSectionName);
            existingServer = section[ConfigKeys.Connection.UrlPath] ?? "";
            existingAgentName = section[ConfigKeys.Connection.AgentNamePath] ?? "";
            existingJavaPath = section[ConfigKeys.Agent.JavaPathPath] ?? "";
            if (Enum.TryParse<SecretMode>(section[ConfigKeys.Secret.ModePath], out var parsed))
            {
                existingMode = parsed;
            }
        }
        catch (System.Text.Json.JsonException)
        {
            // Corrupt JSON in config — use defaults
        }
        catch (IOException)
        {
            // File I/O error reading config — use defaults
        }
        catch (InvalidOperationException)
        {
            // Invalid config structure — use defaults
        }
    }

    private static string? ResolveSecretInput(string? secretArg, string? secretFile, string? secretEnv)
    {
        if (secretArg is not null)
        {
            return secretArg;
        }

        // None of the messages below names the file or the variable. The rule for invalid input is to say
        // which option failed and why, never to echo what was given - and here what was given is a pointer
        // to the secret. ex.Message is left out for the same reason: IO exceptions embed the path.
        if (secretFile is not null)
        {
            if (!File.Exists(secretFile))
            {
                Console.Error.WriteLine("Error: --secret-file: the file does not exist.");
                return null;
            }

            string secret;
            try
            {
                secret = File.ReadAllText(secretFile, System.Text.Encoding.UTF8).Trim();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"Error: --secret-file: the file could not be read ({ex.GetType().Name}).");
                return null;
            }

            try
            {
                File.Delete(secretFile);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Best-effort delete — the operation continues, but a plaintext secret is now left on disk,
                // so surface it: the caller should remove the file manually.
                Console.Error.WriteLine(
                    $"Warning: --secret-file: the file was read but could not be deleted ({ex.GetType().Name}). "
                    + "Delete it manually.");
            }

            return secret;
        }

        if (secretEnv is not null)
        {
            var secret = Environment.GetEnvironmentVariable(secretEnv);
            if (string.IsNullOrWhiteSpace(secret))
            {
                Console.Error.WriteLine("Error: --secret-env: the named environment variable is not set or empty.");
                return null;
            }

            return secret;
        }

        return null;
    }

    private static string? Next(string option, string[] args, ref int i, ParseState state)
    {
        if (++i < args.Length)
        {
            return args[i];
        }

        Console.Error.WriteLine($"Error: {option} requires a value.");
        state.Failed = true;
        return null;
    }

    /// <summary>
    /// Applies a value parser and records a rejected value on <paramref name="state"/>, which makes the
    /// command exit 1.
    /// <para>
    /// THE ONE STATEMENT OF THE UNSET RULE, which every value option obeys. <c>null</c> (option absent, or
    /// its value missing - already reported by <see cref="Next"/>) and empty are NOT errors: every
    /// <c>[PROPERTY]</c> in a custom-action command line is quoted so that an unset optional setting
    /// arrives as <c>""</c>, and rejecting that would fail an install that did nothing wrong. A non-empty
    /// value the parser rejects IS an error, and must not be silently dropped - these run as deferred
    /// custom actions with the default <c>Return="check"</c>, so exiting 0 after ignoring a typo installs a
    /// configuration nobody asked for and calls it success.
    /// </para>
    /// </summary>
    /// <param name="expected">
    /// What the option accepts, for parsers that do not print their own message (bool and int). Enum
    /// parsers pass <c>null</c> here because they already list their valid values.
    /// </param>
    private static T? ParseOrFail<T>(ParseState state, string option, string? raw,
        Func<string?, T?> parse, string? expected = null)
        where T : struct
    {
        var parsed = parse(raw);
        if (parsed is not null || string.IsNullOrWhiteSpace(raw))
        {
            return parsed;
        }

        if (expected is not null)
        {
            // The rejected value is not echoed: name the option and what it accepts, nothing more.
            Console.Error.WriteLine($"Error: {option} expects {expected}.");
        }

        state.Failed = true;
        return null;
    }

    /// <summary>
    /// Shared body of every enum-valued option. Null on anything not recognised, so a caller fails
    /// explicitly instead of silently defaulting to whatever the enum's zero value happens to be. Empty is
    /// "unset" and is silent, per <see cref="ParseOrFail"/>; the guard is repeated here because these
    /// parsers are also called directly, including by tests. Where the setting is genuinely required
    /// (<c>--mode</c>), the required-field check names it, which is the more useful message anyway.
    /// </summary>
    private static T? ParseEnumOption<T>(string? value, string option, string valid)
        where T : struct, Enum
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        // A bare number parses to any value of T; only named members are valid.
        if (Enum.TryParse<T>(value, ignoreCase: true, out var parsed) && Enum.IsDefined(parsed))
        {
            return parsed;
        }

        Console.Error.WriteLine($"Error: --{option}: unrecognised value. Valid: {valid}");
        return null;
    }

    internal static SecretMode? ParseMode(string? value) =>
        ParseEnumOption<SecretMode>(value, "mode",
            "Dpapi, Tpm, EnvironmentVariable, CredentialManager, Unprotected");

    internal static DpapiScope? ParseDpapiScope(string? value) =>
        ParseEnumOption<DpapiScope>(value, "dpapi-scope", "Machine, User");

    /// <summary>
    /// The three-digit mitigation mask. Empty is "unset" and silent, per <see cref="ParseOrFail"/>; a
    /// non-empty value that is not three 0/1 digits names the format rather than being ignored.
    /// </summary>
    internal static MitigationMask? ParseMitigations(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        if (MitigationMask.TryParse(value, out var mask))
        {
            return mask;
        }

        // Level names from the previous build (Full / AllowNetworkImages / Off) are deliberately NOT accepted
        // here: they are migrated when found in a stored config, but a new command line states digits.
        Console.Error.WriteLine(
            "Error: --mitigations: expected three characters, each 0 or 1. Valid: digits in the order "
            + "no-remote, no-low-label, prefer-System32, e.g. 111, 011 or 101.");
        return null;
    }

    /// <summary>
    /// A string-valued agent setting (<c>--max-heap</c>, <c>--encoding</c>, <c>--internal-dir</c>, <c>--tunnel</c>, ...).
    /// Empty is "unset" (null, not applied),
    /// per <see cref="ParseOrFail"/>; the keyword <c>default</c> (any case) writes an empty value, i.e. the JVM
    /// default, which is the only way to clear the setting from the command line; anything else must pass
    /// <paramref name="isValid"/> - the same rule the service applies at start - or it is a hard error that
    /// names the option and what it accepts, never the value.
    /// </summary>
    internal static string? ParseJvmSetting(ParseState state, string option, string? raw,
        Func<string?, bool> isValid, string expected)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var value = raw.Trim();
        if (value.Equals(AgentJvmOptions.DefaultKeyword, StringComparison.OrdinalIgnoreCase))
        {
            return "";
        }

        if (isValid(value))
        {
            return value;
        }

        Console.Error.WriteLine($"Error: {option} expects {expected}.");
        state.Failed = true;
        return null;
    }

    /// <summary>
    /// <c>--jar-cache</c>, <c>--temp-dir</c>, <c>--home-dir</c>: <see cref="ParseJvmSetting"/> after the installer's
    /// path clean-up (a stray quote or trailing separator from a folder property), checked by
    /// <see cref="AgentDirectories.IsValid"/>.
    /// </summary>
    private static string? ParseFolderSetting(ParseState state, string option, string? raw) =>
        ParseJvmSetting(state, option, raw is null ? null : SanitizePathArgument(raw) ?? "", AgentDirectories.IsValid, FolderExpected);

    /// <summary>
    /// <c>--ca-certificate</c>, <c>--remoting-log</c>, <c>--logging-config</c>: a file, with the same path rules as
    /// <see cref="ParseFolderSetting"/> (relative = under the data directory).
    /// </summary>
    private static string? ParseFileSetting(ParseState state, string option, string? raw) =>
        ParseJvmSetting(state, option, raw is null ? null : SanitizePathArgument(raw) ?? "", AgentDirectories.IsValid, FileExpected);

    internal static AgentPriority? ParsePriority(string? value) =>
        ParseEnumOption<AgentPriority>(value, "priority-class", "Normal, BelowNormal, Idle");

    internal static ConnectionMethod? ParseMethod(string? value) =>
        ParseEnumOption<ConnectionMethod>(value, "method", "Auto, WebSocket, Https");

    // Maps checkbox-style values to bool. An empty string (unchecked MSI checkbox) is false.
    // Unrecognised values return null so the caller leaves the field unchanged.
    internal static bool? ParseBool(string? value) =>
        value?.Trim().ToLowerInvariant() switch
        {
            "1" or "true" or "yes" or "on" => true,
            "0" or "false" or "no" or "off" or "" => false,
            null => null,
            _ => null
        };

    internal static int? ParseInt(string? value) =>
        int.TryParse(value, out var n) ? n : null;

    // Unlike Service:StopTimeoutSeconds read at service start (clamped with a warning, so a bad value cannot
    // stop the service starting), an out-of-range value here is refused: it is being written, not read.
    internal static int? ParseMemoryLimit(string? value) =>
        ParseInt(value) is { } n && AgentJobLimits.IsValidMemoryLimit(n) ? n : null;

    internal static int? ParseCpuRate(string? value) =>
        ParseInt(value) is { } n && AgentJobLimits.IsValidCpuRate(n) ? n : null;

    internal static int? ParseSocketTimeout(string? value) =>
        ParseInt(value) is { } n && AgentRemotingProperties.IsValidSocketTimeout(n) ? n : null;

    internal static int? ParseStopTimeout(string? value) =>
        ParseInt(value) is { } n and >= 0 and <= ServiceLifecycle.MaxStopTimeoutSeconds ? n : null;

    /// <summary>
    /// <c>--dependencies</c>: empty is "unset" (an untouched installer field), <c>none</c> clears the list, and
    /// anything else is normalised to the stored <c>;</c>-joined form. A malformed entry fails the run without
    /// echoing it. Whether the named services exist is checked by <c>configure-recovery</c>, which applies them.
    /// </summary>
    internal static string? ParseDependenciesOrFail(ParseState state, string option, string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        if (string.Equals(raw.Trim(), "none", StringComparison.OrdinalIgnoreCase))
        {
            return "";
        }

        var names = ServiceLifecycle.TryParseDependencies(raw, out var error);
        if (names is null)
        {
            Console.Error.WriteLine($"Error: {option}: {error}.");
            state.Failed = true;
            return null;
        }

        if (names.Count == 0)
        {
            // Only separators (",,;"): not blank and not "none", so not a request to clear the list.
            Console.Error.WriteLine($"Error: {option}: no service name was given (use 'none' to clear the list).");
            state.Failed = true;
            return null;
        }

        return ServiceLifecycle.FormatDependencies(names);
    }

    /// <summary>
    /// A bool whose empty value means "unset" rather than false: for settings that default to true on a fresh
    /// install, where the quoted, unset MSI property must not switch them off.
    /// </summary>
    internal static bool? ParseOptionalBool(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : ParseBool(value);

    /// <summary>The keyword --proxy takes for "use the system proxy", since an empty value means "unset".</summary>
    internal const string SystemProxyKeyword = "system";

    /// <summary>
    /// <c>--proxy</c>: empty is unset (null); <c>system</c> writes the empty value (system proxy); <c>direct</c> /
    /// <c>none</c> are kept as written; anything else must parse as a proxy address without credentials. A
    /// rejected value is not echoed (it may carry <c>user:pass@</c>).
    /// </summary>
    internal static string? ParseProxyOption(ParseState state, string option, string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var trimmed = raw.Trim();
        if (trimmed.Equals(SystemProxyKeyword, StringComparison.OrdinalIgnoreCase))
        {
            return "";
        }

        if (ProxyResolver.ClassifyMode(trimmed) == ProxyMode.Direct)
        {
            return trimmed;
        }

        try
        {
            ProxyResolver.ParseAddress(trimmed);
            return trimmed;
        }
        catch (InvalidOperationException)
        {
            Console.Error.WriteLine(
                $"Error: {option}: expected host:port or a URL such as http://proxy.example.com:8080 (without "
                + $"credentials: use --proxy-username / --proxy-password), '{SystemProxyKeyword}' or 'direct'.");
            state.Failed = true;
            return null;
        }
    }

    /// <summary>
    /// Applies a rule that returns a message (or null when the value is fine) and records a failure on
    /// <paramref name="state"/>. The message names the setting and the rule, never the value.
    /// </summary>
    private static string? CheckedOrFail(ParseState state, string option, string? value, Func<string, string?> check)
    {
        if (value is null || check(value) is not { } problem)
        {
            return value;
        }

        Console.Error.WriteLine($"Error: {option}: {problem}");
        state.Failed = true;
        return null;
    }

    /// <summary>
    /// Resolves the proxy password from <c>--proxy-password</c> or <c>--proxy-password-env</c> into
    /// <see cref="ParseState.ProxyPassword"/>. False (already reported) on a conflict, an empty variable or a
    /// password the rules refuse. Neither the value nor the variable's name is printed.
    /// </summary>
    internal static bool TryResolveProxyPassword(ParseState state)
    {
        if (state.ProxyPasswordArg is not null && state.ProxyPasswordEnv is not null)
        {
            Console.Error.WriteLine("Error: --proxy-password and --proxy-password-env are mutually exclusive.");
            return false;
        }

        if (state.ProxyPasswordEnv is not null)
        {
            var fromEnv = Environment.GetEnvironmentVariable(state.ProxyPasswordEnv);
            if (string.IsNullOrEmpty(fromEnv))
            {
                Console.Error.WriteLine("Error: --proxy-password-env: the named environment variable is not set or empty.");
                return false;
            }

            if (ProxyCredentialRules.CheckPassword(fromEnv) is { } problem)
            {
                Console.Error.WriteLine($"Error: --proxy-password-env: {problem}");
                return false;
            }

            state.ProxyPassword = fromEnv;
            return true;
        }

        state.ProxyPassword = state.ProxyPasswordArg;
        return true;
    }

    /// <summary>
    /// Resolves <c>Connection:WebSocketHeaders</c> (#120) and <c>Connection:HttpPassword</c> (#127) into plaintext on
    /// <paramref name="state"/>, checked as the service will check them. False (already reported) on a conflict,
    /// an unreadable source or a value the rules refuse. Neither a value nor a variable's name is printed.
    /// <c>--websocket-headers-file none</c> clears the headers; <c>--basic-auth-user default</c> clears the user
    /// and, unless a new one is supplied, the password with it.
    /// </summary>
    internal static bool TryResolveConnectionSecrets(ParseState state)
    {
        if (state.WebSocketHeadersFile is not null && state.WebSocketHeadersEnv is not null)
        {
            Console.Error.WriteLine("Error: --websocket-headers-file and --websocket-headers-env are mutually exclusive.");
            return false;
        }

        string? headers = null;
        if (state.WebSocketHeadersFile is { } file)
        {
            if (file.Equals(NoneKeyword, StringComparison.OrdinalIgnoreCase))
            {
                headers = "";
            }
            else
            {
                try
                {
                    headers = File.ReadAllText(file);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException
                                               or NotSupportedException)
                {
                    Console.Error.WriteLine($"Error: --websocket-headers-file: the file could not be read ({ex.GetType().Name}).");
                    return false;
                }
            }
        }
        else if (state.WebSocketHeadersEnv is { } headersVariable)
        {
            headers = Environment.GetEnvironmentVariable(headersVariable);
            if (string.IsNullOrWhiteSpace(headers))
            {
                Console.Error.WriteLine("Error: --websocket-headers-env: the named environment variable is not set or empty.");
                return false;
            }
        }

        if (!string.IsNullOrEmpty(headers))
        {
            if (AgentConnectionOptions.ParseWebSocketHeaders(headers, out var problem) is null)
            {
                Console.Error.WriteLine($"Error: {problem}");
                return false;
            }

            // Stored one header per line, whatever line endings the source had.
            headers = headers.ReplaceLineEndings("\n").Trim();
        }

        state.WebSocketHeaders = headers;

        if (state.HttpPasswordArg is not null && state.HttpPasswordEnv is not null)
        {
            Console.Error.WriteLine("Error: --basic-auth-password and --basic-auth-password-env are mutually exclusive.");
            return false;
        }

        var password = state.HttpPasswordArg;
        if (state.HttpPasswordEnv is { } passwordVariable)
        {
            password = Environment.GetEnvironmentVariable(passwordVariable);
            if (string.IsNullOrEmpty(password))
            {
                Console.Error.WriteLine("Error: --basic-auth-password-env: the named environment variable is not set or empty.");
                return false;
            }
        }

        if (password is not null && AgentConnectionOptions.CheckHttpPassword(password) is { } passwordProblem)
        {
            Console.Error.WriteLine($"Error: {(state.HttpPasswordEnv is null ? "--basic-auth-password" : "--basic-auth-password-env")}: {passwordProblem}");
            return false;
        }

        state.HttpPassword = password ?? (state.HttpUsername is "" ? "" : null);
        return true;
    }

    // --websocket-headers-file's keyword for "clear the headers" (a file named none would need .\none).
    private const string NoneKeyword = "none";

    // The cross-field rules a write can break, checked against the config as it will be after the write.
    private static bool CheckCombinationsBeforeWrite(string basePath, ParseState args, UpdateSecretVerifier verifier) =>
        CheckProxyBeforeWrite(basePath, args, verifier) && CheckTunnelBeforeWrite(basePath, args, verifier)
        && CheckConnectionBeforeWrite(basePath, args, verifier);

    /// <summary>
    /// <see cref="AgentConnectionOptions.Conflict"/> against the connection the config will hold after this write
    /// (each supplied value, else the file's), so a combination remoting refuses fails here, before anything is
    /// written, rather than at service start. Runs only when one of the settings it judges is being written.
    /// </summary>
    private static bool CheckConnectionBeforeWrite(string basePath, ParseState args, UpdateSecretVerifier verifier)
    {
        if (args.Method is null && args.Tunnel is null && args.CaCertificate is null && args.Direct is null
            && args.InstanceIdentity is null && args.JnlpUrl is null && args.WebSocketHeaders is null
            && args.HttpUsername is null && args.HttpPassword is null && args.UseWindowsTrustStore is null)
        {
            return true;
        }

        var existing = InstalledConfig.TryReadJenkinsSection(basePath, _ => { });
        string Value(string? supplied, string path) => supplied ?? existing?[path] ?? "";
        var connection = new ConnectionSettings
        {
            Method = args.Method
                     ?? (Enum.TryParse<ConnectionMethod>(existing?[ConfigKeys.Connection.MethodPath], ignoreCase: true, out var stored)
                         ? stored
                         : ConnectionMethod.Auto),
            Tunnel = Value(args.Tunnel, ConfigKeys.Connection.TunnelPath),
            CaCertificate = Value(args.CaCertificate, ConfigKeys.Connection.CaCertificatePath),
            Direct = Value(args.Direct, ConfigKeys.Connection.DirectPath),
            InstanceIdentity = Value(args.InstanceIdentity, ConfigKeys.Connection.InstanceIdentityPath),
            JnlpUrl = Value(args.JnlpUrl, ConfigKeys.Connection.JnlpUrlPath),
            // Presence only: the stored forms are protected, and Conflict judges presence alone.
            WebSocketHeaders = Value(args.WebSocketHeaders, ConfigKeys.Connection.WebSocketHeadersPath),
            HttpUsername = Value(args.HttpUsername, ConfigKeys.Connection.HttpUsernamePath),
            HttpPassword = Value(args.HttpPassword, ConfigKeys.Connection.HttpPasswordPath),
        };
        // The trust-store setting the file will hold: the supplied one, else the stored one, else the default the
        // write applies (on for a brand-new config, the POCO default when the file exists without the key).
        var useWindowsTrustStore = args.UseWindowsTrustStore
                                   ?? (bool.TryParse(existing?[ConfigKeys.Agent.UseWindowsTrustStorePath], out var storedTrust)
                                       ? storedTrust
                                       : existing is null
                                           ? SecretWriter.FreshInstallUseWindowsTrustStore
                                           : new AgentSettings().UseWindowsTrustStore);
        if ((AgentConnectionOptions.Conflict(connection)
             ?? ServiceSettingsValidator.CaCertificateTrustConflict(connection.CaCertificate, useWindowsTrustStore)) is not { } problem)
        {
            return true;
        }

        EventLogSourceInstaller.Ensure(EventLogSource, EventLogName);
        Console.Error.WriteLine($"Error: {problem} Nothing was written.");
        verifier.Record(problem);
        return false;
    }

    /// <summary>
    /// <see cref="AgentRemotingOptions.TunnelConflict"/> against the values the config will hold after this write
    /// (each supplied value, else the file's), so an install with <c>--method WebSocket</c> and a tunnel fails
    /// here, naming both settings, rather than at service start. Runs only when one of the two is being written.
    /// </summary>
    private static bool CheckTunnelBeforeWrite(string basePath, ParseState args, UpdateSecretVerifier verifier)
    {
        if (args.Tunnel is null && args.Method is null)
        {
            return true;
        }

        var existing = InstalledConfig.TryReadJenkinsSection(basePath, _ => { });
        var tunnel = args.Tunnel ?? existing?[ConfigKeys.Connection.TunnelPath];
        var method = args.Method
                     ?? (Enum.TryParse<ConnectionMethod>(existing?[ConfigKeys.Connection.MethodPath], ignoreCase: true, out var stored)
                         ? stored
                         : ConnectionMethod.Auto);
        if (AgentRemotingOptions.TunnelConflict(tunnel, method) is not { } problem)
        {
            return true;
        }

        EventLogSourceInstaller.Ensure(EventLogSource, EventLogName);
        Console.Error.WriteLine($"Error: {problem} Nothing was written.");
        verifier.Record(problem);
        return false;
    }

    /// <summary>
    /// The cross-field proxy-credential rule (<see cref="ProxyCredentialRules.CheckSettings"/>) against the
    /// values the config will hold after this write: each supplied value, else what the file already has. Runs
    /// only when a proxy setting is being written, so an unrelated run never fails on an existing config. A
    /// refusal is printed and recorded (event log), and nothing is written.
    /// </summary>
    private static bool CheckProxyBeforeWrite(string basePath, ParseState args, UpdateSecretVerifier verifier)
    {
        if (args.Proxy is null && args.ProxyUsername is null && args.ProxyPassword is null)
        {
            return true;
        }

        var existing = InstalledConfig.TryReadJenkinsSection(basePath, _ => { });
        var proxy = args.Proxy ?? existing?[ConfigKeys.Connection.ProxyPath];
        // Switching to the system proxy or 'direct' clears the stored credentials (SecretWriter), so judge the
        // config as it will be: only values supplied in this run survive such a switch.
        var cleared = args.Proxy is not null && ProxyCredentialRules.ProxyDiscardsCredentials(args.Proxy);
        var username = args.ProxyUsername ?? (cleared ? null : existing?[ConfigKeys.Connection.ProxyUsernamePath]);
        var hasPassword = args.ProxyPassword is not null
                          || (!cleared && !string.IsNullOrEmpty(existing?[ConfigKeys.Connection.ProxyPasswordPath]));

        if (ProxyCredentialRules.CheckSettings(proxy, username, hasPassword) is not { } problem)
        {
            return true;
        }

        EventLogSourceInstaller.Ensure(EventLogSource, EventLogName);
        Console.Error.WriteLine($"Error: {problem} Nothing was written.");
        verifier.Record(problem);
        return false;
    }

    // Recovers a filesystem path passed on an MSI custom-action command line. A WiX directory property such as
    // DATAFOLDER resolves with a trailing backslash (e.g. "D:\Jenkins\"); once wrapped in quotes on the command
    // line the closing \" is parsed by CommandLineToArgvW as an escaped quote, so the process actually receives
    // 'D:\Jenkins"'. Strip that stray trailing quote and normalise a trailing separator so the stored path is
    // clean (drive roots like "D:\" are preserved). Returns null when nothing meaningful remains.
    internal static string? SanitizePathArgument(string? value)
    {
        if (value is null)
        {
            return null;
        }

        var sanitized = value.Trim().TrimEnd('"').Trim();
        return sanitized.Length == 0 ? null : Path.TrimEndingDirectorySeparator(sanitized);
    }
}
