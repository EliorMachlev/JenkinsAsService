// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The <c>update-secret</c> command line (#166 D11): the option table, its aliases and usage text, the parser into
/// <see cref="ParseState"/>, and the one-time resolution of the inputs that name a secret (a variable or a file).
/// Nothing here writes the configuration; <see cref="UpdateSecretCommand"/> does, after
/// <see cref="UpdateSecretPreflight"/> has checked what it is about to write.
/// </summary>
internal static class UpdateSecretOptions
{
    // One row per option: the single place a name, its value parser and its target field are stated. The
    // aliases below are derived from these names, so an option cannot be parseable yet have no short form.
    // Raw is null when the value was missing (already reported by Next) and empty when the installer field
    // was untouched; ParseOrFail is the one statement of what each means.
    private delegate void ValueHandler(ParseState state, string option, string? raw);

    // mitigations is first, deliberately: allocation order decides who gets the shorter alias (see
    // CliAliases), and this puts --m on mitigations ahead of --mode and --method.
    private static readonly (string Name, ValueHandler Apply)[] ValueOptions =
    [
        (ExternalDllExeProtectionOption, (s, o, v) => s.Fields = s.Fields with { ExternalDllExeProtection = ParseOrFail(s, o, v, ParseExternalDllExeProtection) }),
        ("--secret", (s, _, v) => s.SecretArg = v),
        ("--secret-file", (s, _, v) => s.SecretFile = v),
        ("--secret-env", (s, _, v) => s.SecretEnv = v),
        ("--url", (s, _, v) => s.Url = v),
        ("--mode", (s, o, v) => s.Mode = ParseOrFail(s, o, v, ParseMode)),
        ("--dpapi-scope", (s, o, v) => s.Fields = s.Fields with { DpapiScope = ParseOrFail(s, o, v, ParseDpapiScope) }),
        ("--thumbprint", (s, o, v) => s.Thumbprint = ParseThumbprint(s, o, v)),
        ("--service-account", (s, _, v) => s.ServiceAccount = v),
        ("--set-data-dir", (s, _, v) => s.SetDataDir = SanitizePathArgument(v)),
        ("--agent-name", (s, _, v) => s.AgentName = v),
        ("--java-path", (s, _, v) => s.JavaPath = SanitizePathArgument(v)),
        ("--username", (s, _, v) => s.Username = v),
        ("--method", (s, o, v) => s.Fields = s.Fields with { Method = ParseOrFail(s, o, v, ParseMethod) }),
        ("--via-file", (s, o, v) => SetSwitch(s, o, v, nameof(ConfigMergeFields.ViaFile), ParseBool, (f, b) => f with { ViaFile = b })),
        ("--custom-args", (s, o, v) => s.Fields = s.Fields with { CustomArguments = CheckedOrFail(s, o, v, ServiceSettingsValidator.ArgumentLineProblem) }),
        ("--sanitize-env", (s, o, v) => SetSwitch(s, o, v, nameof(ConfigMergeFields.SanitizeEnvironment), ParseBool, (f, b) => f with { SanitizeEnvironment = b })),
        ("--allowed-env", (s, _, v) => s.Fields = s.Fields with { AllowedEnvironmentVariables = v }),
        ("--debug", (s, o, v) => SetSwitch(s, o, v, nameof(ConfigMergeFields.DebugMode), ParseBool, (f, b) => f with { DebugMode = b })),
        ("--compact-log", (s, o, v) => SetSwitch(s, o, v, nameof(ConfigMergeFields.CompactLog), ParseBool, (f, b) => f with { CompactLog = b })),
        ("--retained-logs", (s, o, v) => s.Fields = s.Fields with { RetainedLogs = ParseOrFail(s, o, v, ParseRetainedLogs, LoggingSettings.RetainedFormat) }),
        ("--max-retries", (s, o, v) => s.Fields = s.Fields with { MaxRetries = ParseOrFail(s, o, v, ParseMaxRetries, RecoverySettings.MaxRetriesFormat) }),
        // Appended, never inserted: allocation order decides aliases, so nothing above moves.
        ("--proxy", (s, o, v) => s.Fields = s.Fields with { Proxy = ParseProxyOption(s, o, v) }),
        ("--proxy-bypass", (s, _, v) => s.Fields = s.Fields with { ProxyBypass = ParseProxyBypassOption(v) }),
        ("--proxy-username", (s, o, v) => s.Fields = s.Fields with { ProxyUsername = CheckedOrFail(s, o, NullIfBlank(v), ProxyCredentialRules.CheckUsername) }),
        ("--proxy-password", (s, o, v) => s.ProxyPasswordArg = CheckedOrFail(s, o, NullIfBlank(v), ProxyCredentialRules.CheckPassword)),
        ("--proxy-password-env", (s, _, v) => s.ProxyPasswordEnv = NullIfBlank(v)),
        ("--trust-store", (s, o, v) => s.Fields = s.Fields with { TrustStoreType = ParseJvmSetting(s, o, v, TrustStoreSettings.IsValidType, TrustStoreExpected) }),
        ("--use-connection-proxy", (s, o, v) => SetSwitch(s, o, v, nameof(ConfigMergeFields.UseConnectionProxy), ParseOptionalBool, (f, b) => f with { UseConnectionProxy = b })),
        // A plain bool: off is its default everywhere, so an empty (unticked) value may mean false.
        ("--pass-proxy-credentials", (s, o, v) => SetSwitch(s, o, v, nameof(ConfigMergeFields.PassProxyCredentials), ParseBool, (f, b) => f with { PassProxyCredentials = b })),
        ("--max-heap", (s, o, v) => s.Fields = s.Fields with { MaxHeap = ParseJvmSetting(s, o, v, AgentJvmOptions.IsValidMaxHeap, MaxHeapExpected) }),
        ("--exit-on-oom", (s, o, v) => SetSwitch(s, o, v, nameof(ConfigMergeFields.ExitOnOutOfMemory), ParseBool, (f, b) => f with { ExitOnOutOfMemory = b })),
        ("--heap-dump-on-oom", (s, o, v) => SetSwitch(s, o, v, nameof(ConfigMergeFields.HeapDumpOnOutOfMemory), ParseBool, (f, b) => f with { HeapDumpOnOutOfMemory = b })),
        ("--encoding", (s, o, v) => s.Fields = s.Fields with { Encoding = ParseJvmSetting(s, o, v, AgentJvmOptions.IsValidEncoding, EncodingExpected) }),
        ("--stop-timeout", (s, o, v) => s.Fields = s.Fields with { StopTimeoutSeconds = ParseOrFail(s, o, v, ParseStopTimeout, ServiceLifecycle.StopTimeoutRange) }),
        ("--delayed-auto-start", (s, o, v) => SetSwitch(s, o, v, nameof(ConfigMergeFields.DelayedAutoStart), ParseBool, (f, b) => f with { DelayedAutoStart = b })),
        ("--dependencies", (s, o, v) => s.Fields = s.Fields with { Dependencies = ParseDependenciesOrFail(s, o, v) }),
        ("--internal-dir", (s, o, v) => s.Fields = s.Fields with { InternalDir = ParseJvmSetting(s, o, v, AgentRemotingOptions.IsValidInternalDir, InternalDirExpected) }),
        ("--fail-if-workdir-missing", (s, o, v) => SetSwitch(s, o, v, nameof(ConfigMergeFields.FailIfWorkDirIsMissing), ParseBool, (f, b) => f with { FailIfWorkDirIsMissing = b })),
        ("--no-reconnect-after", (s, o, v) => s.Fields = s.Fields with { NoReconnectAfter = ParseJvmSetting(s, o, v, AgentRemotingOptions.IsValidNoReconnectAfter, DurationExpected) }),
        ("--jar-cache", (s, o, v) => s.Fields = s.Fields with { JarCacheDirectory = ParsePathSetting(s, o, v, FolderExpected) }),
        ("--temp-dir", (s, o, v) => s.Fields = s.Fields with { TempDirectory = ParsePathSetting(s, o, v, FolderExpected) }),
        ("--home-dir", (s, o, v) => s.Fields = s.Fields with { HomeDirectory = ParsePathSetting(s, o, v, FolderExpected) }),
        ("--tunnel", (s, o, v) => s.Fields = s.Fields with { Tunnel = ParseJvmSetting(s, o, v, AgentRemotingOptions.IsValidTunnel, TunnelExpected) }),
        // Connection options (#114/#115/#120/#121/#127). The WebSocket headers are read from a file or a variable,
        // never from this command line; the HTTP Basic password, a secret, keeps its full name like the others.
        ("--ca-certificate", (s, o, v) => s.Fields = s.Fields with { CaCertificate = ParsePathSetting(s, o, v, FileExpected) }),
        ("--direct", (s, o, v) => s.Fields = s.Fields with { Direct = ParseJvmSetting(s, o, v, AgentConnectionOptions.IsValidDirect, DirectExpected) }),
        ("--instance-identity", (s, o, v) => s.Fields = s.Fields with { InstanceIdentity =
            ParseJvmSetting(s, o, v, AgentConnectionOptions.IsValidInstanceIdentity, InstanceIdentityExpected) }),
        ("--jnlp-url", (s, o, v) => s.Fields = s.Fields with { JnlpUrl = ParseJvmSetting(s, o, v, AgentConnectionOptions.IsValidJnlpUrl, JnlpUrlExpected) }),
        ("--websocket-headers-file", (s, _, v) => s.WebSocketHeadersFile = SanitizePathArgument(v)),
        ("--websocket-headers-env", (s, _, v) => s.WebSocketHeadersEnv = NullIfBlank(v)),
        ("--basic-auth-user", (s, o, v) => s.Fields = s.Fields with { HttpUsername =
            ParseJvmSetting(s, o, v, AgentConnectionOptions.IsValidHttpUsername, HttpUsernameExpected) }),
        ("--basic-auth-password", (s, _, v) => s.HttpPasswordArg = NullIfBlank(v)),
        ("--basic-auth-password-env", (s, _, v) => s.HttpPasswordEnv = NullIfBlank(v)),
        // Agent logging and resource controls (#125/#136), and the Remoting section (#119).
        ("--remoting-log", (s, o, v) => s.Fields = s.Fields with { RemotingLogFile = ParsePathSetting(s, o, v, FileExpected) }),
        ("--logging-config", (s, o, v) => s.Fields = s.Fields with { LoggingConfig = ParsePathSetting(s, o, v, FileExpected) }),
        ("--priority-class", (s, o, v) => s.Fields = s.Fields with { PriorityClass = ParseOrFail(s, o, v, ParsePriority) }),
        ("--job-memory-limit-mb", (s, o, v) => s.Fields = s.Fields with { JobMemoryLimitMb =
            ParseOrFail(s, o, v, ParseMemoryLimit, MemoryLimitExpected) }),
        ("--cpu-rate-percent", (s, o, v) => s.Fields = s.Fields with { CpuRatePercent =
            ParseOrFail(s, o, v, ParseCpuRate, CpuRateExpected) }),
        ("--socket-timeout-ms", (s, o, v) => s.Fields = s.Fields with { SocketTimeoutMs =
            ParseOrFail(s, o, v, ParseSocketTimeout, SocketTimeoutExpected) }),
        ("--fail-on-socket-timeout", (s, o, v) => SetSwitch(s, o, v, nameof(ConfigMergeFields.FailOnSocketTimeout), ParseBool, (f, b) => f with { FailOnSocketTimeout = b })),
        ("--disable-nio-hub", (s, o, v) => SetSwitch(s, o, v, nameof(ConfigMergeFields.DisableNioChannelHub), ParseBool, (f, b) => f with { DisableNioChannelHub = b })),
        // JarUpdate:Enabled and its schedule. Explicit aliases, so adding them moved no allocated one.
        ("--auto-update-jar", (s, o, v) => SetSwitch(s, o, v, nameof(ConfigMergeFields.AutoUpdateJar), ParseBool, (f, b) => f with { AutoUpdateJar = b })),
        ("--jar-check-interval", (s, o, v) => s.Fields = s.Fields with { JarCheckIntervalMinutes =
            ParseOrFail(s, o, v, ParseJarCheckInterval, JarCheckIntervalExpected) }),
        ("--jar-update-idle", (s, o, v) => s.Fields = s.Fields with { JarUpdateIdleMinutes =
            ParseOrFail(s, o, v, ParseJarUpdateIdle, JarUpdateIdleExpected) }),
        // Mode (#113). --mode is the secret protection, so this one says what it sets.
        ("--connection-mode", (s, o, v) => s.Fields = s.Fields with { ConnectionMode = ParseOrFail(s, o, v, ParseConnectionMode) }),
        // TrustStore:Path (#189), the KeyStore file of a file-based --trust-store type.
        ("--trust-store-path", (s, o, v) => s.Fields = s.Fields with { TrustStorePath = ParsePathSetting(s, o, v, FileExpected) }),
        // TrustStore:Password (#231), a secret: no short alias.
        ("--trust-store-password", (s, o, v) => s.TrustStorePasswordArg = CheckedOrFail(s, o, NullIfBlank(v), TrustStoreRules.CheckPassword)),
        ("--trust-store-password-env", (s, _, v) => s.TrustStorePasswordEnv = NullIfBlank(v)),
    ];

    internal static readonly (string Name, Action<ParseState> Apply)[] FlagOptions =
    [
        ("--silent", s => s.Silent = true),
        ("--impersonate", s => s.Impersonate = true),
        ("--merge", s => s.Merge = true),
        ("--upgrade", s => s.Upgrade = true),
        ("--skip-verification-steps", s => s.SkipVerification = true),
        ("--defer-reachability", s => s.DeferReachability = true),
        (GrantConfigOption, s => s.GrantConfig = true),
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
    internal const string ExternalDllExeProtectionOption = "--external-dll-exe-protection";

    private static readonly Dictionary<string, string> ExplicitAliases =
        new(StringComparer.Ordinal)
        {
            ["--skip-verification-steps"] = "--svs",
            [ExternalDllExeProtectionOption] = "--edep",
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
            ["--auto-update-jar"] = "--auj",
            ["--jar-check-interval"] = "--jci",
            ["--jar-update-idle"] = "--jui",
            ["--connection-mode"] = "--cm",
            // Initials, like the other chosen ones.
            ["--trust-store"] = "--ts",
            ["--trust-store-path"] = "--tsp",
        };

    // The installer's hand-off from WriteConfig to WriteNetwork1 (#112). Full name only: it is not an operator
    // option, and an allocated alias would take a prefix from the options an operator does type.
    internal const string DeferReachabilityOption = "--defer-reachability";

    // Installer-only, like --defer-reachability, so it gets no alias either: an alias would be allocated from the
    // free prefixes and the documented ones must not move.
    internal const string GrantConfigOption = "--grant-config";

    // The options whose value may legitimately read like a help flag: free-form text. For every other value
    // option a help token in the value position is not a value (a URL, a mode, a path is never "--help"), so
    // `--url --help` still prints usage instead of writing "--help" as the URL and reporting success.
    internal static readonly HashSet<string> FreeFormValueOptions =
        new(["--custom-args", "--secret", "--proxy-password", "--basic-auth-password", "--trust-store-password"],
            StringComparer.Ordinal);

    private static readonly Dictionary<string, ValueHandler> ValueHandlers =
        ValueOptions.ToDictionary(o => o.Name, o => o.Apply, StringComparer.Ordinal);

    /// <summary>
    /// Whether a help token in <paramref name="args"/> stands where an option's value goes. Usage is still printed
    /// (see <see cref="FreeFormValueOptions"/>), but in a silent run nothing was written, and an exit code of 0
    /// would tell the installer's custom action that the configuration was.
    /// </summary>
    internal static bool HelpTokenIsAValue(string[] args)
    {
        for (var i = 1; i < args.Length; i++)
        {
            if (args[i] is "--help" or "--h" or "-h" && ValueHandlers.ContainsKey(Aliases.Resolve(args[i - 1])))
            {
                return true;
            }
        }

        return false;
    }

    internal static readonly Dictionary<string, Action<ParseState>> FlagHandlers =
        FlagOptions.ToDictionary(o => o.Name, o => o.Apply, StringComparer.Ordinal);

    // The secret inputs keep their full names only. Three options sharing one prefix made the short forms
    // (--s / --se / --sec) easy to swap, and the one carrying a plaintext secret is the last place to guess.
    // The proxy, HTTP Basic and trust store passwords are secrets by the same reasoning.
    private static bool IsSecretOption(string name) =>
        name.StartsWith("--secret", StringComparison.Ordinal) || name.StartsWith("--proxy-password", StringComparison.Ordinal)
        || name.StartsWith("--basic-auth-password", StringComparison.Ordinal)
        || IsTrustStorePassword(name);

    // No alias, but its prefixes are not reserved: --t has always been --thumbprint, which refuses a value that is not
    // a thumbprint, and --tr / --tru belong to no option.
    private static bool IsTrustStorePassword(string name) =>
        name.StartsWith("--trust-store-password", StringComparison.Ordinal);

    // Long option -> short alias (--u for --url), allocated in table order. The --secret* options
    // are reserved but get no alias - see CliAliases.
    internal static readonly CliAliases Aliases = new(
        ValueOptions.Select(o => o.Name).Concat(FlagOptions.Select(o => o.Name)).Append("--help")
            .Where(name => !IsSecretOption(name) && name != DeferReachabilityOption && name != GrantConfigOption),
        ValueOptions.Select(o => o.Name).Where(name => IsSecretOption(name) && !IsTrustStorePassword(name)).Append(RetiredMitigationsAlias),
        ExplicitAliases);

    // --m was the alias of --mitigations, now --external-dll-exe-protection (--edep). Reserved, not reallocated: an
    // old script's "--m Off" then fails as an unknown option instead of being read as "--mode Off", and no other
    // option's allocated alias shifts.
    private const string RetiredMitigationsAlias = "--m";

    internal static readonly string UsageText = $"""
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
                                                  With --upgrade: the folder written when a missing config is rebuilt.
          --a, --agent-name <value>               Agent node label (default: hostname)
          --j, --java-path <value>                Folder containing java.exe, i.e. a JDK's bin folder (default:
                                                  JAVA_HOME at service start). Verified before it is written.
          --i, --impersonate                      Run Credential Manager write as a different user account.
                                                  With --merge: required to merge a password when the secret mode
                                                  is CredentialManager or Dpapi with User scope (not as SYSTEM).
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
                                                  Every <bool> below takes true, false or "default", which
                                                  clears the key so the release default applies.
          --cm, --connection-mode <value>         Mode - Inbound (this service runs agent.jar) or Ssh
                                                  (the controller starts the agent over SSH; the service only
                                                  monitors sshd and Java). Use with --merge to switch an install.
          --me, --method <value>                  Connection transport: Auto, WebSocket, Https
          --v, --via-file <bool>                  Pass secret to agent via file (true/false)
          --c, --custom-args <value>              Extra java.exe arguments
          --sa, --sanitize-env <bool>             Sanitize the agent child environment (true/false)
          --al, --allowed-env <value>             Extra env var names to pass through (semicolon/comma separated)
          --edep, --external-dll-exe-protection <list>
                                                  DLL/EXE-load protections applied to the service, and inherited by the
                                                  build: All (default), Off, or a comma-separated list of
                                                  BlockRemoteDlls (DLLs from network shares), BlockLowLabelDlls
                                                  (low-integrity DLLs), PreferSystem32Dlls. A build loading tools or
                                                  DLLs from a share needs BlockLowLabelDlls,PreferSystem32Dlls.
          --up, --upgrade                         Reconcile appsettings.json to the current schema on MSI upgrade:
                                                  add new settings at their defaults, prune settings the schema no longer
                                                  defines, and preserve existing values and the secret. If no secret is
                                                  present, falls back to a full write from --secret/--url/--mode.
          --de, --debug <bool>                    Logging:Level Debug when true, Information when false
          --co, --compact-log <bool>              Compact JSON log format (true/false)
          --r, --retained-logs <int>              Number of rolled log files to keep (at least 1)
          --ma, --max-retries <int>               Max auto-recovery attempts (0 = infinite)
          --max, --max-heap <size>                Jvm:MaxHeap - maximum JVM heap (-Xmx), e.g. 512m or 1g;
                                                  "default" clears it (JVM default).
          --e, --exit-on-oom <bool>               Jvm:OnOutOfMemory Exit - end the JVM on OutOfMemoryError so the
                                                  watchdog restarts it (true/false)
          --hd, --heap-dump-on-oom <bool>         Jvm:OnOutOfMemory HeapDump - heap dump into <data dir>\heapdumps
                                                  on OutOfMemoryError (true/false)
          --en, --encoding <charset>              Jvm:Encoding - JVM character encoding, e.g. windows-1252; Off for
                                                  the JVM's own default; "default" clears it (UTF-8).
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
                                                  (through Proxy:Url when one applies), and the controller
                                                  may be down for maintenance. The URL's format is still enforced.
          --defer-reachability                    Installer use: skip only the URL's TCP check, because a later --merge
                                                  that writes --proxy checks the stored URL through that proxy. Any
                                                  --merge writing --proxy or --proxy-bypass does that check.
          --grant-config                          Installer use: give appsettings.json (and a Tpm secret's key) to
                                                  --service-account alone and write nothing else. A repair that changes the
                                                  service account runs it.
          --px, --proxy <value>                   Proxy:Url: host:port or http://host:port (no credentials in it),
                                                  'system' (write empty: the system proxy) or 'direct'. Format-checked
                                                  before it is written; --svs does not skip that.
          --pb, --proxy-bypass <value>            Hosts that skip an explicit proxy (semicolon/comma separated, * wildcards);
                                                  'none' empties the list. An empty value leaves it unchanged.
          --pu, --proxy-username <value>          User name for an authenticated explicit proxy (printable ASCII, no ':')
          --proxy-password <value>                Proxy password (plaintext), stored protected with the --mode in force.
          --proxy-password-env <var>              Read the proxy password from the named environment variable (keeps it
                                                  off this command line). The proxy-password options have no short alias.
          --ts, --trust-store <type>              TrustStore:Type - the agent JVM's trust store: a KeyStore type
                                                  (Windows-ROOT-Auto, Windows-ROOT-LOCALMACHINE, Windows-ROOT, PKCS12,
                                                  JKS, ...), Off for the JDK's own cacerts; "default" clears it
                                                  (Windows-ROOT-Auto: the machine store when the agent's Java reads it,
                                                  else the service account's).
          --tsp, --trust-store-path <file>        TrustStore:Path - the KeyStore file of a file-based type (PKCS12,
                                                  JKS, ...); relative is under the data folder. "default" clears it.
          --trust-store-password <value>          TrustStore:Password (plaintext), stored protected like the secret: the
                                                  file's password, or a PKCS11 token's PIN. A protected PKCS12 file
                                                  needs it. Clearing the path, or a type without a password, clears it.
          --trust-store-password-env <var>        Read it from the named environment variable. No short alias.
          --ucp, --use-connection-proxy <bool>    Agent JVM gets proxy flags derived from Proxy:Url (true/false)
          --ppc, --pass-proxy-credentials <bool>  Also hand the proxy credentials to the agent JVM (default false). They
                                                  stay off the process table (java argument file) but become a JVM
                                                  system property: readable by code in the agent, shown on the
                                                  controller's node System Information page, and offered to any HTTP
                                                  auth challenge the agent receives. Never for a bypassed controller.
          --in, --internal-dir <name>             Folders:Internal - remoting's metadata folder in the work directory
                                                  (-internalDir): one name of letters, digits and . _ -; "default"
                                                  clears it (remoting's own "remoting").
          --f, --fail-if-workdir-missing <bool>   Remoting:FailIfWorkDirIsMissing - stop instead of starting the agent
                                                  in a fresh work\ when it is missing, e.g. an unmounted volume
          --n, --no-reconnect-after <duration>    Remoting:NoReconnectAfter - stop retrying after this long without a
                                                  connection, at least 1m, e.g. 10m or PT10M (fixed --method only;
                                                  Auto ignores it); "default" clears it (retry for ever).
          --ja, --jar-cache <folder>              Folders:JarCache - folder for the jars the controller sends
          --te, --temp-dir <folder>               Folders:Temp - temp folder for the agent JVM and its build
                                                  steps (TEMP/TMP), emptied at each service start when it is a
                                                  folder of its own inside the data directory
          --hom, --home-dir <folder>              Folders:Home - user.home of the agent JVM
                                                  The three folders: relative = under the data directory (e.g. temp),
                                                  or fully qualified; "default" clears it (the agent's default).
          --tu, --tunnel <host:port>              Inbound:Tunnel - route direct-TCP connections through HOST:PORT
                                                  (also HOST: or :PORT); not with --method WebSocket; "default"
                                                  clears it.
          --ca, --ca-certificate <file>           CaCertificate - one PEM or DER X.509 certificate the agent
                                                  trusts for the controller (-cert), besides the JVM trust store, and
                                                  that the agent.jar download trusts too. Under 64 KB; not with
                                                  --jnlp-url.
          --di, --direct <host:port>              Inbound:Direct - connect straight to the controller's TCP agent
                                                  port (-direct) instead of resolving it from --url, which then serves
                                                  the agent.jar download only. Needs --instance-identity; direct TCP,
                                                  so not with --method WebSocket or --tunnel.
          --ii, --instance-identity <base64>      Inbound:InstanceIdentity - the controller's RSA public key, as its
                                                  X-Instance-Identity header shows it; required with --direct.
          --jn, --jnlp-url <url>                  Inbound:JnlpUrl - legacy: read the connection from the agent's
                                                  .jnlp file (-jnlpUrl). Deprecated by remoting; prefer --url.
          --whf, --websocket-headers-file <file>  Inbound:WebSocketHeaders - extra headers on the WebSocket handshake
                                                  (-webSocketHeader), one NAME=VALUE per line, read from the file and
                                                  stored protected with the --mode in force; "none" clears them.
                                                  WebSocket only (--method Auto or WebSocket, no --direct/--jnlp-url).
          --whe, --websocket-headers-env <var>    The same, read from the named environment variable.
          --bau, --basic-auth-user <name>         HttpAuth:Username - HTTP Basic user for the controller
                                                  (-credentials, and the agent.jar download); "default" clears it and
                                                  the password. Direct TCP only: not with --method WebSocket.
          --basic-auth-password <value>           HttpAuth:Password (plaintext), stored protected like the secret.
          --basic-auth-password-env <var>         Read it from the named environment variable. No short alias.
          --re, --remoting-log <file>             Remoting:LogFile - remoting's own log (-agentLog); the previous
                                                  runs' files are kept per Logging:Retained. "default" clears it.
          --l, --logging-config <file>            Remoting:LoggingConfig - a java.util.logging properties file for the
                                                  agent (-loggingConfig). Without it, --debug true logs remoting at FINE.
          --pc, --priority-class <value>          Limits:Priority - {AgentJobLimits.PriorityNames}, for the agent and
                                                  every build process it starts.
          --jo, --job-memory-limit-mb <n>         Limits:MemoryMb - memory cap for the agent and all its build
                                                  processes together (0 = none, else 64 or more; at most 4095 in the
                                                  x86 build). An allocation over it fails, which can end a build or
                                                  the agent.
          --cp, --cpu-rate-percent <n>            Limits:CpuPercent - hard CPU cap for the same tree (0 = none, 1-100)
          --so, --socket-timeout-ms <n>           Remoting:SocketTimeout - the agent's socket read timeout (default
                                                  1800000, 30 minutes); written as a duration
          --fa, --fail-on-socket-timeout <bool>   Remoting:FailOnSocketTimeout - end the connection on that timeout
          --dis, --disable-nio-hub <bool>         Remoting:DisableNioChannelHub - one thread per channel instead of NIO
          --auj, --auto-update-jar <bool>         JarUpdate:Enabled - restart a running agent onto a new agent.jar
                                                  from the controller once no build has run for the idle time
          --jci, --jar-check-interval <n>         JarUpdate:CheckEvery - how often to check for one
                                                  ({AgentJarUpdate.CheckIntervalFormat}, default {AgentJarUpdate.DefaultCheckInterval.TotalMinutes})
          --jui, --jar-update-idle <n>            JarUpdate:IdleFor - minutes with no build process before
                                                  that restart ({AgentJarUpdate.IdleFormat}, default {AgentJarUpdate.DefaultIdle.TotalMinutes})
          --h, --help                            Show this help
        """;

    // What an option accepts, for the two parsers that do not name their own valid values. Each is used
    // by several options, and this text is what an operator sees on a typo.
    private const string TrueFalseOrDefault = "true, false or default";
    private const string WholeNumber = "a whole number";
    // The rest share the validator's words (the Format beside each predicate); "default" clears the setting.
    private const string OrDefault = ", or default";
    private const string MaxHeapExpected = AgentJvmOptions.MaxHeapFormat + OrDefault;
    private const string EncodingExpected = AgentJvmOptions.EncodingFormat + OrDefault;
    private const string InternalDirExpected = AgentRemotingOptions.InternalDirFormat + OrDefault;
    private const string DurationExpected = AgentRemotingOptions.NoReconnectAfterFormat + OrDefault;
    private const string FolderExpected = AgentDirectories.FolderFormat + OrDefault;
    private static string TrustStoreExpected => "one of " + TrustStoreSettings.TypeNames + OrDefault;
    private const string TunnelExpected = AgentRemotingOptions.TunnelFormat + OrDefault;
    private static string FileExpected => AgentDirectories.FileFormat("ca.pem") + OrDefault;
    private const string DirectExpected = AgentConnectionOptions.DirectFormat + OrDefault;
    private const string InstanceIdentityExpected = AgentConnectionOptions.InstanceIdentityFormat + OrDefault;
    private const string JnlpUrlExpected = AgentConnectionOptions.JnlpUrlFormat + OrDefault;
    private const string HttpUsernameExpected = AgentConnectionOptions.HttpUsernameFormat + OrDefault;
    private static readonly string MemoryLimitExpected =
        AgentJobLimits.MemoryLimitRange(AgentJobLimits.EffectiveMaxMemoryLimitMb);
    private const string CpuRateExpected = AgentJobLimits.CpuRateFormat;
    private static readonly string JarCheckIntervalExpected = AgentJarUpdate.CheckIntervalFormat;
    private static readonly string JarUpdateIdleExpected = AgentJarUpdate.IdleFormat;
    private const string SocketTimeoutExpected = AgentRemotingProperties.SocketTimeoutFormat;

    // Mutable accumulator used by ParseArgs; returned directly to avoid a 10-parameter constructor.
    // Internal so tests can assert what was parsed rather than how the argument array looks afterwards.
    internal sealed class ParseState
    {
        public string? SecretArg;
        public string? SecretFile;
        public string? SecretEnv;
        public string? Url;
        public SecretMode? Mode;
        public string? Thumbprint;
        public string? ServiceAccount;
        public string? SetDataDir;
        public string? AgentName;
        public string? JavaPath;
        public string? Username;

        /// <summary>
        /// The optional settings, parsed straight into what the writer takes, so a parsed setting cannot be
        /// dropped on the way (#166 D10). <c>Url</c>, <c>AgentName</c> and <c>JavaPath</c> stay unset here: each
        /// write path passes the three itself, because the interactive flow may re-ask them.
        /// </summary>
        public ConfigMergeFields Fields = new();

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

        /// <summary>--grant-config: re-grant the existing config (and its TPM key) to --service-account only.</summary>
        public bool GrantConfig;

        // The raw inputs of the protected settings. Each is checked and resolved ONCE, before any write path
        // runs, into its PLAINTEXT member of Fields (ProxyPassword, WebSocketHeaders, HttpPassword,
        // TrustStorePassword).
        public string? ProxyPasswordArg;
        public string? ProxyPasswordEnv;
        public string? WebSocketHeadersFile;
        public string? WebSocketHeadersEnv;
        public string? HttpPasswordArg;
        public string? HttpPasswordEnv;
        public string? TrustStorePasswordArg;
        public string? TrustStorePasswordEnv;

        /// <summary>
        /// Set when an option was supplied with a value that could not be used. Parsing continues so the
        /// operator sees every bad option at once rather than one per run, but the command then exits 1.
        /// </summary>
        public bool Failed;
    }

    internal static string? NullIfBlank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;

    /// <summary>The <c>--proxy-bypass</c> value that empties <c>Proxy:Bypass</c>.</summary>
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

    // ─── Argument parsing ────────────────────────────────────────────────────

    internal static ParseState? ParseArgs(string[] args)
    {
        var state = new ParseState();
        for (int i = 1; i < args.Length; i++)
        {
            // An empty argument where an option is expected is neither an option nor a misplaced value: it is
            // what a quoted, unset MSI property expands to when it stands on its own. The installer passes
            // "[JasSkipVerificationArg]", which is "--svs" when JENKINS_SKIP_VERIFICATION=true and "" otherwise -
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
                Console.Error.WriteLine(CliOptionParser.Unrecognised(i));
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

    private static string? Next(string option, string[] args, ref int i, ParseState state)
    {
        if (++i < args.Length)
        {
            return args[i];
        }

        Console.Error.WriteLine(CliOptionParser.MissingValue(option));
        state.Failed = true;
        return null;
    }

    /// <summary>
    /// An on/off option. Besides the values <paramref name="parse"/> reads, it takes <c>default</c> (#190): the key is
    /// removed, so the release default applies (<see cref="ConfigMergeFields.Defaulted"/>). The last occurrence wins.
    /// </summary>
    private static void SetSwitch(ParseState state, string option, string? raw, string name,
        Func<string?, bool?> parse, Func<ConfigMergeFields, bool?, ConfigMergeFields> set)
    {
        var fields = state.Fields;
        if (raw is not null && raw.Trim().Equals(AgentJvmOptions.DefaultKeyword, StringComparison.OrdinalIgnoreCase))
        {
            state.Fields = set(fields, null) with { Defaulted = fields.Defaulted.Add(name) };
            return;
        }

        var value = ParseOrFail(state, option, raw, parse, TrueFalseOrDefault);
        state.Fields = set(fields, value) with { Defaulted = fields.Defaulted.Remove(name) };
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

        // Only a member's name: a number or a comma list would parse to some member (EnumNames).
        if (EnumNames.TryParse<T>(value, out var parsed))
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
    /// The mitigation list (<see cref="ExternalDllExeProtectionMask.TryParse"/>). Empty is "unset" and silent, per
    /// <see cref="ParseOrFail"/>; anything else that is not the named form names the valid forms rather than being
    /// ignored.
    /// </summary>
    internal static ExternalDllExeProtectionMask? ParseExternalDllExeProtection(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        if (ExternalDllExeProtectionMask.TryParse(value, out var mask))
        {
            return mask;
        }

        // An earlier build's format (digits, level names) is deliberately NOT accepted here: it is migrated when
        // found in a stored config, but a new command line states names.
        Console.Error.WriteLine($"Error: {ExternalDllExeProtectionOption}: unrecognised value. Valid: {ExternalDllExeProtectionMask.ValidForms}.");
        return null;
    }

    // --thumbprint: CertificateThumbprintValidator.IsValid, the rule the service applies at start.
    internal static string? ParseThumbprint(ParseState state, string option, string? raw)
    {
        // Empty keeps its meaning (the installer passes an empty JENKINS_THUMBPRINT: no pinning); anything else
        // must be the thumbprint the service accepts at start, or it is a hard error naming the option, not the value.
        if (CertificateThumbprintValidator.IsValid(raw))
        {
            return raw;
        }

        Console.Error.WriteLine($"Error: {option} expects {CertificateThumbprintValidator.Format}.");
        state.Failed = true;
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
    /// A folder (<c>--jar-cache</c>, <c>--temp-dir</c>, <c>--home-dir</c>; <paramref name="expected"/> =
    /// <see cref="FolderExpected"/>) or a file (<c>--ca-certificate</c>, <c>--remoting-log</c>,
    /// <c>--logging-config</c>; <see cref="FileExpected"/>): <see cref="ParseJvmSetting"/> after the installer's path
    /// clean-up (a stray quote or trailing separator from a folder property), checked by
    /// <see cref="AgentDirectories.IsValid"/> (relative = under the data directory). Only the wording differs.
    /// </summary>
    private static string? ParsePathSetting(ParseState state, string option, string? raw, string expected) =>
        ParseJvmSetting(state, option, raw is null ? null : SanitizePathArgument(raw) ?? "", AgentDirectories.IsValid, expected);

    internal static AgentPriority? ParsePriority(string? value) =>
        ParseEnumOption<AgentPriority>(value, "priority-class", AgentJobLimits.PriorityNames);

    internal static ConnectionMode? ParseConnectionMode(string? value) =>
        ParseEnumOption<ConnectionMode>(value, "connection-mode", "Inbound, Ssh");

    internal static ConnectionMethod? ParseMethod(string? value) =>
        ParseEnumOption<ConnectionMethod>(value, "method", "Auto, WebSocket, Https");

    // Maps checkbox-style values to bool. An empty string (unchecked MSI checkbox) is false.
    // Unrecognised values return null so the caller leaves the field unchanged.
    internal static bool? ParseBool(string? value) =>
        value?.Trim().ToLowerInvariant() switch
        {
            // Only true / false (#190): 1 / 0, yes / no and on / off are refused, so a value means one thing
            // everywhere (the config file holds JSON true / false).
            "true" => true,
            "false" or "" => false,
            null => null,
            _ => null
        };

    internal static int? ParseInt(string? value) =>
        int.TryParse(value, out var n) ? n : null;

    internal static int? ParseMaxRetries(string? value) =>
        ParseInt(value) is { } n && RecoverySettings.IsValidMaxRetries(n) ? n : null;

    internal static int? ParseRetainedLogs(string? value) =>
        ParseInt(value) is { } n && LoggingSettings.IsValidRetained(n) ? n : null;

    internal static int? ParseMemoryLimit(string? value) =>
        ParseInt(value) is { } n && AgentJobLimits.IsValidMemoryLimit(n) ? n : null;

    internal static int? ParseCpuRate(string? value) =>
        ParseInt(value) is { } n && AgentJobLimits.IsValidCpuRate(n) ? n : null;

    internal static int? ParseJarCheckInterval(string? value) =>
        ParseInt(value) is { } n && AgentJarUpdate.IsValidCheckInterval(Duration.FromMinutes(n)) ? n : null;

    internal static int? ParseJarUpdateIdle(string? value) =>
        ParseInt(value) is { } n && AgentJarUpdate.IsValidIdle(Duration.FromMinutes(n)) ? n : null;

    internal static int? ParseSocketTimeout(string? value) =>
        ParseInt(value) is { } n && AgentRemotingProperties.IsValidSocketTimeout(Duration.FromMilliseconds(n)) ? n : null;

    internal static int? ParseStopTimeout(string? value) =>
        ParseInt(value) is { } n && ServiceLifecycle.IsValidStopTimeoutSeconds(n) ? n : null;

    /// <summary>
    /// <c>--dependencies</c>: empty is "unset" (an untouched installer field), <c>none</c> clears the list, and
    /// anything else is normalised to the stored <c>;</c>-joined form. A malformed entry fails the run without
    /// echoing it. Whether the named services exist is checked by <c>configure-recovery</c>, which applies them.
    /// </summary>
    internal static string[]? ParseDependenciesOrFail(ParseState state, string option, string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        if (string.Equals(raw.Trim(), "none", StringComparison.OrdinalIgnoreCase))
        {
            return [];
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

        return [.. names];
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
        if (string.IsNullOrEmpty(raw))
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(raw))
        {
            // Not taken as unset: the installer reads any non-empty JENKINS_PROXY as a proxy and defers the URL's
            // reachability check to the merge that writes it, which an ignored blank value would skip altogether.
            Console.Error.WriteLine($"Error: {option} is blank. Leave it empty for no proxy.");
            state.Failed = true;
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

    /// <summary>False (reported) when more than one of <c>--secret</c>, <c>--secret-file</c> and <c>--secret-env</c> is given.</summary>
    internal static bool TryCheckSecretSources(ParseState state)
    {
        (string Option, string? Value)[] sources =
            [("--secret", state.SecretArg), ("--secret-file", state.SecretFile), ("--secret-env", state.SecretEnv)];
        var given = sources.Where(s => s.Value is not null).Select(s => s.Option).ToArray();
        if (given.Length > 1)
        {
            // Refused before any is read: one would win and a --secret-file would be left on disk unread.
            Console.Error.WriteLine(SecretInput.MutuallyExclusive(given[0], given[1]));
            return false;
        }

        return true;
    }

    /// <summary>
    /// Resolves the proxy password from <c>--proxy-password</c> or <c>--proxy-password-env</c> into
    /// <see cref="ConfigMergeFields.ProxyPassword"/>. False (already reported) on a conflict, an empty variable or a
    /// password the rules refuse. Neither the value nor the variable's name is printed.
    /// </summary>
    internal static bool TryResolveProxyPassword(ParseState state)
    {
        if (state.ProxyPasswordArg is not null && state.ProxyPasswordEnv is not null)
        {
            Console.Error.WriteLine(SecretInput.MutuallyExclusive("--proxy-password", "--proxy-password-env"));
            return false;
        }

        if (state.ProxyPasswordEnv is not null)
        {
            // A blank one is refused by CheckPassword, with the rule.
            if (!SecretInput.TryReadVariable("--proxy-password-env", state.ProxyPasswordEnv, refuseWhitespace: false,
                    out var fromEnv))
            {
                return false;
            }

            if (ProxyCredentialRules.CheckPassword(fromEnv) is { } problem)
            {
                Console.Error.WriteLine($"Error: --proxy-password-env: {problem}");
                return false;
            }

            state.Fields = state.Fields with { ProxyPassword = fromEnv };
            return true;
        }

        state.Fields = state.Fields with { ProxyPassword = state.ProxyPasswordArg };
        return true;
    }

    /// <summary>
    /// Resolves <c>Inbound:WebSocketHeaders</c> (#120) and <c>HttpAuth:Password</c> (#127) into plaintext on
    /// <paramref name="state"/>, checked as the service will check them. False (already reported) on a conflict,
    /// an unreadable source or a value the rules refuse. Neither a value nor a variable's name is printed.
    /// <c>--websocket-headers-file none</c> clears the headers; <c>--basic-auth-user default</c> clears the user
    /// and, unless a new one is supplied, the password with it.
    /// </summary>
    internal static bool TryResolveConnectionSecrets(ParseState state)
    {
        if (state.WebSocketHeadersFile is not null && state.WebSocketHeadersEnv is not null)
        {
            Console.Error.WriteLine(SecretInput.MutuallyExclusive("--websocket-headers-file", "--websocket-headers-env"));
            return false;
        }

        string? headers = null;
        if (state.WebSocketHeadersFile is { } file)
        {
            if (file.Equals(NoneKeyword, StringComparison.OrdinalIgnoreCase))
            {
                headers = "";
            }
            else if (!SecretInput.TryReadFile("--websocket-headers-file", file, out headers))
            {
                return false;
            }
        }
        else if (state.WebSocketHeadersEnv is { } headersVariable
                 && !SecretInput.TryReadVariable("--websocket-headers-env", headersVariable, refuseWhitespace: true,
                     out headers))
        {
            return false;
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

        state.Fields = state.Fields with { WebSocketHeaders = headers };

        if (state.HttpPasswordArg is not null && state.HttpPasswordEnv is not null)
        {
            Console.Error.WriteLine(SecretInput.MutuallyExclusive("--basic-auth-password", "--basic-auth-password-env"));
            return false;
        }

        var password = state.HttpPasswordArg;
        // Empty only: spaces are a password, and CheckHttpPassword judges the rest.
        if (state.HttpPasswordEnv is { } passwordVariable
            && !SecretInput.TryReadVariable("--basic-auth-password-env", passwordVariable, refuseWhitespace: false,
                out password))
        {
            return false;
        }

        if (password is not null && AgentConnectionOptions.CheckHttpPassword(password) is { } passwordProblem)
        {
            Console.Error.WriteLine($"Error: {(state.HttpPasswordEnv is null ? "--basic-auth-password" : "--basic-auth-password-env")}: {passwordProblem}");
            return false;
        }

        state.Fields = state.Fields with { HttpPassword = password ?? (state.Fields.HttpUsername is "" ? "" : null) };
        return true;
    }

    /// <summary>
    /// Resolves <c>TrustStore:Password</c> (#231) into plaintext on <paramref name="state"/>. False (already reported)
    /// on a conflict, an empty variable or a password the rules refuse. Clearing the path (<c>--trust-store-path
    /// default</c>), or a move to a type that takes no password, clears a stored one unless a new one is supplied.
    /// </summary>
    internal static bool TryResolveTrustStorePassword(ParseState state)
    {
        if (state.TrustStorePasswordArg is not null && state.TrustStorePasswordEnv is not null)
        {
            Console.Error.WriteLine(SecretInput.MutuallyExclusive("--trust-store-password", "--trust-store-password-env"));
            return false;
        }

        var password = state.TrustStorePasswordArg;
        if (state.TrustStorePasswordEnv is { } variable)
        {
            // A blank one is refused by CheckPassword, with the rule.
            if (!SecretInput.TryReadVariable("--trust-store-password-env", variable, refuseWhitespace: false, out password))
            {
                return false;
            }

            if (TrustStoreRules.CheckPassword(password) is { } problem)
            {
                Console.Error.WriteLine($"Error: --trust-store-password-env: {problem}");
                return false;
            }
        }

        var discarded = state.Fields.TrustStorePath is ""
                        || (state.Fields.TrustStoreType is { } type && !new TrustStoreSettings { Type = type }.TakesPassword);
        state.Fields = state.Fields with { TrustStorePassword = password ?? (discarded ? "" : null) };
        return true;
    }

    // --websocket-headers-file's keyword for "clear the headers" (a file named none would need .\none).
    private const string NoneKeyword = "none";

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
