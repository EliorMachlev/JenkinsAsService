// Copyright (c) 2024 All rights reserved

using System.Net;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography; // NOSONAR — ProtectedData is from a NuGet package; standalone analysis can't resolve it
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AdysTech.CredentialManager;
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService;

public static class SecretWriter
{
    // Aliases onto the single definition in SecretStoreNames — SecretPurger deletes what this writes, so a
    // second copy of these strings could drift and leave the secret behind on uninstall.
    private const string EnvVarName = SecretStoreNames.EnvironmentVariable;
    private const string CredTargetName = SecretStoreNames.CredentialTarget;
    private const string CredUserName = SecretStoreNames.CredentialUserName;
    private const string ConfigFileName = ConfigKeys.FileName;
    private const string ConfigSectionName = ConfigKeys.Section;

    /// <summary>
    /// <c>Agent:UseWindowsTrustStore</c> on a brand-new config. The POCO default stays <c>false</c>, which is what
    /// an upgrade adds to an existing config, so only new installs change behaviour.
    /// </summary>
    internal const bool FreshInstallUseWindowsTrustStore = true;

    /// <summary><c>Agent:UseConnectionProxy</c> on a brand-new config; same split as <see cref="FreshInstallUseWindowsTrustStore"/>.</summary>
    internal const bool FreshInstallUseConnectionProxy = true;

    /// <summary>
    /// Processes the secret based on mode, then writes appsettings.json.
    /// Preserves existing fields (CustomArguments, DebugMode, CompactLog, MaxRetries, ProcessMitigations, ...)
    /// if the file exists, and otherwise writes their defaults (<c>"111"</c> for ProcessMitigations).
    /// <paramref name="optionalFields"/> then overrides any of them that were supplied - the same fields,
    /// with the same null-means-unchanged rule, as <see cref="MergeConfig"/>, so an option given on a full
    /// write is applied rather than parsed and dropped. Its <see cref="ConfigMergeFields.DpapiScope"/> is
    /// ignored in favour of <paramref name="dpapiScope"/>, which the secret was actually protected with.
    /// When <paramref name="serviceAccount"/> is supplied, the file is written with a protected DACL so that
    /// only SYSTEM, Administrators and that account can read it (no inherited Users access), from the moment
    /// it holds the secret. An account that cannot be resolved, or a DACL that cannot be set, refuses the
    /// write (<see cref="InvalidOperationException"/>) before anything is stored.
    /// </summary>
    public static void WriteConfig(string basePath, string secret, SecretMode mode,
        string server, string? agentName, string? javaPath,
        DpapiScope dpapiScope = DpapiScope.Machine, string? controllerCertThumbprint = null,
        string? serviceAccount = null, ConfigMergeFields? optionalFields = null)
    {
        // Resolved first, so an account that cannot be resolved refuses the write before the secret is stored
        // anywhere (a pointer store such as an environment variable included).
        var security = OperatingSystem.IsWindows() && !string.IsNullOrWhiteSpace(serviceAccount)
            ? ConfigAclHardener.SecurityFor(serviceAccount)
            : null;

        var configSecret = ProcessSecret(secret, mode, dpapiScope, serviceAccount);
        var configPath = ConfigPath(basePath);

        var existingRoot = ReadExistingRoot(configPath);
        var existingJenkins = existingRoot?[ConfigSectionName]?.AsObject();
        var jenkins = BuildJenkinsSection(
            configSecret, mode, server, agentName, javaPath, dpapiScope, controllerCertThumbprint, existingJenkins);

        string Protect(ProtectedSetting setting, string plain) =>
            ProcessProtected(setting, plain, mode, dpapiScope, serviceAccount);

        // A new value replaces the stored one, and a move to the system proxy or 'direct' discards the proxy
        // password: either way the stored value is not kept, so it need not (and, when unreadable, must not have
        // to) be reprotected.
        var discardsCredentials = optionalFields?.Proxy is { } newProxy && ProxyCredentialRules.ProxyDiscardsCredentials(newProxy);
        foreach (var setting in ProtectedSetting.All)
        {
            var replaced = optionalFields is not null && setting.SuppliedValue(optionalFields) is not null;
            if (!replaced && !(setting == ProtectedSetting.ProxyPassword && discardsCredentials))
            {
                Reprotect(setting, jenkins, existingJenkins, mode, dpapiScope, Protect);
            }
        }

        if (optionalFields is not null)
        {
            ApplyFields(jenkins, WithoutWriteParameters(optionalFields), Protect);
        }

        WriteRoot(configPath, existingRoot, jenkins, security);

        // Emit every schema key on a fresh install. BuildJenkinsSection only sets the keys this writer knows,
        // so newer POCO keys and the whole Telemetry section would
        // otherwise be absent until an MSI upgrade ran the reconcile. Reconcile here to the same POCO schema
        // the upgrade path uses, so fresh-install output matches upgrade output and can't drift as the schema
        // grows. Adds missing keys at their defaults; the secret is an in-schema value (preserved verbatim),
        // and the rewrite is made under the hardened DACL just applied.
        NormalizeConfig(configPath, security);
    }

    /// <summary>
    /// Surgically sets <c>Jenkins:DataDirectory</c> in appsettings.json, preserving every other field and
    /// top-level section. Used by the installer's second custom action (the value can't be appended to the
    /// main <c>WriteConfig</c> command without exceeding the MSI 255-char custom-action limit). No-op-safe:
    /// creates the section/file if absent.
    /// </summary>
    public static void SetDataDirectory(string basePath, string dataDirectory)
    {
        var configPath = ConfigPath(basePath);
        var existingRoot = ReadExistingRoot(configPath);
        var existingJenkins = existingRoot?[ConfigSectionName]?.AsObject();

        var jenkins = existingJenkins is null
            ? new JsonObject()
            : (JsonObject)existingJenkins.DeepClone();

        if (jenkins[ConfigKeys.Agent.Name] is not JsonObject agent)
        {
            agent = new JsonObject();
            jenkins[ConfigKeys.Agent.Name] = agent;
        }
        agent[ConfigKeys.Agent.DataDirectory] = dataDirectory;

        WriteRoot(configPath, existingRoot, jenkins);
    }

    /// <summary>
    /// Surgically merges the supplied optional fields into the <c>Jenkins</c> section of appsettings.json,
    /// creating any missing sub-section. Every field not supplied (null) — and every other top-level
    /// section, plus the already-written secret — is preserved verbatim. Used by the installer's advanced
    /// custom actions. The file's existing ACL is preserved (<see cref="ConfigFileWriter"/> replaces it in place).
    /// </summary>
    public static void MergeConfig(string basePath, ConfigMergeFields fields)
    {
        var configPath = ConfigPath(basePath);
        var existingRoot = ReadExistingRoot(configPath);
        var jenkins = existingRoot?[ConfigSectionName] is JsonObject existingJenkins
            ? (JsonObject)existingJenkins.DeepClone()
            : new JsonObject();

        ApplyFields(jenkins, fields, (setting, plain) => ProtectWithConfiguredMode(jenkins, setting, plain));
        WriteRoot(configPath, existingRoot, jenkins);
    }

    // WriteConfig takes these from its own parameters (the scope the secret was protected with, the server, the
    // agent name, the Java path), so the optional fields never override them.
    private static ConfigMergeFields WithoutWriteParameters(ConfigMergeFields fields) =>
        fields with { DpapiScope = null, Url = null, AgentName = null, JavaPath = null };

    // What PreviewSettings holds in place of a protected value supplied for the write: present, never the value.
    private const string PreviewPlaceholder = "(protected)";

    /// <summary>
    /// The settings the service would bind after a write of <paramref name="fields"/>: a full write
    /// (<see cref="WriteConfig"/>, which gives a brand-new config its fresh-install defaults) or a merge
    /// (<see cref="MergeConfig"/>), applied to the file as it is now exactly as those methods apply them, but in
    /// memory. Nothing is written and no secret is stored: a protected value supplied in <paramref name="fields"/>
    /// is previewed as a placeholder (present, or empty when cleared), and a stored one keeps its stored form. The
    /// cross-field rules a write can break are judged against this, so they see what will be written.
    /// <para>
    /// A file that cannot be read is previewed as if there were no config yet (the supplied values and the write's
    /// defaults alone), as such a file is overwritten. A value of the wrong type in the file costs only its own
    /// section, previewed at its defaults: the service refuses that config at start whatever this write does.
    /// </para>
    /// </summary>
    internal static ServiceSettings PreviewSettings(string basePath, ConfigMergeFields fields, bool fullWrite)
    {
        JsonObject? existingJenkins;
        try
        {
            existingJenkins = ReadExistingRoot(ConfigPath(basePath))?[ConfigSectionName] as JsonObject;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            existingJenkins = null;
        }

        return Bind(Preview(existingJenkins));

        JsonObject Preview(JsonObject? existing)
        {
            var jenkins = fullWrite
                ? BuildJenkinsSection(configSecret: "", SecretMode.Unprotected, server: "", agentName: null,
                    javaPath: null, DpapiScope.Machine, controllerCertThumbprint: null, existing)
                : (JsonObject?)existing?.DeepClone() ?? new JsonObject();
            ApplyFields(jenkins, fullWrite ? WithoutWriteParameters(fields) : fields, (_, _) => PreviewPlaceholder);
            return jenkins;
        }

        static ServiceSettings Bind(JsonObject jenkins)
        {
            var json = new JsonObject { [ConfigSectionName] = jenkins }.ToJsonString();
            var section = new ConfigurationBuilder()
                .AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json)))
                .Build()
                .GetSection(ConfigSectionName);
            try
            {
                return section.Get<ServiceSettings>() ?? new ServiceSettings();
            }
            catch (InvalidOperationException)
            {
                // A value the binder cannot convert: bind section by section, so it costs only its own section.
                var defaults = new ServiceSettings();
                return new ServiceSettings
                {
                    Connection = BindOr(section, ConfigKeys.Connection.Name, defaults.Connection),
                    Secret = BindOr(section, ConfigKeys.Secret.Name, defaults.Secret),
                    Agent = BindOr(section, ConfigKeys.Agent.Name, defaults.Agent),
                    Hardening = BindOr(section, ConfigKeys.Hardening.Name, defaults.Hardening),
                    Logging = BindOr(section, ConfigKeys.Logging.Name, defaults.Logging),
                    Remoting = BindOr(section, ConfigKeys.Remoting.Name, defaults.Remoting),
                    Recovery = BindOr(section, ConfigKeys.Recovery.Name, defaults.Recovery),
                    Service = BindOr(section, ConfigKeys.Service.Name, defaults.Service),
                };
            }
        }

        static T BindOr<T>(IConfigurationSection jenkins, string name, T fallback)
        {
            try
            {
                return jenkins.GetSection(name).Get<T>() ?? fallback;
            }
            catch (InvalidOperationException)
            {
                return fallback;
            }
        }
    }

    /// <summary>
    /// A merged protected value (proxy password, WebSocket headers, HTTP password) is protected exactly like the agent secret already in the file: with its
    /// <c>Secret:Mode</c> and <c>Secret:DpapiScope</c>. Refused when the file states no valid mode, rather than
    /// falling back to the enum default - which is <c>Unprotected</c>, i.e. plaintext. For TPM the key already
    /// exists and carries the service account's grant from the full write, so no account is needed here.
    /// </summary>
    private static string ProtectWithConfiguredMode(JsonObject jenkins, ProtectedSetting setting, string plain)
    {
        var secret = ExistingObject(jenkins, ConfigKeys.Secret.Name);
        if (InstalledConfig.ParseSecretMode(ExistingString(secret, ConfigKeys.Secret.Mode)) is not { } mode)
        {
            throw new InvalidOperationException(
                $"{setting.Path} can only be merged into a config that already has a valid "
                + $"{ConfigKeys.Secret.ModePath}: it is protected with the agent secret's mode. Write the full config first.");
        }

        _ = Enum.TryParse<DpapiScope>(ExistingString(secret, ConfigKeys.Secret.DpapiScope), ignoreCase: true, out var scope);
        return ProcessProtected(setting, plain, mode, scope, serviceAccount: null);
    }

    /// <summary>
    /// A full write that changes <c>Secret:Mode</c> or <c>Secret:DpapiScope</c> without supplying a new value for a
    /// <see cref="ProtectedSetting"/> would otherwise preserve a value protected the OLD way, which the service then cannot read. So
    /// the old value is unprotected and protected again the new way; when that is impossible (decryptable only
    /// by another identity, say) the write is refused with what to do, instead of storing a dead credential.
    /// As with the agent secret, a value left in an old pointer store (env var, Credential Manager) stays there.
    /// <para>
    /// An absent <c>Secret:Mode</c> is read as the service reads it, <c>Unprotected</c> (so the plaintext is
    /// protected rather than relabelled); one that is present but invalid is refused. An identity-bound store
    /// (Credential Manager, user-scope DPAPI) is never kept as is, even under the same mode: this write may run
    /// as another identity (<c>--impersonate</c>), whose vault or profile does not hold the password. It is read
    /// and stored again as the writing identity, and refused when that identity cannot read it.
    /// </para>
    /// </summary>
    private static void Reprotect(ProtectedSetting setting, JsonObject jenkins, JsonObject? existingJenkins,
        SecretMode mode, DpapiScope scope, Func<ProtectedSetting, string, string> protect)
    {
        var existingConnection = ExistingObject(existingJenkins, ConfigKeys.Connection.Name);
        var existingSecret = ExistingObject(existingJenkins, ConfigKeys.Secret.Name);
        var stored = ExistingString(existingConnection, setting.Key);
        if (string.IsNullOrWhiteSpace(stored))
        {
            return;
        }

        var oldModeText = ExistingString(existingSecret, ConfigKeys.Secret.Mode);
        var oldMode = SecretMode.Unprotected;
        if (!string.IsNullOrWhiteSpace(oldModeText)
            && (!Enum.TryParse(oldModeText, ignoreCase: true, out oldMode) || !Enum.IsDefined(oldMode)))
        {
            throw new InvalidOperationException(
                $"{setting.Path} is stored under an invalid {ConfigKeys.Secret.ModePath}, so it "
                + $"cannot be read to protect it with the new one. Supply it again ({setting.SupplyOption}).");
        }

        _ = Enum.TryParse<DpapiScope>(ExistingString(existingSecret, ConfigKeys.Secret.DpapiScope), ignoreCase: true, out var oldScope);
        if (oldMode == mode && (mode != SecretMode.Dpapi || oldScope == scope) && !IsIdentityBound(mode, scope))
        {
            return;
        }

        string plain;
        try
        {
            plain = SecretResolver.ResolveValue(stored, oldMode, oldScope, setting.Path);
        }
        catch (Exception ex) when (ex is InvalidOperationException or CryptographicException)
        {
            throw new InvalidOperationException(
                $"{setting.Path} is protected with the previous {ConfigKeys.Secret.ModePath} and could "
                + $"not be read to protect it with the new one. Supply it again ({setting.SupplyOption}).", ex);
        }

        GetOrCreate(jenkins, ConfigKeys.Connection.Name)[setting.Key] = protect(setting, plain);
    }

    /// <summary>
    /// True for the stores only the identity that wrote them can read: the writer's Credential Manager vault, and
    /// DPAPI bound to the writer's user profile. The others (machine DPAPI, TPM, a machine environment variable,
    /// plaintext) read the same for every identity on the machine.
    /// </summary>
    internal static bool IsIdentityBound(SecretMode mode, DpapiScope scope) =>
        mode == SecretMode.CredentialManager || (mode == SecretMode.Dpapi && scope == DpapiScope.User);

    // The one statement of where each optional field lives, shared by MergeConfig and WriteConfig.
    // protect turns a plaintext protected value into what is stored for the secret mode in force.
    private static void ApplyFields(JsonObject jenkins, ConfigMergeFields fields, Func<ProtectedSetting, string, string> protect)
    {
        if (fields.Url is { } url)
            GetOrCreate(jenkins, ConfigKeys.Connection.Name)[ConfigKeys.Connection.Url] = url;
        if (fields.AgentName is { } agentName)
            GetOrCreate(jenkins, ConfigKeys.Connection.Name)[ConfigKeys.Connection.AgentName] = agentName;
        if (fields.JavaPath is { } javaPath)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.JavaPath] = javaPath;
        if (fields.Method is { } method)
            GetOrCreate(jenkins, ConfigKeys.Connection.Name)[ConfigKeys.Connection.Method] = method.ToString();
        if (fields.DpapiScope is { } scope)
            GetOrCreate(jenkins, ConfigKeys.Secret.Name)[ConfigKeys.Secret.DpapiScope] = scope.ToString();
        if (fields.ViaFile is { } viaFile)
            GetOrCreate(jenkins, ConfigKeys.Secret.Name)[ConfigKeys.Secret.ViaFile] = viaFile;
        if (fields.CustomArguments is { } customArgs)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.CustomArguments] = customArgs;
        if (fields.SanitizeEnvironment is { } sanitize)
            GetOrCreate(jenkins, ConfigKeys.Hardening.Name)[ConfigKeys.Hardening.SanitizeEnvironment] = sanitize;
        if (fields.AllowedEnvironmentVariables is { } allowed)
            GetOrCreate(jenkins, ConfigKeys.Hardening.Name)[ConfigKeys.Hardening.AllowedEnvironmentVariables] = allowed;
        if (fields.ProcessMitigations is { } mitigations)
            GetOrCreate(jenkins, ConfigKeys.Hardening.Name)[ConfigKeys.Hardening.ProcessMitigations] = mitigations.ToString();
        if (fields.DebugMode is { } debug)
            GetOrCreate(jenkins, ConfigKeys.Logging.Name)[ConfigKeys.Logging.DebugMode] = debug;
        if (fields.CompactLog is { } compact)
            GetOrCreate(jenkins, ConfigKeys.Logging.Name)[ConfigKeys.Logging.CompactLog] = compact;
        if (fields.RetainedLogs is { } retained)
            GetOrCreate(jenkins, ConfigKeys.Logging.Name)[ConfigKeys.Logging.RetainedLogs] = retained;
        if (fields.MaxRetries is { } maxRetries)
            GetOrCreate(jenkins, ConfigKeys.Recovery.Name)[ConfigKeys.Recovery.MaxRetries] = maxRetries;
        if (fields.StopTimeoutSeconds is { } stopTimeout)
            GetOrCreate(jenkins, ConfigKeys.Service.Name)[ConfigKeys.Service.StopTimeoutSeconds] = stopTimeout;
        if (fields.DelayedAutoStart is { } delayedStart)
            GetOrCreate(jenkins, ConfigKeys.Service.Name)[ConfigKeys.Service.DelayedAutoStart] = delayedStart;
        if (fields.Dependencies is { } dependencies)
            GetOrCreate(jenkins, ConfigKeys.Service.Name)[ConfigKeys.Service.Dependencies] = dependencies;
        if (fields.Proxy is { } proxy)
        {
            GetOrCreate(jenkins, ConfigKeys.Connection.Name)[ConfigKeys.Connection.Proxy] = proxy;
            if (ProxyCredentialRules.ProxyDiscardsCredentials(proxy))
            {
                // Moving to the system proxy or 'direct' ends the credentials: they have no meaning there and the
                // cross-field rule would refuse the config. Values supplied in this same write are applied
                // below, and then refused by that rule.
                GetOrCreate(jenkins, ConfigKeys.Connection.Name)[ConfigKeys.Connection.ProxyUsername] = "";
                GetOrCreate(jenkins, ConfigKeys.Connection.Name)[ConfigKeys.Connection.ProxyPassword] = "";
                GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.PassProxyCredentials] = false;
            }
        }
        if (fields.ProxyBypass is { } bypass)
            GetOrCreate(jenkins, ConfigKeys.Connection.Name)[ConfigKeys.Connection.ProxyBypass] = bypass;
        if (fields.ProxyUsername is { } proxyUsername)
            GetOrCreate(jenkins, ConfigKeys.Connection.Name)[ConfigKeys.Connection.ProxyUsername] = proxyUsername;
        if (fields.UseWindowsTrustStore is { } trustStore)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.UseWindowsTrustStore] = trustStore;
        if (fields.UseConnectionProxy is { } connectionProxy)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.UseConnectionProxy] = connectionProxy;
        if (fields.PassProxyCredentials is { } passCredentials)
        {
            // A move to the system proxy or 'direct' ends the opt-in with the credentials, even when this same
            // write asks for it: kept, it would silently re-arm for the next explicit proxy given credentials.
            var discarded = fields.Proxy is { } written && ProxyCredentialRules.ProxyDiscardsCredentials(written);
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.PassProxyCredentials] = passCredentials && !discarded;
        }
        if (fields.MaxHeap is { } maxHeap)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.MaxHeap] = maxHeap;
        if (fields.ExitOnOutOfMemory is { } exitOnOom)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.ExitOnOutOfMemory] = exitOnOom;
        if (fields.HeapDumpOnOutOfMemory is { } heapDump)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.HeapDumpOnOutOfMemory] = heapDump;
        if (fields.Encoding is { } encoding)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.Encoding] = encoding;
        if (fields.InternalDir is { } internalDir)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.InternalDir] = internalDir;
        if (fields.FailIfWorkDirIsMissing is { } failIfMissing)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.FailIfWorkDirIsMissing] = failIfMissing;
        if (fields.NoReconnectAfter is { } noReconnectAfter)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.NoReconnectAfter] = noReconnectAfter;
        if (fields.JarCacheDirectory is { } jarCache)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.JarCacheDirectory] = jarCache;
        if (fields.TempDirectory is { } tempDirectory)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.TempDirectory] = tempDirectory;
        if (fields.HomeDirectory is { } homeDirectory)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.HomeDirectory] = homeDirectory;
        if (fields.Tunnel is { } tunnel)
            GetOrCreate(jenkins, ConfigKeys.Connection.Name)[ConfigKeys.Connection.Tunnel] = tunnel;
        ApplyConnectionOptions(jenkins, fields, protect);
        ApplyAgentOptions(jenkins, fields);
    }

    // Connection options of #114/#115/#120/#121/#127. An empty string is a real value (cleared); an empty protected
    // value is stored as "" rather than protected, so a cleared header list or password leaves nothing to resolve.
    private static void ApplyConnectionOptions(JsonObject jenkins, ConfigMergeFields fields,
        Func<ProtectedSetting, string, string> protect)
    {
        if (fields.CaCertificate is { } caCertificate)
            GetOrCreate(jenkins, ConfigKeys.Connection.Name)[ConfigKeys.Connection.CaCertificate] = caCertificate;
        if (fields.Direct is { } direct)
            GetOrCreate(jenkins, ConfigKeys.Connection.Name)[ConfigKeys.Connection.Direct] = direct;
        if (fields.InstanceIdentity is { } identity)
            GetOrCreate(jenkins, ConfigKeys.Connection.Name)[ConfigKeys.Connection.InstanceIdentity] = identity;
        if (fields.JnlpUrl is { } jnlpUrl)
            GetOrCreate(jenkins, ConfigKeys.Connection.Name)[ConfigKeys.Connection.JnlpUrl] = jnlpUrl;
        if (fields.HttpUsername is { } httpUsername)
            GetOrCreate(jenkins, ConfigKeys.Connection.Name)[ConfigKeys.Connection.HttpUsername] = httpUsername;
        foreach (var setting in ProtectedSetting.All)
        {
            if (setting.SuppliedValue(fields) is { } plain)
            {
                GetOrCreate(jenkins, ConfigKeys.Connection.Name)[setting.Key] =
                    plain.Length == 0 ? "" : protect(setting, plain);
            }
        }
    }

    // Agent options of #125/#136 and the Remoting section of #119.
    private static void ApplyAgentOptions(JsonObject jenkins, ConfigMergeFields fields)
    {
        if (fields.RemotingLogFile is { } remotingLog)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.RemotingLogFile] = remotingLog;
        if (fields.LoggingConfig is { } loggingConfig)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.LoggingConfig] = loggingConfig;
        if (fields.PriorityClass is { } priority)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.PriorityClass] = priority.ToString();
        if (fields.JobMemoryLimitMb is { } memoryLimit)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.JobMemoryLimitMb] = memoryLimit;
        if (fields.CpuRatePercent is { } cpuRate)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.CpuRatePercent] = cpuRate;
        if (fields.SocketTimeoutMs is { } socketTimeout)
            GetOrCreate(jenkins, ConfigKeys.Remoting.Name)[ConfigKeys.Remoting.SocketTimeoutMs] = socketTimeout;
        if (fields.FailOnSocketTimeout is { } failOnTimeout)
            GetOrCreate(jenkins, ConfigKeys.Remoting.Name)[ConfigKeys.Remoting.FailOnSocketTimeout] = failOnTimeout;
        if (fields.DisableNioChannelHub is { } disableNio)
            GetOrCreate(jenkins, ConfigKeys.Remoting.Name)[ConfigKeys.Remoting.DisableNioChannelHub] = disableNio;
    }

    /// <summary>
    /// Reconciles appsettings.json to the current schema (adds missing keys at their POCO defaults,
    /// prunes keys/sections the schema no longer defines) via <see cref="ServiceSettingsNormalizer"/>.
    /// Rewrites the file only when something changed, atomically through <see cref="ConfigFileWriter"/>
    /// (a unique temp file + <c>File.Replace</c>, which preserves the destination file's DACL — so the
    /// hardened ACL survives). Never reads, resolves,
    /// or rewrites the secret value (it is an in-schema key, preserved by the reconcile). Returns the
    /// dotted paths added and removed, for the caller to log.
    /// </summary>
    public static (IReadOnlyList<string> added, IReadOnlyList<string> removed) NormalizeConfig(string basePath) =>
        NormalizeConfig(ConfigPath(basePath), security: null);

    private static (IReadOnlyList<string> added, IReadOnlyList<string> removed) NormalizeConfig(
        string configPath, FileSecurity? security)
    {
        var existingJson = File.Exists(configPath) ? File.ReadAllText(configPath) : "{}";

        var (merged, added, removed) = ServiceSettingsNormalizer.NormalizeJson(existingJson);

        if (added.Count == 0 && removed.Count == 0)
        {
            return (added, removed); // nothing changed — leave the file (and its ACL/ordering) untouched
        }

        ConfigFileWriter.Write(configPath, merged, security);

        return (added, removed);
    }

    /// <summary>
    /// The config file inside <paramref name="basePath"/> (the application base directory). Path.Join, not
    /// Path.Combine: Combine silently discards everything before a rooted later segment, Join only
    /// concatenates, so the result can never leave the base directory whatever the segments hold. For the
    /// inputs that occur - a directory with or without a trailing separator, or empty - both give the same
    /// path (pinned by <c>SecretWriterConfigPathTests</c>), and null still throws as Combine did.
    /// </summary>
    internal static string ConfigPath(string basePath)
    {
        ArgumentNullException.ThrowIfNull(basePath);
        return Path.Join(basePath, ConfigFileName);
    }

    private static JsonObject GetOrCreate(JsonObject parent, string key)
    {
        if (parent[key] is JsonObject existing)
        {
            return existing;
        }
        var created = new JsonObject();
        parent[key] = created;
        return created;
    }

    // Rebuilds the root: every non-Jenkins top-level section is preserved, the Jenkins section replaced.
    // Whole or not at all, through ConfigFileWriter: an in-place truncate-and-write that fails half way would
    // leave a config the service cannot parse, with the secret gone.
    private static void WriteRoot(string configPath, JsonObject? existingRoot, JsonObject jenkins,
        FileSecurity? security = null)
    {
        var root = new JsonObject();
        if (existingRoot != null)
        {
            foreach (var kvp in existingRoot)
            {
                if (kvp.Key != ConfigSectionName)
                {
                    root[kvp.Key] = kvp.Value?.DeepClone();
                }
            }
        }

        root[ConfigSectionName] = jenkins;

        var options = new JsonSerializerOptions { WriteIndented = true };
        // basePath is the trusted application base directory; filename is a constant — no traversal vector.
        // nosemgrep: csharp.lang.security.filesystem.unsafe-path-combine.unsafe-path-combine
        ConfigFileWriter.Write(configPath, root.ToJsonString(options), security);
    }

    private static string ProcessSecret(string secret, SecretMode mode, DpapiScope dpapiScope,
        string? serviceAccount) => mode switch
    {
        SecretMode.Dpapi => ProtectDpapi(secret, dpapiScope),
        SecretMode.EnvironmentVariable => StoreEnvironmentVariable(secret, EnvVarName),
        SecretMode.CredentialManager => StoreCredentialManager(secret, CredTargetName),
        SecretMode.Tpm => TpmSecretProtector.Protect(secret, serviceAccount),
        SecretMode.Unprotected => secret,
        _ => throw new ArgumentOutOfRangeException(nameof(mode), mode, "Unknown SecretMode.")
    };

    /// <summary>
    /// The stored form of a <see cref="ProtectedSetting"/>: the agent secret's protection, applied with that
    /// setting's own pointer-store names so no two values ever overwrite each other. Internal for the tests.
    /// </summary>
    internal static string ProcessProtected(ProtectedSetting setting, string plain, SecretMode mode, DpapiScope dpapiScope,
        string? serviceAccount) => mode switch
    {
        SecretMode.Dpapi => ProtectDpapi(plain, dpapiScope),
        SecretMode.EnvironmentVariable => StoreEnvironmentVariable(plain, setting.EnvironmentVariable),
        SecretMode.CredentialManager => StoreCredentialManager(plain, setting.CredentialTarget),
        SecretMode.Tpm => TpmSecretProtector.Protect(plain, serviceAccount),
        SecretMode.Unprotected => plain,
        _ => throw new ArgumentOutOfRangeException(nameof(mode), mode, "Unknown SecretMode.")
    };

    // Read the full existing config root to preserve user-customized fields
    // and any non-Jenkins top-level sections (e.g. Telemetry, Logging).
    private static JsonObject? ReadExistingRoot(string configPath)
    {
        if (!File.Exists(configPath))
        {
            return null;
        }

        try
        {
            return JsonNode.Parse(File.ReadAllText(configPath))?.AsObject();
        }
        catch (JsonException)
        {
            // Corrupt file — overwrite entirely
            return null;
        }
    }

    // Builds the nested Jenkins section (Connection / Secret / Agent / Hardening / Logging / Recovery / Service),
    // preserving any existing values in sub-sections this writer does not explicitly set.
    private static JsonObject BuildJenkinsSection(string configSecret, SecretMode mode,
        string server, string? agentName, string? javaPath, DpapiScope dpapiScope,
        string? controllerCertThumbprint, JsonObject? existingJenkins)
    {
        var conn = ExistingObject(existingJenkins, ConfigKeys.Connection.Name);
        var secret = ExistingObject(existingJenkins, ConfigKeys.Secret.Name);
        var agent = ExistingObject(existingJenkins, ConfigKeys.Agent.Name);
        var hardening = ExistingObject(existingJenkins, ConfigKeys.Hardening.Name);
        var logging = ExistingObject(existingJenkins, ConfigKeys.Logging.Name);
        var recovery = ExistingObject(existingJenkins, ConfigKeys.Recovery.Name);
        var remoting = ExistingObject(existingJenkins, ConfigKeys.Remoting.Name);
        var service = ExistingObject(existingJenkins, ConfigKeys.Service.Name);
        // What a key the existing config lacks is written as: the same default binding gives a missing key.
        var defaults = new ServiceSettings();

        return new JsonObject
        {
            [ConfigKeys.Connection.Name] = new JsonObject
            {
                [ConfigKeys.Connection.Url] = server,
                [ConfigKeys.Connection.Method] = ExistingEnum(conn, ConfigKeys.Connection.Method, defaults.Connection.Method),
                [ConfigKeys.Connection.AgentName] = agentName ?? ExistingString(conn, ConfigKeys.Connection.AgentName),
                [ConfigKeys.Connection.ControllerCertThumbprint] =
                    controllerCertThumbprint ?? ExistingString(conn, ConfigKeys.Connection.ControllerCertThumbprint),
                // Preserved: a full write (rotating the secret, say) used to drop Proxy/ProxyBypass back to their
                // defaults here, because the section is rebuilt from the keys listed. The proxy password is the
                // stored form; Reprotect handles a change of Secret:Mode.
                [ConfigKeys.Connection.Proxy] = ExistingString(conn, ConfigKeys.Connection.Proxy),
                [ConfigKeys.Connection.ProxyBypass] = ExistingString(conn, ConfigKeys.Connection.ProxyBypass),
                [ConfigKeys.Connection.ProxyUsername] = ExistingString(conn, ConfigKeys.Connection.ProxyUsername),
                [ConfigKeys.Connection.ProxyPassword] = ExistingString(conn, ConfigKeys.Connection.ProxyPassword),
                [ConfigKeys.Connection.Tunnel] = ExistingString(conn, ConfigKeys.Connection.Tunnel),
                [ConfigKeys.Connection.CaCertificate] = ExistingString(conn, ConfigKeys.Connection.CaCertificate),
                // Stored forms, like the proxy password; Reprotect handles a change of Secret:Mode.
                [ConfigKeys.Connection.WebSocketHeaders] = ExistingString(conn, ConfigKeys.Connection.WebSocketHeaders),
                [ConfigKeys.Connection.Direct] = ExistingString(conn, ConfigKeys.Connection.Direct),
                [ConfigKeys.Connection.InstanceIdentity] = ExistingString(conn, ConfigKeys.Connection.InstanceIdentity),
                [ConfigKeys.Connection.JnlpUrl] = ExistingString(conn, ConfigKeys.Connection.JnlpUrl),
                [ConfigKeys.Connection.HttpUsername] = ExistingString(conn, ConfigKeys.Connection.HttpUsername),
                [ConfigKeys.Connection.HttpPassword] = ExistingString(conn, ConfigKeys.Connection.HttpPassword)
            },
            [ConfigKeys.Secret.Name] = new JsonObject
            {
                [ConfigKeys.Secret.Value] = configSecret,
                [ConfigKeys.Secret.Mode] = mode.ToString(),
                [ConfigKeys.Secret.DpapiScope] = dpapiScope.ToString(),
                [ConfigKeys.Secret.ViaFile] = ExistingValue(secret, ConfigKeys.Secret.ViaFile, defaults.Secret.ViaFile)
            },
            [ConfigKeys.Agent.Name] = new JsonObject
            {
                [ConfigKeys.Agent.JavaPath] = javaPath ?? ExistingString(agent, ConfigKeys.Agent.JavaPath),
                [ConfigKeys.Agent.CustomArguments] = ExistingString(agent, ConfigKeys.Agent.CustomArguments),
                [ConfigKeys.Agent.JvmArguments] = ExistingString(agent, ConfigKeys.Agent.JvmArguments),
                [ConfigKeys.Agent.DataDirectory] = ExistingString(agent, ConfigKeys.Agent.DataDirectory),
                [ConfigKeys.Agent.MaxHeap] = ExistingString(agent, ConfigKeys.Agent.MaxHeap),
                [ConfigKeys.Agent.ExitOnOutOfMemory] = ExistingValue(agent, ConfigKeys.Agent.ExitOnOutOfMemory, defaults.Agent.ExitOnOutOfMemory),
                [ConfigKeys.Agent.HeapDumpOnOutOfMemory] = ExistingValue(agent, ConfigKeys.Agent.HeapDumpOnOutOfMemory, defaults.Agent.HeapDumpOnOutOfMemory),
                [ConfigKeys.Agent.Encoding] = ExistingEncoding(existingJenkins, agent),
                [ConfigKeys.Agent.InternalDir] = ExistingString(agent, ConfigKeys.Agent.InternalDir),
                [ConfigKeys.Agent.FailIfWorkDirIsMissing] = ExistingValue(agent, ConfigKeys.Agent.FailIfWorkDirIsMissing, defaults.Agent.FailIfWorkDirIsMissing),
                [ConfigKeys.Agent.NoReconnectAfter] = ExistingString(agent, ConfigKeys.Agent.NoReconnectAfter),
                [ConfigKeys.Agent.JarCacheDirectory] = ExistingString(agent, ConfigKeys.Agent.JarCacheDirectory),
                [ConfigKeys.Agent.TempDirectory] = ExistingString(agent, ConfigKeys.Agent.TempDirectory),
                [ConfigKeys.Agent.HomeDirectory] = ExistingString(agent, ConfigKeys.Agent.HomeDirectory),
                [ConfigKeys.Agent.RemotingLogFile] = ExistingString(agent, ConfigKeys.Agent.RemotingLogFile),
                [ConfigKeys.Agent.LoggingConfig] = ExistingString(agent, ConfigKeys.Agent.LoggingConfig),
                [ConfigKeys.Agent.PriorityClass] = ExistingEnum(agent, ConfigKeys.Agent.PriorityClass, defaults.Agent.PriorityClass),
                [ConfigKeys.Agent.JobMemoryLimitMb] = ExistingValue(agent, ConfigKeys.Agent.JobMemoryLimitMb, defaults.Agent.JobMemoryLimitMb),
                [ConfigKeys.Agent.CpuRatePercent] = ExistingValue(agent, ConfigKeys.Agent.CpuRatePercent, defaults.Agent.CpuRatePercent),
                // A brand-new config (no Jenkins section yet) gets the fresh-install defaults; an existing one keeps
                // its value, or the POCO default (off) when it predates the key - the same answer the upgrade's
                // reconcile gives, so re-running update-secret never flips what an existing agent trusts or proxies.
                [ConfigKeys.Agent.UseWindowsTrustStore] = ExistingValue(agent, ConfigKeys.Agent.UseWindowsTrustStore,
                    existingJenkins is null ? FreshInstallUseWindowsTrustStore : defaults.Agent.UseWindowsTrustStore),
                [ConfigKeys.Agent.UseConnectionProxy] = ExistingValue(agent, ConfigKeys.Agent.UseConnectionProxy,
                    existingJenkins is null ? FreshInstallUseConnectionProxy : defaults.Agent.UseConnectionProxy),
                // Opt-in everywhere, fresh installs included: see AgentSettings.PassProxyCredentials.
                [ConfigKeys.Agent.PassProxyCredentials] = ExistingValue(agent, ConfigKeys.Agent.PassProxyCredentials,
                    defaults.Agent.PassProxyCredentials)
            },
            [ConfigKeys.Hardening.Name] = new JsonObject
            {
                [ConfigKeys.Hardening.SanitizeEnvironment] = ExistingValue(hardening, ConfigKeys.Hardening.SanitizeEnvironment, defaults.Hardening.SanitizeEnvironment),
                [ConfigKeys.Hardening.AllowedEnvironmentVariables] = ExistingString(hardening, ConfigKeys.Hardening.AllowedEnvironmentVariables),
                [ConfigKeys.Hardening.ProcessMitigations] = ExistingMitigations(hardening)
            },
            [ConfigKeys.Logging.Name] = new JsonObject
            {
                [ConfigKeys.Logging.DebugMode] = ExistingValue(logging, ConfigKeys.Logging.DebugMode, defaults.Logging.DebugMode),
                [ConfigKeys.Logging.CompactLog] = ExistingValue(logging, ConfigKeys.Logging.CompactLog, defaults.Logging.CompactLog),
                [ConfigKeys.Logging.RetainedLogs] = ExistingValue(logging, ConfigKeys.Logging.RetainedLogs, defaults.Logging.RetainedLogs)
            },
            // Preserved whole: every key of it is the operator's tuning, none is written by this method.
            [ConfigKeys.Remoting.Name] = remoting?.DeepClone() ?? new JsonObject(),
            [ConfigKeys.Recovery.Name] = new JsonObject
            {
                [ConfigKeys.Recovery.MaxRetries] = ExistingValue(recovery, ConfigKeys.Recovery.MaxRetries, defaults.Recovery.MaxRetries)
            },
            // Preserved like the rest: a full write (rotating the secret) must not reset the dependencies or the
            // stop timeout an operator chose, which the next configure-recovery would then push to the SCM.
            [ConfigKeys.Service.Name] = new JsonObject
            {
                [ConfigKeys.Service.StopTimeoutSeconds] = ExistingValue(
                    service, ConfigKeys.Service.StopTimeoutSeconds, defaults.Service.StopTimeoutSeconds),
                [ConfigKeys.Service.DelayedAutoStart] = ExistingValue(service, ConfigKeys.Service.DelayedAutoStart, defaults.Service.DelayedAutoStart),
                [ConfigKeys.Service.Dependencies] = ExistingString(service, ConfigKeys.Service.Dependencies)
            }
        };
    }

    private static JsonObject? ExistingObject(JsonObject? existing, string key) =>
        existing?[key] as JsonObject;

    // Preserve an existing Hardening:ProcessMitigations, else write the all-on mask. A level name written
    // by the previous build (Full / AllowNetworkImages / Off) is migrated to the digits with the same
    // effect - through the same helper the service uses at startup, so the two cannot disagree - rather
    // than reset to 111. Anything else that is not three 0/1 digits is replaced with 111, so a full write
    // repairs a value nothing can read instead of preserving it.
    private static string ExistingMitigations(JsonObject? hardening)
    {
        var value = ExistingString(hardening, ConfigKeys.Hardening.ProcessMitigations);
        if (MitigationMask.TryParse(value, out var mask) || MitigationMask.TryFromLegacyName(value, out mask))
        {
            return mask.ToString();
        }

        return MitigationMask.All.ToString();
    }

    /// <summary>The <c>Agent:Encoding</c> a new configuration is written with (issue #130).</summary>
    internal const string NewConfigEncoding = "UTF-8";

    // Agent:Encoding: a brand-new configuration (no existing Jenkins section) gets UTF-8; an existing one keeps
    // its value, and one written before the setting existed keeps the JVM default (empty) - the same value the
    // upgrade reconcile adds - so re-running update-secret over an old config does not change its encoding.
    private static string ExistingEncoding(JsonObject? existingJenkins, JsonObject? agent) =>
        existingJenkins is null ? NewConfigEncoding : ExistingString(agent, ConfigKeys.Agent.Encoding);

    // Preserve an existing enum setting (Connection:Method, Agent:PriorityClass) as written, else write the
    // default's name, so the enum binds to a valid value.
    private static string ExistingEnum<T>(JsonObject? existing, string key, T fallback) where T : struct, Enum
    {
        var value = ExistingString(existing, key);
        return string.IsNullOrEmpty(value) ? fallback.ToString() : value;
    }

    private static string ExistingString(JsonObject? existing, string key)
    {
        try
        {
            return existing?[key]?.GetValue<string>() ?? "";
        }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException)
        {
            // Wrong JSON type for this key in a hand-edited config — fall back rather than crash the write.
            return "";
        }
    }

    private static T ExistingValue<T>(JsonObject? existing, string key, T fallback) where T : struct
    {
        try
        {
            var node = existing?[key];
            if (node is JsonValue value && value.TryGetValue<string>(out var text))
            {
                // The configuration binder accepts "60" and "true" for a number/bool; GetValue<T> does not.
                try
                {
                    return (T)Convert.ChangeType(text.Trim(), typeof(T), System.Globalization.CultureInfo.InvariantCulture);
                }
                catch (Exception ex) when (ex is FormatException or InvalidCastException or OverflowException)
                {
                    return fallback;
                }
            }

            return node?.GetValue<T>() ?? fallback;
        }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException)
        {
            // e.g. "RetainedLogs": "three" in a hand-edited config — use the fallback instead of throwing.
            return fallback;
        }
    }

    private static string ProtectDpapi(string secret, DpapiScope scope)
    {
        var plainBytes = Encoding.UTF8.GetBytes(secret);
        var encrypted = ProtectedData.Protect(plainBytes, SecretResolver.DpapiEntropy, scope.ToProtectionScope());
        return Convert.ToBase64String(encrypted);
    }

    private static string StoreEnvironmentVariable(string secret, string name)
    {
        try
        {
            Environment.SetEnvironmentVariable(name, secret, EnvironmentVariableTarget.Machine);
        }
        catch (SecurityException ex)
        {
            throw new InvalidOperationException(
                "Setting a machine-level environment variable requires administrator privileges.", ex);
        }

        return name;
    }

    private static string StoreCredentialManager(string secret, string target)
    {
        try
        {
            CredentialManager.SaveCredentials(target, new NetworkCredential(CredUserName, secret));
        }
        catch (Exception ex) when (ex is not ArgumentException)
        {
            throw new InvalidOperationException(
                $"Failed to save credential to Windows Credential Manager target '{target}'. " +
                "Ensure the process has sufficient privileges.", ex);
        }

        return target;
    }
}

/// <summary>
/// Optional configuration fields for <see cref="SecretWriter.MergeConfig"/>. Each member is nullable;
/// a <c>null</c> member leaves that field unchanged in the existing appsettings.json.
/// </summary>
public sealed record ConfigMergeFields
{
    // Merge-only: a full write takes these three as its own arguments, and ignores them here (the interactive
    // flow may have re-asked the URL or Java path after a failed verification, so the parsed value is stale).
    public string? Url { get; init; }
    public string? AgentName { get; init; }
    public string? JavaPath { get; init; }

    public ConnectionMethod? Method { get; init; }
    public DpapiScope? DpapiScope { get; init; }
    public bool? ViaFile { get; init; }
    public string? CustomArguments { get; init; }
    public bool? SanitizeEnvironment { get; init; }
    public string? AllowedEnvironmentVariables { get; init; }
    public MitigationMask? ProcessMitigations { get; init; }
    public bool? DebugMode { get; init; }
    public bool? CompactLog { get; init; }
    public int? RetainedLogs { get; init; }
    public int? MaxRetries { get; init; }
    public int? StopTimeoutSeconds { get; init; }
    public bool? DelayedAutoStart { get; init; }
    public string? Dependencies { get; init; }

    public string? Proxy { get; init; }
    public string? ProxyBypass { get; init; }
    public string? ProxyUsername { get; init; }

    /// <summary>PLAINTEXT. Protected with the config's secret mode on its way into the file; never written as given.</summary>
    public string? ProxyPassword { get; init; }

    public bool? UseWindowsTrustStore { get; init; }
    public bool? UseConnectionProxy { get; init; }
    public bool? PassProxyCredentials { get; init; }

    // A record's compiler-generated PrintMembers - behind ToString(), and so behind any log line or assertion
    // message that formats this value - would print every property, the plaintext proxy password included.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append(nameof(ProxyPassword)).Append(" = ").Append(ProxyPassword is null ? "null" : SecretRedactor.Replacement)
            .Append(", ").Append(nameof(WebSocketHeaders)).Append(" = ")
            .Append(WebSocketHeaders is null ? "null" : SecretRedactor.Replacement)
            .Append(", ").Append(nameof(HttpPassword)).Append(" = ")
            .Append(HttpPassword is null ? "null" : SecretRedactor.Replacement);
        return true;
    }

    // Agent JVM runtime (issues #130/#131). An empty MaxHeap/Encoding is a real value here (the JVM default);
    // the CLI maps its "default" keyword to it, since an empty option value means "unset" there.
    public string? MaxHeap { get; init; }
    public bool? ExitOnOutOfMemory { get; init; }
    public bool? HeapDumpOnOutOfMemory { get; init; }
    public string? Encoding { get; init; }

    // Native remoting settings (#116/#117/#118/#123/#124/#132). Empty strings are real values (the default).
    public string? InternalDir { get; init; }
    public bool? FailIfWorkDirIsMissing { get; init; }
    public string? NoReconnectAfter { get; init; }
    public string? JarCacheDirectory { get; init; }
    public string? TempDirectory { get; init; }
    public string? HomeDirectory { get; init; }
    public string? Tunnel { get; init; }

    // Connection options (#114/#115/#120/#121/#127). Empty strings are real values (cleared).
    public string? CaCertificate { get; init; }

    /// <summary>PLAINTEXT, one <c>NAME=VALUE</c> per line. Protected like <see cref="ProxyPassword"/>.</summary>
    public string? WebSocketHeaders { get; init; }

    public string? Direct { get; init; }
    public string? InstanceIdentity { get; init; }
    public string? JnlpUrl { get; init; }
    public string? HttpUsername { get; init; }

    /// <summary>PLAINTEXT. Protected like <see cref="ProxyPassword"/>.</summary>
    public string? HttpPassword { get; init; }

    // Agent logging and resource controls (#125/#136) and the Remoting section (#119).
    public string? RemotingLogFile { get; init; }
    public string? LoggingConfig { get; init; }
    public AgentPriority? PriorityClass { get; init; }
    public int? JobMemoryLimitMb { get; init; }
    public int? CpuRatePercent { get; init; }
    public int? SocketTimeoutMs { get; init; }
    public bool? FailOnSocketTimeout { get; init; }
    public bool? DisableNioChannelHub { get; init; }
}
