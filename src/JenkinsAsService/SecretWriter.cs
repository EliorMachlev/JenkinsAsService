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
    /// Preserves existing fields (CustomArguments, DebugMode, CompactLog, MaxRetries, ExternalDllExeProtection, ...)
    /// if the file exists, and otherwise writes their defaults (<c>"All"</c> for ExternalDllExeProtection).
    /// <paramref name="optionalFields"/> then overrides any of them that were supplied - the same fields,
    /// with the same null-means-unchanged rule, as <see cref="MergeConfig"/>, so an option given on a full
    /// write is applied rather than parsed and dropped. Its <see cref="ConfigMergeFields.DpapiScope"/> is
    /// ignored in favour of <paramref name="dpapiScope"/>, which the secret was actually protected with.
    /// When <paramref name="serviceAccount"/> is supplied, the file is written with a protected DACL so that
    /// only SYSTEM, Administrators and that account can read it (no inherited Users access), from the moment
    /// it holds the secret. An account that cannot be resolved, or a DACL that cannot be set, refuses the
    /// write (<see cref="InvalidOperationException"/>) before anything is stored.
    /// </summary>
    /// <param name="secret">
    /// The agent secret, or null for none (an Ssh-mode write, #113): the stored one is then kept as it is when
    /// <paramref name="mode"/> and <paramref name="dpapiScope"/> are the ones it is stored under, else the value is
    /// left empty. An empty secret is never put in a store.
    /// </param>
    public static void WriteConfig(string basePath, string? secret, SecretMode mode,
        string server, string? agentName, string? javaPath,
        DpapiScope dpapiScope = DpapiScope.Machine, string? controllerCertThumbprint = null,
        string? serviceAccount = null, ConfigMergeFields? optionalFields = null,
        Func<Func<string?>, string?>? asIdentity = null)
    {
        // Each read or store of a protected value, and only those, runs under asIdentity when one is given
        // (--impersonate): the account's own DPAPI key and vault are the point, while the config file itself is
        // read and written by the elevated caller, since the service account cannot write the install folder.
        string? AsIdentity(Func<string?> step) => asIdentity is null ? step() : asIdentity(step);

        // Resolved first, so an account that cannot be resolved refuses the write before the secret is stored
        // anywhere (a pointer store such as an environment variable included).
        var security = OperatingSystem.IsWindows() && !string.IsNullOrWhiteSpace(serviceAccount)
            ? ConfigAclHardener.SecurityFor(serviceAccount)
            : null;

        // Read before the secret is stored: a config file the write refuses must not leave the secret behind in a
        // pointer store (an environment variable, Credential Manager, a TPM key).
        var configPath = ConfigPath(basePath);
        var existingRoot = ReadExistingRoot(configPath);
        var existingJenkins = existingRoot?[ConfigSectionName] as JsonObject;

        // A new value replaces the stored one, and a move to the system proxy or 'direct' discards the proxy
        // password: either way the stored value is not kept, so it need not (and, when unreadable, must not have
        // to) be reprotected. Read before the secret is stored too: an unreadable one refuses the write.
        var discardsCredentials = optionalFields?.Proxy is { } newProxy && ProxyCredentialRules.ProxyDiscardsCredentials(newProxy);
        var toReprotect = new List<(ProtectedSetting Setting, string Plain)>();
        foreach (var setting in ProtectedSetting.All)
        {
            var replaced = optionalFields is not null && setting.SuppliedValue(optionalFields) is not null;
            if (!replaced && !(setting == ProtectedSetting.ProxyPassword && discardsCredentials)
                && AsIdentity(() => ReadForReprotect(setting, existingJenkins, mode, dpapiScope)) is { } plain)
            {
                toReprotect.Add((setting, plain));
            }
        }

        var configSecret = secret is null
            ? KeptSecret(existingJenkins, mode, dpapiScope)
            : AsIdentity(() => ProcessSecret(secret, mode, dpapiScope, serviceAccount))!;
        var jenkins = BuildJenkinsSection(
            configSecret, mode, server, agentName, javaPath, dpapiScope, controllerCertThumbprint, existingJenkins);

        string Protect(ProtectedSetting setting, string plain) =>
            AsIdentity(() => ProcessProtected(setting, plain, mode, dpapiScope, serviceAccount))!;

        var configExisted = File.Exists(configPath);
        try
        {
            foreach (var (setting, plain) in toReprotect)
            {
                GetOrCreate(jenkins, ConfigKeys.Connection.Name)[setting.Key] = Protect(setting, plain);
            }

            if (optionalFields is not null)
            {
                ApplyFields(jenkins, WithoutWriteParameters(optionalFields), Protect);
            }

            WriteRoot(configPath, existingRoot, jenkins, security);
        }
        catch when (existingRoot is null && (configExisted || !File.Exists(configPath)))
        {
            // A first write that fails after storing values in a pointer store leaves no config naming them, so
            // neither a rollback's purge nor an uninstall would find them. An existing config still names its
            // stores (the same default names), so they are left to it - as is a file the write did put in place
            // before failing (setting its DACL): it names these stores. An empty file there before reads as no
            // config, and names nothing either.
            AsIdentity(() =>
            {
                RemoveUnwrittenStores(jenkins, mode);
                return null;
            });
            throw;
        }

        // A protected value this write cleared or discarded ("") no longer needs the store the writer put it in.
        AsIdentity(() =>
        {
            RemoveClearedStores(existingJenkins, jenkins);
            return null;
        });

        // Emit every schema key on a fresh install. BuildJenkinsSection covers the whole Jenkins schema, but not
        // the Telemetry section, which would otherwise be absent until an MSI upgrade ran the reconcile, and it
        // does not prune what the operator's file holds outside the schema. Reconcile here to the same POCO schema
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
        var existingJenkins = existingRoot?[ConfigSectionName] as JsonObject;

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
    public static void MergeConfig(string basePath, ConfigMergeFields fields,
        Func<Func<string?>, string?>? asIdentity = null)
    {
        var configPath = ConfigPath(basePath);
        var existingRoot = ReadExistingRoot(configPath);
        var jenkins = existingRoot?[ConfigSectionName] is JsonObject existingJenkins
            ? (JsonObject)existingJenkins.DeepClone()
            : new JsonObject();

        // A merge only writes the label; the stored secret and protected settings keep the scope they were
        // encrypted with. Relabelling Machine as User would claim a protection the secret does not have (and the
        // service would then fail to read it), so a scope change needs the full write that re-protects them.
        var secretSection = ExistingObject(jenkins, ConfigKeys.Secret.Name);
        if (fields.DpapiScope is { } newScope
            && InstalledConfig.ParseSecretMode(ExistingString(secretSection, ConfigKeys.Secret.Mode)) == SecretMode.Dpapi
            && StoredDpapiScope(secretSection) != newScope)
        {
            throw new InvalidOperationException(
                $"{ConfigKeys.Secret.ModePath} is Dpapi, so {ConfigKeys.Secret.Name}:{ConfigKeys.Secret.DpapiScope} "
                + "cannot be changed by a merge: the secret is encrypted with the current scope. Write the secret "
                + "again with --dpapi-scope (and --impersonate for User scope).");
        }

        ApplyFields(jenkins, fields, (setting, plain) => ProtectWithConfiguredMode(jenkins, setting, plain, asIdentity));
        WriteRoot(configPath, existingRoot, jenkins);

        // A cleared value's Credential Manager entry belongs to the identity that stored it, as on the full write.
        var existing = existingRoot?[ConfigSectionName] as JsonObject;
        string? Clear()
        {
            RemoveClearedStores(existing, jenkins);
            return null;
        }
        _ = asIdentity is null ? Clear() : asIdentity(Clear);
    }

    // WriteConfig takes these from its own parameters (the scope the secret was protected with, the server, the
    // agent name, the Java path), so the optional fields never override them.
    /// <summary>The values a full write takes as <see cref="WriteConfig"/> parameters that replace a stored value
    /// (null = keep it), for a preview to see what the write stores.</summary>
    internal readonly record struct FullWriteValues(string? AgentName, string? JavaPath, string? ControllerCertThumbprint);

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
    /// defaults alone); the write itself refuses such a file first (<see cref="ConfigReadProblem"/>). A value of the wrong type costs only its own section here,
    /// previewed at its defaults; the write itself is refused on it first (<see cref="PreviewTypeProblems"/>).
    /// </para>
    /// </summary>
    internal static ServiceSettings PreviewSettings(string basePath, ConfigMergeFields fields, bool fullWrite)
    {
        return Bind(PreviewJenkins(PreviewExistingRoot(basePath), fields, fullWrite));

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
    /// Every value of the wrong type (<see cref="ConfigValueTypes"/>) in the config as a write of
    /// <paramref name="fields"/> would leave it: in its <c>Jenkins</c> section as previewed by
    /// <see cref="PreviewSettings"/>, and in its <c>Telemetry</c> section, which writes keep as it is. A write keeps a
    /// mistyped value rather than replacing it with a default, so this is how such a value is refused before
    /// anything is written. One that this write replaces is not reported: for a full write that includes the values
    /// <see cref="WriteConfig"/> takes as parameters (<paramref name="write"/>), for a merge the caller puts its
    /// <c>--url</c>/<c>--agent-name</c>/<c>--java-path</c> in <paramref name="fields"/>.
    /// </summary>
    internal static IReadOnlyList<ConfigValueTypes.Problem> PreviewTypeProblems(string basePath, ConfigMergeFields fields,
        bool fullWrite, FullWriteValues write = default)
    {
        var existingRoot = PreviewExistingRoot(basePath);
        var root = new JsonObject
        {
            [ConfigSectionName] = PreviewJenkins(existingRoot, fields, fullWrite, write),
            [ConfigKeys.TelemetrySection] = existingRoot?[ConfigKeys.TelemetrySection]?.DeepClone(),
        };
        var configuration = new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(root.ToJsonString())))
            .Build();
        return ConfigValueTypes.Check(configuration);
    }

    // The config file as a preview starts from. One that cannot be read refuses the write itself
    // (ConfigReadProblem, checked first); the preview treats it as if there were none, so it never throws.
    private static JsonObject? PreviewExistingRoot(string basePath)
    {
        try
        {
            return ReadExistingRoot(ConfigPath(basePath));
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    // The Jenkins section a full write or a merge of `fields` would leave, in memory.
    private static JsonObject PreviewJenkins(JsonObject? existingRoot, ConfigMergeFields fields, bool fullWrite,
        FullWriteValues write = default)
    {
        var existing = existingRoot?[ConfigSectionName] as JsonObject;
        var jenkins = fullWrite
            ? BuildJenkinsSection(configSecret: "", SecretMode.Unprotected, server: "", write.AgentName,
                write.JavaPath, DpapiScope.Machine, write.ControllerCertThumbprint, existing)
            : (JsonObject?)existing?.DeepClone() ?? new JsonObject();
        ApplyFields(jenkins, fullWrite ? WithoutWriteParameters(fields) : fields, (_, _) => PreviewPlaceholder);
        return jenkins;
    }

    /// <summary>
    /// A merged protected value (proxy password, WebSocket headers, HTTP password) is protected exactly like the agent secret already in the file: with its
    /// <c>Secret:Mode</c> and <c>Secret:DpapiScope</c>. Refused when the file states no valid mode, rather than
    /// falling back to the enum default - which is <c>Unprotected</c>, i.e. plaintext. For TPM the key already
    /// exists and carries the service account's grant from the full write, so no account is needed here.
    /// </summary>
    private static string ProtectWithConfiguredMode(JsonObject jenkins, ProtectedSetting setting, string plain,
        Func<Func<string?>, string?>? asIdentity)
    {
        var secret = ExistingObject(jenkins, ConfigKeys.Secret.Name);
        if (InstalledConfig.ParseSecretMode(ExistingString(secret, ConfigKeys.Secret.Mode)) is not { } mode)
        {
            throw new InvalidOperationException(
                $"{setting.Path} can only be merged into a config that already has a valid "
                + $"{ConfigKeys.Secret.ModePath}: it is protected with the agent secret's mode. Write the full config first.");
        }

        var scope = StoredDpapiScope(secret);
        if (asIdentity is null && IsIdentityBound(mode, scope) && !(RunsAsLocalSystem() && CanReadAgentSecret(secret, mode, scope)))
        {
            // Stored in the caller's own vault or profile key, the service account could never read it back.
            // SYSTEM is let through only when it can read the agent secret itself, proof that the secret lives in
            // SYSTEM's store too (the installer's merges, run as SYSTEM right after its full write): a SYSTEM-run
            // tool merging over a secret written as another account would strand the password the same way.
            throw new InvalidOperationException(
                $"{setting.Path} is protected with {ConfigKeys.Secret.ModePath} {mode}"
                + (mode == SecretMode.Dpapi ? $" ({scope} scope)" : "")
                + ", which only the account that stores it can read. Merge it as the service account: add "
                + $"--impersonate --username ACCOUNT (password in JAS_IMPERSONATE_PASSWORD). Nothing was written.");
        }

        return asIdentity is null
            ? ProcessProtected(setting, plain, mode, scope, serviceAccount: null)
            : asIdentity(() => ProcessProtected(setting, plain, mode, scope, serviceAccount: null))!;
    }

    /// <summary>
    /// The stored <c>Secret:Mode</c> and <c>Secret:DpapiScope</c> of the config beside <paramref name="basePath"/>,
    /// or null for either when the file, the key or a valid value is not there.
    /// </summary>
    internal static (SecretMode? Mode, DpapiScope? Scope) StoredProtection(string basePath)
    {
        var secret = ExistingObject(ReadExistingRoot(ConfigPath(basePath))?[ConfigSectionName] as JsonObject,
            ConfigKeys.Secret.Name);
        return (InstalledConfig.ParseSecretMode(ExistingString(secret, ConfigKeys.Secret.Mode)),
            EnumNames.TryParse<DpapiScope>(ExistingString(secret, ConfigKeys.Secret.DpapiScope), out var scope) ? scope : null);
    }

    // A write with no secret keeps the stored value when it stays readable: the same mode and (for DPAPI) scope.
    private static string KeptSecret(JsonObject? existingJenkins, SecretMode mode, DpapiScope scope)
    {
        var secret = ExistingObject(existingJenkins, ConfigKeys.Secret.Name);
        var storedMode = InstalledConfig.ParseSecretMode(ExistingString(secret, ConfigKeys.Secret.Mode)) ?? SecretMode.Unprotected;
        var storedScope = EnumNames.TryParse<DpapiScope>(ExistingString(secret, ConfigKeys.Secret.DpapiScope), out var s)
            ? s : DpapiScope.Machine;
        return storedMode == mode && (mode != SecretMode.Dpapi || storedScope == scope)
            ? ExistingString(secret, ConfigKeys.Secret.Value) ?? string.Empty
            : string.Empty;
    }

    /// <summary>
    /// <c>Secret:DpapiScope</c> as the service reads it: Machine when absent, refused when present but not a scope
    /// (a typo or a number), rather than protecting a new value with a scope the file never named.
    /// </summary>
    private static DpapiScope StoredDpapiScope(JsonObject? secret)
    {
        var text = ExistingString(secret, ConfigKeys.Secret.DpapiScope);
        if (string.IsNullOrWhiteSpace(text))
        {
            return DpapiScope.Machine;
        }

        if (!EnumNames.TryParse<DpapiScope>(text, out var scope))
        {
            throw new InvalidOperationException(
                $"{ConfigKeys.Secret.Name}:{ConfigKeys.Secret.DpapiScope} is '{text}', which is not Machine or User.");
        }

        return scope;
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
    /// <summary>
    /// The stored value of <paramref name="setting"/> in plain text when the new mode or scope must protect it
    /// again, or null when it is absent or already protected as the write will leave it.
    /// </summary>
    private static string? ReadForReprotect(ProtectedSetting setting, JsonObject? existingJenkins,
        SecretMode mode, DpapiScope scope)
    {
        var existingConnection = ExistingObject(existingJenkins, ConfigKeys.Connection.Name);
        var existingSecret = ExistingObject(existingJenkins, ConfigKeys.Secret.Name);
        var stored = ExistingString(existingConnection, setting.Key);
        if (string.IsNullOrWhiteSpace(stored))
        {
            return null;
        }

        var oldModeText = ExistingString(existingSecret, ConfigKeys.Secret.Mode);
        var oldMode = SecretMode.Unprotected;
        if (!string.IsNullOrWhiteSpace(oldModeText)
            && !EnumNames.TryParse(oldModeText, out oldMode))
        {
            throw new InvalidOperationException(
                $"{setting.Path} is stored under an invalid {ConfigKeys.Secret.ModePath}, so it "
                + $"cannot be read to protect it with the new one. Supply it again ({setting.SupplyOption}).");
        }

        var oldScopeText = ExistingString(existingSecret, ConfigKeys.Secret.DpapiScope);
        var oldScope = DpapiScope.Machine;
        if (!string.IsNullOrWhiteSpace(oldScopeText) && !EnumNames.TryParse(oldScopeText, out oldScope))
        {
            throw new InvalidOperationException(
                $"{setting.Path} is stored under an invalid {ConfigKeys.Secret.DpapiScopePath}, so it "
                + $"cannot be read to protect it with the new one. Supply it again ({setting.SupplyOption}).");
        }
        if (oldMode == mode && (mode != SecretMode.Dpapi || oldScope == scope) && !IsIdentityBound(mode, scope))
        {
            return null;
        }

        try
        {
            return SecretResolver.ResolveValue(stored, oldMode, oldScope, setting.Path);
        }
        catch (Exception ex) when (ex is InvalidOperationException or CryptographicException)
        {
            throw new InvalidOperationException(
                $"{setting.Path} is protected with the previous {ConfigKeys.Secret.ModePath} and could "
                + $"not be read to protect it with the new one. Supply it again ({setting.SupplyOption}).", ex);
        }
    }

    /// <summary>
    /// Whether the current identity can read the stored agent secret: under an identity-bound mode, proof that
    /// it is the identity the secret was stored as.
    /// </summary>
    private static bool CanReadAgentSecret(JsonObject? secret, SecretMode mode, DpapiScope scope)
    {
        var stored = ExistingString(secret, ConfigKeys.Secret.Value);
        if (string.IsNullOrWhiteSpace(stored))
        {
            return false;
        }

        try
        {
            SecretResolver.ResolveValue(stored, mode, scope, ConfigKeys.Secret.ValuePath);
            return true;
        }
        catch (Exception ex) when (ex is InvalidOperationException or CryptographicException)
        {
            return false;
        }
    }

    private static bool RunsAsLocalSystem()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        return identity.User?.IsWellKnown(System.Security.Principal.WellKnownSidType.LocalSystemSid) == true;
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
        if (fields.ConnectionMode is { } connectionMode)
            GetOrCreate(jenkins, ConfigKeys.Connection.Name)[ConfigKeys.Connection.Mode] = connectionMode.ToString();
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
        if (fields.ExternalDllExeProtection is { } mitigations)
        {
            var hardening = GetOrCreate(jenkins, ConfigKeys.Hardening.Name);
            hardening[ConfigKeys.Hardening.ExternalDllExeProtection] = mitigations.ToString();
            hardening.Remove(ConfigKeys.Hardening.LegacyProcessMitigations);
        }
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
        if (fields.AutoUpdateJar is { } autoUpdateJar)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.AutoUpdateJar] = autoUpdateJar;
        if (fields.JarCheckIntervalMinutes is { } checkInterval)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.JarCheckIntervalMinutes] = checkInterval;
        if (fields.JarUpdateIdleMinutes is { } updateIdle)
            GetOrCreate(jenkins, ConfigKeys.Agent.Name)[ConfigKeys.Agent.JarUpdateIdleMinutes] = updateIdle;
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

        var (merged, added, removed) = ServiceSettingsNormalizer.NormalizeJson(existingJson, out var migrated);

        if (added.Count == 0 && removed.Count == 0 && !migrated)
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

    // The stores this write's pointer mode filled, read back from the section it built. Best-effort: the write's
    // own failure is what the caller reports.
    private static void RemoveUnwrittenStores(JsonObject jenkins, SecretMode mode)
    {
        if (mode is not (SecretMode.EnvironmentVariable or SecretMode.CredentialManager))
        {
            return;
        }

        SecretPurger.Purge(
            mode, ExistingString(ExistingObject(jenkins, ConfigKeys.Secret.Name), ConfigKeys.Secret.Value), Console.WriteLine);
        var connection = ExistingObject(jenkins, ConfigKeys.Connection.Name);
        foreach (var setting in ProtectedSetting.All)
        {
            if (!string.IsNullOrWhiteSpace(ExistingString(connection, setting.Key)))
            {
                SecretPurger.PurgeProtected(setting, mode, ExistingString(connection, setting.Key), Console.WriteLine);
            }
        }
    }

    // A pointer-mode value the write cleared left its variable or credential behind - a proxy password readable by
    // every local user, under EnvironmentVariable. Only the writer's own default names are removed: a custom name
    // is a store the operator manages.
    private static void RemoveClearedStores(JsonObject? existingJenkins, JsonObject jenkins)
    {
        var oldMode = InstalledConfig.ParseSecretMode(
            ExistingString(ExistingObject(existingJenkins, ConfigKeys.Secret.Name), ConfigKeys.Secret.Mode));
        if (oldMode is not (SecretMode.EnvironmentVariable or SecretMode.CredentialManager))
        {
            return;
        }

        var oldConnection = ExistingObject(existingJenkins, ConfigKeys.Connection.Name);
        var newConnection = ExistingObject(jenkins, ConfigKeys.Connection.Name);
        foreach (var setting in ProtectedSetting.All)
        {
            var oldPointer = ExistingString(oldConnection, setting.Key).Trim();
            var ownName = oldMode == SecretMode.EnvironmentVariable ? setting.EnvironmentVariable : setting.CredentialTarget;
            if (string.Equals(oldPointer, ownName, StringComparison.OrdinalIgnoreCase)
                && newConnection?[setting.Key] is JsonValue cleared
                && cleared.TryGetValue<string>(out var text) && text.Length == 0)
            {
                SecretPurger.PurgeProtected(setting, oldMode.Value, oldPointer, Console.WriteLine);
            }
        }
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

    // Rebuilds the root: every non-Jenkins top-level section is preserved, the Jenkins section replaced (and written
    // as "Jenkins", however the file spelt it).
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
                if (!string.Equals(kvp.Key, ConfigSectionName, StringComparison.OrdinalIgnoreCase))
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

    // The service's own JSON configuration provider skips comments and accepts trailing commas, so a file it runs on
    // is one every write must be able to read too. A repeated key is refused: which of its values the write would
    // keep is a guess, and the write rewrites the file with only one of them.
    private static readonly JsonDocumentOptions ConfigParseOptions = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        AllowDuplicateProperties = false,
    };

    // That provider also matches keys whatever their case, so a hand-written "jenkins" or "agent" is the Jenkins or
    // Agent section to the service and must be to every write: looked up case-sensitively, it was missed, and the
    // write added a second, canonically spelt one beside it, which the provider refuses as a repeated key (or a
    // full write rebuilt the section from defaults). Lookups on the parsed file, and on its clones, ignore case.
    private static readonly JsonNodeOptions ConfigNodeOptions = new() { PropertyNameCaseInsensitive = true };

    /// <summary>
    /// Why the config file in <paramref name="basePath"/> cannot be the base of a write, or null when it can (it is
    /// missing, empty, or a JSON object whose <c>Jenkins</c> section, if any, is an object). Every write refuses such a
    /// file (<see cref="ReadExistingRoot"/>): it may hold the secret and settings the write could not carry over. The
    /// message names the file, never its content.
    /// </summary>
    internal static string? ConfigReadProblem(string basePath)
    {
        try
        {
            ReadExistingRoot(ConfigPath(basePath));
            return null;
        }
        catch (InvalidOperationException ex)
        {
            return ex.Message;
        }
    }

    // Read the full existing config root to preserve user-customized fields
    // and any non-Jenkins top-level sections (e.g. Telemetry, Logging). Null when there is no config yet (no file, or
    // one holding only whitespace). A file that is there but cannot be read as a config refuses the write
    // (InvalidOperationException naming the file, never its content): it used to be overwritten, which threw away
    // the stored secret and every setting over a stray comma.
    private static JsonObject? ReadExistingRoot(string configPath)
    {
        if (!File.Exists(configPath))
        {
            return null;
        }

        string text;
        try
        {
            text = File.ReadAllText(configPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException(
                $"The config file {configPath} could not be read ({ex.GetType().Name}). {UnreadableAdvice}", ex);
        }

        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        JsonNode? node;
        string? caseVariant;
        try
        {
            using (var document = JsonDocument.Parse(text, ConfigParseOptions))
            {
                caseVariant = CaseVariantKey(document.RootElement, prefix: "");
            }

            node = JsonNode.Parse(text, ConfigNodeOptions, ConfigParseOptions);
        }
        catch (JsonException ex)
        {
            // The line only: the parser's message can quote the content, which may be the secret.
            var where = ex.LineNumber is { } line ? $" (line {line + 1})" : "";
            throw new InvalidOperationException(
                $"The config file {configPath} could not be parsed{where}: it must be valid JSON, with no key repeated. {UnreadableAdvice}", ex);
        }

        // Checked before anything is looked up: a case-insensitive object holding two such keys throws on first use.
        // The service's provider refuses the file too. Names the key's path, never a value.
        if (caseVariant is not null)
        {
            throw new InvalidOperationException(
                $"The config file {configPath} repeats the key {caseVariant} in a different case, which the service reads as the same key. {UnreadableAdvice}");
        }

        if (node is not JsonObject root)
        {
            throw new InvalidOperationException(
                $"The config file {configPath} does not hold a JSON object. {UnreadableAdvice}");
        }

        if (root[ConfigSectionName] is { } and not JsonObject)
        {
            throw new InvalidOperationException(
                $"The '{ConfigSectionName}' section of the config file {configPath} is not a JSON object. {UnreadableAdvice}");
        }

        return root;
    }

    // The Section:Key path of the first key that repeats an earlier one at its level in another case, or null.
    private static string? CaseVariantKey(JsonElement element, string prefix)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var property in element.EnumerateObject())
            {
                var path = prefix.Length == 0 ? property.Name : prefix + ":" + property.Name;
                if (!seen.Add(property.Name))
                {
                    return path;
                }

                if (CaseVariantKey(property.Value, path) is { } nested)
                {
                    return nested;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            var index = 0;
            foreach (var item in element.EnumerateArray())
            {
                if (CaseVariantKey(item, $"{prefix}:{index++}") is { } nested)
                {
                    return nested;
                }
            }
        }

        return null;
    }

    private const string UnreadableAdvice =
        "It was left as it is, as it may hold the secret and settings this write cannot carry over: fix or delete it, then run again.";

    // Builds the nested Jenkins section, preserving existing values - a mistyped one as written, for the type check
    // before the write to refuse (never silently replaced by its default). The keys come from
    // the POCO schema (ServiceSettingsNormalizer.Defaults), the same source the upgrade's reconcile uses, so a
    // setting added to ServiceSettings is carried here without a second list to keep in step (D2). Only what
    // differs from "keep the existing value, else the default" is spelled out in the overrides.
    internal static JsonObject BuildJenkinsSection(string configSecret, SecretMode mode,
        string server, string? agentName, string? javaPath, DpapiScope dpapiScope,
        string? controllerCertThumbprint, JsonObject? existingJenkins)
    {
        var fresh = existingJenkins is null;
        JsonNode? Existing(string section, string key) =>
            ExistingText(ExistingObject(existingJenkins, section), key);

        // path -> value, for the keys this method (not the operator's earlier config) decides.
        var overrides = new Dictionary<string, Func<JsonNode?>>(StringComparer.Ordinal)
        {
            [ConfigKeys.Connection.Name + ":" + ConfigKeys.Connection.Url] = () => server,
            [ConfigKeys.Connection.Name + ":" + ConfigKeys.Connection.AgentName] =
                () => agentName ?? Existing(ConfigKeys.Connection.Name, ConfigKeys.Connection.AgentName),
            [ConfigKeys.Connection.Name + ":" + ConfigKeys.Connection.ControllerCertThumbprint] =
                () => controllerCertThumbprint ?? Existing(ConfigKeys.Connection.Name, ConfigKeys.Connection.ControllerCertThumbprint),
            [ConfigKeys.Secret.Name + ":" + ConfigKeys.Secret.Value] = () => configSecret,
            [ConfigKeys.Secret.Name + ":" + ConfigKeys.Secret.Mode] = () => mode.ToString(),
            [ConfigKeys.Secret.Name + ":" + ConfigKeys.Secret.DpapiScope] = () => dpapiScope.ToString(),
            [ConfigKeys.Agent.Name + ":" + ConfigKeys.Agent.JavaPath] =
                () => javaPath ?? Existing(ConfigKeys.Agent.Name, ConfigKeys.Agent.JavaPath),
            [ConfigKeys.Agent.Name + ":" + ConfigKeys.Agent.Encoding] =
                () => ExistingEncoding(existingJenkins, ExistingObject(existingJenkins, ConfigKeys.Agent.Name)),
            // A brand-new config (no Jenkins section yet) gets the fresh-install defaults; an existing one keeps
            // its value, or the POCO default (off) when it predates the key - the same answer the upgrade's
            // reconcile gives, so re-running update-secret never flips what an existing agent trusts or proxies.
            [ConfigKeys.Agent.Name + ":" + ConfigKeys.Agent.UseWindowsTrustStore] = () => ExistingValue(
                ExistingObject(existingJenkins, ConfigKeys.Agent.Name), ConfigKeys.Agent.UseWindowsTrustStore,
                fresh ? FreshInstallUseWindowsTrustStore : new ServiceSettings().Agent.UseWindowsTrustStore),
            [ConfigKeys.Agent.Name + ":" + ConfigKeys.Agent.UseConnectionProxy] = () => ExistingValue(
                ExistingObject(existingJenkins, ConfigKeys.Agent.Name), ConfigKeys.Agent.UseConnectionProxy,
                fresh ? FreshInstallUseConnectionProxy : new ServiceSettings().Agent.UseConnectionProxy),
            [ConfigKeys.Hardening.Name + ":" + ConfigKeys.Hardening.ExternalDllExeProtection] =
                () => ExistingEdep(ExistingObject(existingJenkins, ConfigKeys.Hardening.Name)),
        };

        var result = new JsonObject();
        foreach (var (sectionName, sectionSchema) in ServiceSettingsNormalizer.Defaults(new ServiceSettings()))
        {
            if (sectionSchema is not JsonObject schema)
            {
                continue; // a top-level scalar: ServiceSettings has none
            }

            var existing = ExistingObject(existingJenkins, sectionName);
            var section = new JsonObject();
            foreach (var (key, defaultNode) in schema)
            {
                section[key] = overrides.TryGetValue(sectionName + ":" + key, out var value)
                    ? value()
                    : PreservedOrDefault(existing, key, defaultNode);
            }

            result[sectionName] = section;
        }

        return result;
    }

    // The existing value of `key`, else the default - what a key the existing config lacks binds to. A value not of
    // the default's type is kept as written (ExistingValue). An enum is a string with a non-empty default.
    private static JsonNode? PreservedOrDefault(JsonObject? existing, string key, JsonNode? defaultNode)
    {
        if (defaultNode is not JsonValue defaultValue)
        {
            return defaultNode?.DeepClone();
        }

        switch (defaultValue.GetValueKind())
        {
            case JsonValueKind.True:
            case JsonValueKind.False:
                return ExistingValue(existing, key, defaultValue.GetValue<bool>());
            case JsonValueKind.Number:
                return ExistingValue(existing, key, defaultValue.GetValue<int>());
            default:
                // A string or an enum. A list or object is kept as written, as for the other types: the type
                // check before the write refuses it, as the service does at start. Replaced by the default, a
                // malformed Connection:Method was silently rewritten as Auto.
                return ExistingText(existing, key) is { } kept && (kept is not JsonValue || kept.GetValue<string>().Length > 0)
                    ? kept
                    : defaultValue.GetValue<string>();
        }
    }

    // ExistingString, except that a list or object is returned as written instead of read as empty.
    private static JsonNode? ExistingText(JsonObject? existing, string key) =>
        existing?[key] is JsonObject or JsonArray ? existing[key]!.DeepClone() : ExistingString(existing, key);

    private static JsonObject? ExistingObject(JsonObject? existing, string key) =>
        existing?[key] as JsonObject;

    // Preserve an existing Hardening:ExternalDllExeProtection (or its earlier name, ProcessMitigations) in its canonical named form, else write All. A value an
    // earlier build wrote (three digits, or a level name) is migrated to the names with the same effect - through
    // the same helper the service uses at startup, so the two cannot disagree. Anything else is kept as written, so
    // the write is refused on it (PreviewTypeProblems) instead of silently resetting it.
    private static JsonNode? ExistingEdep(JsonObject? hardening)
    {
        var key = hardening is not null && !hardening.ContainsKey(ConfigKeys.Hardening.ExternalDllExeProtection)
                  && hardening.ContainsKey(ConfigKeys.Hardening.LegacyProcessMitigations)
            ? ConfigKeys.Hardening.LegacyProcessMitigations
            : ConfigKeys.Hardening.ExternalDllExeProtection;
        if (hardening?[key] is { } kept && kept is JsonObject or JsonArray)
        {
            return kept.DeepClone();
        }

        var value = ExistingString(hardening, key);
        if (value.Length == 0)
        {
            return ExternalDllExeProtectionMask.All.ToString();
        }

        return ExternalDllExeProtectionMask.TryParse(value, out var mask) || ExternalDllExeProtectionMask.TryFromLegacy(value, out mask)
            ? mask.ToString()
            : value;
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

    // A number or true/false where text is expected binds as its text ("CustomArguments": 123 is "123"), so it is
    // kept as that text rather than dropped. A list or object binds as nothing, so it reads as empty.
    private static string ExistingString(JsonObject? existing, string key) => existing?[key] switch
    {
        JsonValue value when value.TryGetValue<string>(out var text) => text,
        JsonValue value when value.GetValueKind() is JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False
            => value.ToJsonString(),
        _ => "",
    };

    // The existing value of `key` as a T (the binder's "60" and "true" included), or `fallback` when the key is absent
    // or null. A value that is present but not a T ("three" for a number, 7.5, a list) is kept exactly as written,
    // never replaced by the default: the type check before every write (UpdateSecretPreflight.CheckTypesBeforeWrite)
    // refuses it by name, as the service does at start.
    private static JsonNode? ExistingValue<T>(JsonObject? existing, string key, T fallback) where T : struct
    {
        var node = existing?[key];
        if (node is null)
        {
            return ToNode(fallback);
        }

        if (node is JsonValue value)
        {
            if (value.GetValueKind() is not JsonValueKind.String && value.TryGetValue<T>(out var typed))
            {
                return ToNode(typed);
            }

            if (value.TryGetValue<string>(out var text))
            {
                try
                {
                    return ToNode((T)Convert.ChangeType(text.Trim(), typeof(T), System.Globalization.CultureInfo.InvariantCulture));
                }
                catch (Exception ex) when (ex is FormatException or InvalidCastException or OverflowException)
                {
                    // Not a T: kept as written, below.
                }
            }
        }

        return node.DeepClone();

        static JsonNode ToNode(T v) => v switch
        {
            bool b => JsonValue.Create(b),
            int i => JsonValue.Create(i),
            _ => throw new NotSupportedException($"{typeof(T).Name} is not a settings value type."),
        };
    }

    private static string ProtectDpapi(string secret, DpapiScope scope)
    {
        var plainBytes = Encoding.UTF8.GetBytes(secret);
        try
        {
            var encrypted = ProtectedData.Protect(plainBytes, SecretResolver.DpapiEntropy, scope.ToProtectionScope());
            return Convert.ToBase64String(encrypted);
        }
        catch (CryptographicException ex)
        {
            // A refused write, reported like the others; e.g. User scope for an account whose DPAPI keys are not
            // available. The message names the scope, never the value.
            throw new InvalidOperationException($"DPAPI ({scope} scope) could not protect the value: {ex.Message}", ex);
        }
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
        catch (ArgumentException ex)
        {
            // AdysTech refuses a blob over Credential Manager's 2560-byte limit (about 1280 characters).
            throw new InvalidOperationException(
                $"The value cannot be saved to Windows Credential Manager target '{target}': {ex.Message} " +
                "Use another Secret:Mode for a value this long.", ex);
        }
        catch (Exception ex)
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

    /// <summary><c>Connection:Mode</c> (#113). Not <c>Secret:Mode</c>, which a full write takes as its own argument.</summary>
    public ConnectionMode? ConnectionMode { get; init; }
    public ConnectionMethod? Method { get; init; }
    public DpapiScope? DpapiScope { get; init; }
    public bool? ViaFile { get; init; }
    public string? CustomArguments { get; init; }
    public bool? SanitizeEnvironment { get; init; }
    public string? AllowedEnvironmentVariables { get; init; }
    public ExternalDllExeProtectionMask? ExternalDllExeProtection { get; init; }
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
    public bool? AutoUpdateJar { get; init; }
    public int? JarCheckIntervalMinutes { get; init; }
    public int? JarUpdateIdleMinutes { get; init; }
    public int? SocketTimeoutMs { get; init; }
    public bool? FailOnSocketTimeout { get; init; }
    public bool? DisableNioChannelHub { get; init; }
}
