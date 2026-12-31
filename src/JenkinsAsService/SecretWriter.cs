// Copyright (c) 2024 All rights reserved

using System.Collections.Immutable;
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

    /// <summary>
    /// Stores the agent secret with <paramref name="mode"/>, then writes appsettings.json (format version 2, #190).
    /// Every setting the existing file holds is kept; <paramref name="optionalFields"/> then overrides any of them
    /// that were supplied - the same fields, with the same null-means-unchanged rule, as <see cref="MergeConfig"/>,
    /// so an option given on a full write is applied rather than parsed and dropped. Its
    /// <see cref="ConfigMergeFields.DpapiScope"/> is ignored in favour of <paramref name="dpapiScope"/>, which the
    /// secret was actually protected with. The file is written sparse: a value equal to its release default is left
    /// out, so a default changed by a later release reaches the agent, and a key no setting has is dropped.
    /// When <paramref name="serviceAccount"/> is supplied, the file is written with a protected DACL so that
    /// only SYSTEM, Administrators and that account can read it (no inherited Users access), from the moment
    /// it holds the secret. An account that cannot be resolved, or a DACL that cannot be set, refuses the
    /// write (<see cref="InvalidOperationException"/>) before anything is stored.
    /// </summary>
    /// <param name="secret">
    /// The agent secret, or null for none (an Ssh-mode write, #113): the stored one is then kept as it is when
    /// it is stored with <paramref name="mode"/> and <paramref name="dpapiScope"/>, else the value is left
    /// empty. An empty secret is never put in a store.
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

        // A new value replaces the stored one, and a move to the system proxy or 'direct' discards the proxy
        // password: either way the stored value is not kept, so it need not (and, when unreadable, must not have
        // to) be reprotected. Read before the secret is stored too: an unreadable one refuses the write.
        var discardsCredentials = optionalFields?.Proxy is { } newProxy && ProxyCredentialRules.ProxyDiscardsCredentials(newProxy);
        var toReprotect = new List<(ProtectedSetting Setting, string Plain)>();
        foreach (var setting in ProtectedSetting.All)
        {
            var replaced = optionalFields is not null && setting.SuppliedValue(optionalFields) is not null;
            if (!replaced && !(setting == ProtectedSetting.ProxyPassword && discardsCredentials)
                && AsIdentity(() => ReadForReprotect(setting, existingRoot, mode, dpapiScope)) is { } plain)
            {
                toReprotect.Add((setting, plain));
            }
        }

        var configSecret = secret is null
            ? KeptSecret(existingRoot, mode, dpapiScope)
            : secret.Length == 0
                ? ""
                : SecretReference.Format(mode, dpapiScope,
                    AsIdentity(() => ProcessSecret(secret, mode, dpapiScope, serviceAccount))!);
        var root = BuildRoot(configSecret, server, agentName, javaPath, controllerCertThumbprint, existingRoot);

        string Protect(ProtectedSetting setting, string plain) => SecretReference.Format(mode, dpapiScope,
            AsIdentity(() => ProcessProtected(setting, plain, mode, dpapiScope, serviceAccount))!);

        var configExisted = File.Exists(configPath);
        try
        {
            foreach (var (setting, plain) in toReprotect)
            {
                ConfigSchema.Set(root, setting.Path, Protect(setting, plain));
            }

            if (optionalFields is not null)
            {
                ApplyFields(root, WithoutWriteParameters(optionalFields), Protect);
            }

            WriteRoot(configPath, root, security);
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
                RemoveUnwrittenStores(root);
                return null;
            });
            throw;
        }

        // A protected value this write cleared or discarded no longer needs the store the writer put it in.
        AsIdentity(() =>
        {
            RemoveClearedStores(existingRoot, root);
            return null;
        });
    }

    /// <summary>
    /// Surgically sets <c>Folders:Data</c> in appsettings.json, preserving every other setting. Used by the
    /// installer's second custom action (the value can't be appended to the main <c>WriteConfig</c> command without
    /// exceeding the MSI 255-char custom-action limit). Creates the file if absent.
    /// </summary>
    public static void SetDataDirectory(string basePath, string dataDirectory)
    {
        var configPath = ConfigPath(basePath);
        var root = ReadExistingRoot(configPath) ?? new JsonObject();
        ConfigSchema.Set(root, ConfigKeys.Folders.DataPath, dataDirectory);
        WriteRoot(configPath, root);
    }

    /// <summary>
    /// Surgically merges the supplied optional fields into appsettings.json. Every field not supplied (null) - and
    /// the already-written secret - is preserved verbatim. Used by the installer's advanced custom actions. The
    /// file's existing ACL is preserved (<see cref="ConfigFileWriter"/> replaces it in place).
    /// </summary>
    public static void MergeConfig(string basePath, ConfigMergeFields fields,
        Func<Func<string?>, string?>? asIdentity = null)
    {
        var configPath = ConfigPath(basePath);
        var existingRoot = ReadExistingRoot(configPath);
        var root = (JsonObject?)existingRoot?.DeepClone() ?? new JsonObject();

        // A merge stores nothing again: the stored secret and protected settings keep the scope they were
        // encrypted with, and the scope is part of each stored value (dpapi: / dpapi-user:). Asking for another one
        // needs the full write that re-protects them.
        var secret = StoredSecret(root);
        if (fields.DpapiScope is { } newScope && secret is { Mode: SecretMode.Dpapi, IsEmpty: false }
            && secret.Scope != newScope)
        {
            throw new InvalidOperationException(
                $"The agent secret ({ConfigKeys.Secret}) is protected with DPAPI {secret.Scope} scope, so the scope "
                + "cannot be changed by a merge: the secret is encrypted with it. Write the secret again with "
                + "--dpapi-scope (and --impersonate for User scope).");
        }

        ApplyFields(root, fields, (setting, plain) => ProtectWithConfiguredMode(root, setting, plain, asIdentity));
        WriteRoot(configPath, root);

        // A cleared value's Credential Manager entry belongs to the identity that stored it, as on the full write.
        string? Clear()
        {
            RemoveClearedStores(existingRoot, root);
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
    /// (<see cref="WriteConfig"/>) or a merge (<see cref="MergeConfig"/>), applied to the file as it is now exactly as
    /// those methods apply them, but in memory. Nothing is written and no secret is stored: a protected value
    /// supplied in <paramref name="fields"/> is previewed as a placeholder (present, or empty when cleared), and a
    /// stored one keeps its stored form. The cross-field rules a write can break are judged against this, so they
    /// see what will be written.
    /// <para>
    /// A file that cannot be read is previewed as if there were no config yet (the supplied values and the release
    /// defaults alone); the write itself refuses such a file first (<see cref="ConfigReadProblem"/>). A value of the
    /// wrong type costs only its own group here, previewed at its defaults; the write itself is refused on it first
    /// (<see cref="PreviewTypeProblems"/>).
    /// </para>
    /// </summary>
    internal static ServiceSettings PreviewSettings(string basePath, ConfigMergeFields fields, bool fullWrite)
    {
        var data = JenkinsConfigFile.Flatten(PreviewRoot(PreviewExistingRoot(basePath), fields, fullWrite));
        try
        {
            return Section(data).Get<ServiceSettings>() ?? new ServiceSettings();
        }
        catch (InvalidOperationException)
        {
            // A value the binder cannot convert: bind group by group, so it costs only its own group.
            var settings = new ServiceSettings();
            foreach (var group in data.Keys.Select(TopKey).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                var part = Section(data.Where(kv => string.Equals(TopKey(kv.Key), group, StringComparison.OrdinalIgnoreCase)));
                try
                {
                    _ = part.Get<ServiceSettings>();
                    part.Bind(settings);
                }
                catch (InvalidOperationException)
                {
                    // Left at its defaults.
                }
            }

            return settings;
        }

        static IConfigurationSection Section(IEnumerable<KeyValuePair<string, string?>> values) =>
            new ConfigurationBuilder().AddInMemoryCollection(values).Build().GetSection(ConfigKeys.Section);

        // "Jenkins:Proxy:Url" -> "Proxy".
        static string TopKey(string key) => key.Split(':')[1];
    }

    /// <summary>
    /// Every value of the wrong type (<see cref="ConfigValueTypes"/>) in the config as a write of
    /// <paramref name="fields"/> would leave it, as previewed by <see cref="PreviewSettings"/>. A write keeps a
    /// mistyped value rather than replacing it with a default, so this is how such a value is refused before
    /// anything is written. One that this write replaces is not reported: for a full write that includes the values
    /// <see cref="WriteConfig"/> takes as parameters (<paramref name="write"/>), for a merge the caller puts its
    /// <c>--url</c>/<c>--agent-name</c>/<c>--java-path</c> in <paramref name="fields"/>.
    /// </summary>
    internal static IReadOnlyList<ConfigValueTypes.Problem> PreviewTypeProblems(string basePath, ConfigMergeFields fields,
        bool fullWrite, FullWriteValues write = default)
    {
        var root = PreviewRoot(PreviewExistingRoot(basePath), fields, fullWrite, write);
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(JenkinsConfigFile.Flatten(root))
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

    // The settings a full write or a merge of `fields` would leave, in memory.
    private static JsonObject PreviewRoot(JsonObject? existingRoot, ConfigMergeFields fields, bool fullWrite,
        FullWriteValues write = default)
    {
        var root = fullWrite
            ? BuildRoot(configSecret: KeptSecretText(existingRoot), server: "", write.AgentName, write.JavaPath,
                write.ControllerCertThumbprint, existingRoot)
            : (JsonObject?)existingRoot?.DeepClone() ?? new JsonObject();
        ApplyFields(root, fullWrite ? WithoutWriteParameters(fields) : fields, (_, _) => PreviewPlaceholder);
        return root;
    }

    /// <summary>
    /// A merged protected value (proxy password, WebSocket headers, HTTP password) is protected exactly like the
    /// agent secret already in the file: with the scheme of its stored value. A config with no agent secret (an Ssh
    /// agent) takes the scheme of another protected value it holds, else machine-scope DPAPI - never plaintext. For
    /// TPM the key already exists and carries the service account's grant from the full write, so no account is
    /// needed here.
    /// </summary>
    private static string ProtectWithConfiguredMode(JsonObject root, ProtectedSetting setting, string plain,
        Func<Func<string?>, string?>? asIdentity)
    {
        var (mode, scope, secret) = ConfiguredProtection(root);
        if (asIdentity is null && IsIdentityBound(mode, scope)
            && !(RunsAsLocalSystem() && secret is not null && CanRead(secret.Value)))
        {
            // Stored in the caller's own vault or profile key, the service account could never read it back.
            // SYSTEM is let through only when it can read the agent secret itself, proof that the secret lives in
            // SYSTEM's store too (the installer's merges, run as SYSTEM right after its full write): a SYSTEM-run
            // tool merging over a secret written as another account would strand the password the same way.
            throw new InvalidOperationException(
                $"{setting.Path} is protected like the agent secret, with {mode}"
                + (mode == SecretMode.Dpapi ? $" ({scope} scope)" : "")
                + ", which only the account that stores it can read. Merge it as the service account: add "
                + $"--impersonate --username ACCOUNT (password in JAS_IMPERSONATE_PASSWORD). Nothing was written.");
        }

        string Store() => SecretReference.Format(mode, scope,
            ProcessProtected(setting, plain, mode, scope, serviceAccount: null));
        return asIdentity is null ? Store() : asIdentity(Store)!;
    }

    // The protection a merged value is stored with, and the stored agent secret when it names it.
    private static (SecretMode Mode, DpapiScope Scope, SecretReference? Secret) ConfiguredProtection(JsonObject root)
    {
        if (StoredSecret(root) is { IsEmpty: false } secret)
        {
            return (secret.Mode, secret.Scope, secret);
        }

        foreach (var setting in ProtectedSetting.All)
        {
            if (SecretReference.Parse(StringAt(root, setting.Path)) is { IsEmpty: false } other)
            {
                return (other.Mode, other.Scope, null);
            }
        }

        return (SecretMode.Dpapi, DpapiScope.Machine, null);
    }

    /// <summary>
    /// The protection of the agent secret in the config beside <paramref name="basePath"/>, read from the scheme of
    /// its stored value; null for both when the file or a secret is not there.
    /// </summary>
    internal static (SecretMode? Mode, DpapiScope? Scope) StoredProtection(string basePath)
    {
        var root = ReadExistingRoot(ConfigPath(basePath));
        return root is not null && StoredSecret(root) is { IsEmpty: false } secret
            ? (secret.Mode, secret.Scope)
            : (null, null);
    }

    private static SecretReference StoredSecret(JsonObject? root) => SecretReference.Parse(StringAt(root, ConfigKeys.Secret));

    // The stored secret as written, for a preview, which keeps it.
    private static string KeptSecretText(JsonObject? root) => StringAt(root, ConfigKeys.Secret);

    // A write with no secret keeps the stored value when it stays readable: the same mode and (for DPAPI) scope.
    private static string KeptSecret(JsonObject? existingRoot, SecretMode mode, DpapiScope scope)
    {
        var stored = StoredSecret(existingRoot);
        return !stored.IsEmpty && stored.Mode == mode && (mode != SecretMode.Dpapi || stored.Scope == scope)
            ? KeptSecretText(existingRoot)
            : string.Empty;
    }

    /// <summary>
    /// A full write that changes the protection without supplying a new value for a <see cref="ProtectedSetting"/>
    /// would otherwise preserve a value protected the OLD way, which is not what the operator asked for. So the old
    /// value is unprotected and protected again the new way; when that is impossible (decryptable only by another
    /// identity, say) the write is refused with what to do, instead of storing a dead credential. As with the agent
    /// secret, a value left in an old pointer store (env var, Credential Manager) stays there.
    /// <para>
    /// An identity-bound store (Credential Manager, user-scope DPAPI) is never kept as is, even under the same
    /// protection: this write may run as another identity (<c>--impersonate</c>), whose vault or profile does not
    /// hold the password. It is read and stored again as the writing identity, and refused when that identity
    /// cannot read it.
    /// </para>
    /// Returns the stored value in plain text when it must be protected again, or null when it is absent or already
    /// protected as the write will leave it.
    /// </summary>
    private static string? ReadForReprotect(ProtectedSetting setting, JsonObject? existingRoot,
        SecretMode mode, DpapiScope scope)
    {
        var stored = SecretReference.Parse(StringAt(existingRoot, setting.Path));
        if (stored.IsEmpty)
        {
            return null;
        }

        if (stored.Mode == mode && (mode != SecretMode.Dpapi || stored.Scope == scope) && !IsIdentityBound(mode, scope))
        {
            return null;
        }

        try
        {
            return SecretResolver.ResolveValue(stored.Payload, stored.Mode, stored.Scope, setting.Path);
        }
        catch (Exception ex) when (ex is InvalidOperationException or CryptographicException)
        {
            throw new InvalidOperationException(
                $"{setting.Path} is protected with {stored.Mode} and could not be read to protect it with "
                + $"{mode}. Supply it again ({setting.SupplyOption}).", ex);
        }
    }

    /// <summary>
    /// Whether the current identity can read a stored value: under an identity-bound protection, proof that it is
    /// the identity the value was stored as.
    /// </summary>
    private static bool CanRead(SecretReference stored)
    {
        try
        {
            SecretResolver.ResolveValue(stored.Payload, stored.Mode, stored.Scope, ConfigKeys.Secret);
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

    // The one statement of where each optional field lives and in what form, shared by MergeConfig and WriteConfig.
    // protect turns a plaintext protected value into what is stored (scheme included).
    private static void ApplyFields(JsonObject root, ConfigMergeFields fields, Func<ProtectedSetting, string, string> protect)
    {
        // An empty string is "default" (#190): the key is removed, so the release default applies.
        void Put(string path, JsonNode? value) =>
            ConfigSchema.Set(root, path, value is JsonValue v && v.TryGetValue<string>(out var text) && text.Length == 0 ? null : value);

        if (fields.Url is { } url)
            Put(ConfigKeys.Url, url);
        if (fields.AgentName is { } agentName)
            Put(ConfigKeys.AgentName, agentName);
        if (fields.JavaPath is { } javaPath)
            Put(ConfigKeys.Jvm.PathPath, javaPath);
        if (fields.ConnectionMode is { } connectionMode)
            Put(ConfigKeys.Mode, connectionMode.ToString());
        if (fields.Method is { } method)
            Put(ConfigKeys.Inbound.MethodPath, method.ToString());
        PutSwitch(fields, nameof(fields.ViaFile), fields.ViaFile, ConfigKeys.Inbound.SecretViaFilePath, Put);
        if (fields.CustomArguments is { } customArgs)
            Put(ConfigKeys.Remoting.ArgumentsPath, ConfigFormatUpgrade.ArgumentList(JsonValue.Create(customArgs)));
        PutSwitch(fields, nameof(fields.SanitizeEnvironment), fields.SanitizeEnvironment, ConfigKeys.Environment.SanitizePath, Put);
        if (fields.AllowedEnvironmentVariables is { } allowed)
            Put(ConfigKeys.Environment.AllowedPath, ConfigFormatUpgrade.SeparatedList(JsonValue.Create(allowed)));
        if (fields.ExternalDllExeProtection is { } mitigations)
            Put(ConfigKeys.ExternalDllExeProtection, mitigations.ToString());
        if (fields.DebugMode is { } debug)
            Put(ConfigKeys.Logging.LevelPath, (debug ? ServiceLogLevel.Debug : ServiceLogLevel.Information).ToString());
        else if (fields.Defaulted.Contains(nameof(fields.DebugMode)))
            Put(ConfigKeys.Logging.LevelPath, "");
        PutSwitch(fields, nameof(fields.CompactLog), fields.CompactLog, ConfigKeys.Logging.CompactPath, Put);
        if (fields.RetainedLogs is { } retained)
            Put(ConfigKeys.Logging.RetainedPath, retained);
        if (fields.MaxRetries is { } maxRetries)
            Put(ConfigKeys.Recovery.MaxRetriesPath, maxRetries);
        if (fields.StopTimeoutSeconds is { } stopTimeout)
            Put(ConfigKeys.Service.StopTimeoutPath, Duration.FromSeconds(stopTimeout).ToString());
        PutSwitch(fields, nameof(fields.DelayedAutoStart), fields.DelayedAutoStart, ConfigKeys.Service.DelayedAutoStartPath, Put);
        if (fields.Dependencies is { } dependencies)
            Put(ConfigKeys.Service.DependenciesPath, List(dependencies));
        if (fields.Proxy is { } proxy)
        {
            Put(ConfigKeys.Proxy.UrlPath, proxy);
            if (ProxyCredentialRules.ProxyDiscardsCredentials(proxy))
            {
                // Moving to the system proxy or 'direct' ends the credentials: they have no meaning there and the
                // cross-field rule would refuse the config. Values supplied in this same write are applied
                // below, and then refused by that rule.
                Put(ConfigKeys.Proxy.UsernamePath, "");
                Put(ConfigKeys.Proxy.PasswordPath, "");
                Put(ConfigKeys.Proxy.PassCredentialsPath, false);
            }
        }
        if (fields.ProxyBypass is { } bypass)
            Put(ConfigKeys.Proxy.BypassPath, ConfigFormatUpgrade.SeparatedList(JsonValue.Create(bypass)));
        if (fields.ProxyUsername is { } proxyUsername)
            Put(ConfigKeys.Proxy.UsernamePath, proxyUsername);
        if (fields.TrustStoreType is { } trustStoreType)
            Put(ConfigKeys.TrustStore.TypePath, trustStoreType);
        if (fields.TrustStorePath is { } trustStorePath)
            Put(ConfigKeys.TrustStore.PathPath, trustStorePath);
        PutSwitch(fields, nameof(fields.UseConnectionProxy), fields.UseConnectionProxy, ConfigKeys.Proxy.ForAgentPath, Put);
        if (fields.PassProxyCredentials is { } passCredentials)
        {
            // A move to the system proxy or 'direct' ends the opt-in with the credentials, even when this same
            // write asks for it: kept, it would silently re-arm for the next explicit proxy given credentials.
            var discarded = fields.Proxy is { } written && ProxyCredentialRules.ProxyDiscardsCredentials(written);
            Put(ConfigKeys.Proxy.PassCredentialsPath, passCredentials && !discarded);
        }
        else if (fields.Defaulted.Contains(nameof(fields.PassProxyCredentials)))
        {
            Put(ConfigKeys.Proxy.PassCredentialsPath, "");
        }
        if (fields.MaxHeap is { } maxHeap)
            Put(ConfigKeys.Jvm.MaxHeapPath, maxHeap);
        if (fields.ExitOnOutOfMemory is not null || fields.HeapDumpOnOutOfMemory is not null
            || fields.Defaulted.Contains(nameof(fields.ExitOnOutOfMemory))
            || fields.Defaulted.Contains(nameof(fields.HeapDumpOnOutOfMemory)))
            Put(ConfigKeys.Jvm.OnOutOfMemoryPath, OutOfMemory(root, fields) is { } onOutOfMemory ? onOutOfMemory.ToString() : "");
        if (fields.Encoding is { } encoding)
            Put(ConfigKeys.Jvm.EncodingPath, encoding);
        if (fields.InternalDir is { } internalDir)
            Put(ConfigKeys.Folders.InternalPath, internalDir);
        PutSwitch(fields, nameof(fields.FailIfWorkDirIsMissing), fields.FailIfWorkDirIsMissing, ConfigKeys.Remoting.FailIfWorkDirIsMissingPath, Put);
        if (fields.NoReconnectAfter is { } noReconnectAfter)
            Put(ConfigKeys.Remoting.NoReconnectAfterPath, noReconnectAfter);
        if (fields.JarCacheDirectory is { } jarCache)
            Put(ConfigKeys.Folders.JarCachePath, jarCache);
        if (fields.TempDirectory is { } tempDirectory)
            Put(ConfigKeys.Folders.TempPath, tempDirectory);
        if (fields.HomeDirectory is { } homeDirectory)
            Put(ConfigKeys.Folders.HomePath, homeDirectory);
        if (fields.Tunnel is { } tunnel)
            Put(ConfigKeys.Inbound.TunnelPath, tunnel);
        ApplyConnectionOptions(root, fields, protect);
        ApplyAgentOptions(root, fields);
    }

    // An on/off member: its value, or "" (remove the key) when it was given as "default"; nothing when not given.
    private static void PutSwitch(ConfigMergeFields fields, string name, bool? value, string path,
        Action<string, JsonNode?> put)
    {
        if (value is { } on)
            put(path, on);
        else if (fields.Defaulted.Contains(name))
            put(path, "");
    }

    private static JsonArray List(IEnumerable<string> items) =>
        new([.. items.Select(item => (JsonNode?)JsonValue.Create(item))]);

    // The two out-of-memory switches of the CLI as the one choice the file holds; a switch not given keeps its
    // current state, and a switch given as "default" takes its part of the release default. Null (remove the key,
    // so the release default applies) when neither switch holds a value of its own: both "default", or one
    // "default" and the other not given while the file has no value either.
    private static OutOfMemoryAction? OutOfMemory(JsonObject root, ConfigMergeFields fields)
    {
        var stored = ConfigSchema.Find(root, ConfigKeys.Jvm.OnOutOfMemoryPath) is { } node
                     && EnumNames.TryParse<OutOfMemoryAction>(ConfigSchema.ScalarText(node), out var parsed)
            ? parsed
            : (OutOfMemoryAction?)null;
        var releaseDefault = new JvmSettings().OnOutOfMemory;
        var exitDefaulted = fields.Defaulted.Contains(nameof(fields.ExitOnOutOfMemory));
        var dumpDefaulted = fields.Defaulted.Contains(nameof(fields.HeapDumpOnOutOfMemory));
        if (fields.ExitOnOutOfMemory is null && fields.HeapDumpOnOutOfMemory is null
            && (exitDefaulted || stored is null) && (dumpDefaulted || stored is null))
        {
            return null;
        }

        var exitSource = exitDefaulted ? releaseDefault : stored ?? releaseDefault;
        var dumpSource = dumpDefaulted ? releaseDefault : stored ?? releaseDefault;
        var exit = fields.ExitOnOutOfMemory ?? exitSource is OutOfMemoryAction.Exit or OutOfMemoryAction.Both;
        var dump = fields.HeapDumpOnOutOfMemory ?? dumpSource is OutOfMemoryAction.HeapDump or OutOfMemoryAction.Both;
        return (exit, dump) switch
        {
            (true, true) => OutOfMemoryAction.Both,
            (true, false) => OutOfMemoryAction.Exit,
            (false, true) => OutOfMemoryAction.HeapDump,
            _ => OutOfMemoryAction.Off,
        };
    }

    // Connection options of #114/#115/#120/#121/#127. An empty string is a real value (cleared); an empty protected
    // value is stored as "" rather than protected, so a cleared header list or password leaves nothing to resolve.
    private static void ApplyConnectionOptions(JsonObject root, ConfigMergeFields fields,
        Func<ProtectedSetting, string, string> protect)
    {
        if (fields.CaCertificate is { } caCertificate)
            ConfigSchema.Set(root, ConfigKeys.CaCertificate, caCertificate);
        if (fields.Direct is { } direct)
            ConfigSchema.Set(root, ConfigKeys.Inbound.DirectPath, direct);
        if (fields.InstanceIdentity is { } identity)
            ConfigSchema.Set(root, ConfigKeys.Inbound.InstanceIdentityPath, identity);
        if (fields.JnlpUrl is { } jnlpUrl)
            ConfigSchema.Set(root, ConfigKeys.Inbound.JnlpUrlPath, jnlpUrl);
        if (fields.HttpUsername is { } httpUsername)
            ConfigSchema.Set(root, ConfigKeys.HttpAuth.UsernamePath, httpUsername);
        foreach (var setting in ProtectedSetting.All)
        {
            if (setting.SuppliedValue(fields) is { } plain)
            {
                ConfigSchema.Set(root, setting.Path, plain.Length == 0 ? "" : protect(setting, plain));
            }
        }
    }

    // Agent options of #125/#136 and the Remoting group of #119.
    private static void ApplyAgentOptions(JsonObject root, ConfigMergeFields fields)
    {
        // An empty string is "default" (#190): the key is removed, so the release default applies.
        void Put(string path, JsonNode? value) =>
            ConfigSchema.Set(root, path, value is JsonValue v && v.TryGetValue<string>(out var text) && text.Length == 0 ? null : value);

        if (fields.RemotingLogFile is { } remotingLog)
            Put(ConfigKeys.Remoting.LogFilePath, remotingLog);
        if (fields.LoggingConfig is { } loggingConfig)
            Put(ConfigKeys.Remoting.LoggingConfigPath, loggingConfig);
        if (fields.PriorityClass is { } priority)
            Put(ConfigKeys.Limits.PriorityPath, priority.ToString());
        if (fields.JobMemoryLimitMb is { } memoryLimit)
            Put(ConfigKeys.Limits.MemoryMbPath, memoryLimit);
        if (fields.CpuRatePercent is { } cpuRate)
            Put(ConfigKeys.Limits.CpuPercentPath, cpuRate);
        PutSwitch(fields, nameof(fields.AutoUpdateJar), fields.AutoUpdateJar, ConfigKeys.JarUpdate.EnabledPath, Put);
        if (fields.JarCheckIntervalMinutes is { } checkInterval)
            Put(ConfigKeys.JarUpdate.CheckEveryPath, Duration.FromMinutes(checkInterval).ToString());
        if (fields.JarUpdateIdleMinutes is { } updateIdle)
            Put(ConfigKeys.JarUpdate.IdleForPath, Duration.FromMinutes(updateIdle).ToString());
        if (fields.SocketTimeoutMs is { } socketTimeout)
            Put(ConfigKeys.Remoting.SocketTimeoutPath, Duration.FromMilliseconds(socketTimeout).ToString());
        PutSwitch(fields, nameof(fields.FailOnSocketTimeout), fields.FailOnSocketTimeout, ConfigKeys.Remoting.FailOnSocketTimeoutPath, Put);
        PutSwitch(fields, nameof(fields.DisableNioChannelHub), fields.DisableNioChannelHub, ConfigKeys.Remoting.DisableNioChannelHubPath, Put);
    }

    /// <summary>
    /// Brings appsettings.json to the current format (<see cref="ServiceSettingsNormalizer"/>): a version 1 file is
    /// rewritten as version 2, a key no setting has is pruned, <c>$schema</c> and <c>Version</c> are stamped. Rewrites
    /// the file only when something changed, atomically through <see cref="ConfigFileWriter"/> (a unique temp file +
    /// <c>File.Replace</c>, which preserves the destination file's DACL - so the hardened ACL survives). Never
    /// resolves a secret. Returns whether the file was a version 1 one and the paths pruned, for the caller to log.
    /// </summary>
    public static (bool Upgraded, IReadOnlyList<string> Removed) NormalizeConfig(string basePath)
    {
        var configPath = ConfigPath(basePath);
        if (!File.Exists(configPath))
        {
            return (false, []);
        }

        var (json, removed, changed) = ServiceSettingsNormalizer.NormalizeJson(File.ReadAllText(configPath), out var upgraded);
        if (changed)
        {
            ConfigFileWriter.Write(configPath, json, security: null);
        }

        return (upgraded, removed);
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

    // The pointer stores this write filled, read back from the settings it built: every value there was written
    // by it (the caller runs this only when there was no config before). Best-effort: the write's own failure is
    // what the caller reports.
    private static void RemoveUnwrittenStores(JsonObject root)
    {
        var secret = StoredSecret(root);
        if (IsPointer(secret))
        {
            SecretPurger.Purge(secret.Mode, secret.Payload, Console.WriteLine);
        }

        foreach (var setting in ProtectedSetting.All)
        {
            var stored = SecretReference.Parse(StringAt(root, setting.Path));
            if (IsPointer(stored))
            {
                SecretPurger.PurgeProtected(setting, stored.Mode, stored.Payload, Console.WriteLine);
            }
        }
    }

    private static bool IsPointer(SecretReference stored) =>
        !stored.IsEmpty && stored.Mode is SecretMode.EnvironmentVariable or SecretMode.CredentialManager;

    // A pointer-store value the write cleared left its variable or credential behind - a proxy password readable by
    // every local user, under an env: pointer. Only the writer's own default names are removed: a custom name is a
    // store the operator manages.
    private static void RemoveClearedStores(JsonObject? existingRoot, JsonObject root)
    {
        foreach (var setting in ProtectedSetting.All)
        {
            var old = SecretReference.Parse(StringAt(existingRoot, setting.Path));
            if (!IsPointer(old))
            {
                continue;
            }

            var pointer = old.Payload.Trim();
            var ownName = old.Mode == SecretMode.EnvironmentVariable ? setting.EnvironmentVariable : setting.CredentialTarget;
            if (string.Equals(pointer, ownName, StringComparison.OrdinalIgnoreCase)
                && SecretReference.Parse(StringAt(root, setting.Path)).IsEmpty)
            {
                SecretPurger.PurgeProtected(setting, old.Mode, pointer, Console.WriteLine);
            }
        }
    }

    // Writes the settings sparse (a value equal to its release default left out) with $schema and Version first.
    // Whole or not at all, through ConfigFileWriter: an in-place truncate-and-write that fails half way would
    // leave a config the service cannot parse, with the secret gone.
    private static void WriteRoot(string configPath, JsonObject root, FileSecurity? security = null)
    {
        var sparse = (JsonObject)root.DeepClone();
        ConfigSchema.RemoveDefaults(sparse);
        // basePath is the trusted application base directory; filename is a constant — no traversal vector.
        // nosemgrep: csharp.lang.security.filesystem.unsafe-path-combine.unsafe-path-combine
        ConfigFileWriter.Write(configPath, ConfigFormatUpgrade.Stamp(sparse).ToJsonString(ConfigSchema.Options), security);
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
    /// What a <see cref="ProtectedSetting"/>'s protection stores (its payload, without the scheme): the agent
    /// secret's protection, applied with that setting's own pointer-store names so no two values ever overwrite
    /// each other. Internal for the tests.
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

    /// <summary>
    /// Why the config file in <paramref name="basePath"/> cannot be the base of a write, or null when it can (it is
    /// missing, empty, or a JSON object whose groups, if any, are objects). Every write refuses such a file
    /// (<see cref="ReadExistingRoot"/>): it may hold the secret and settings the write could not carry over. The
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

    // The existing settings as a version 2 tree (a version 1 file is upgraded in memory), to preserve every value the
    // operator set. Null when there is no config yet (no file, or one holding only whitespace). A file that is there
    // but cannot be read as a config refuses the write (InvalidOperationException naming the file, never its
    // content): it used to be overwritten, which threw away the stored secret and every setting over a stray comma.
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
            using (var document = JsonDocument.Parse(text, ConfigSchema.ParseOptions))
            {
                caseVariant = CaseVariantKey(document.RootElement, prefix: "");
            }

            node = JsonNode.Parse(text, documentOptions: ConfigSchema.ParseOptions);
        }
        catch (JsonException ex)
        {
            // The line only: the parser's message can quote the content, which may be the secret.
            var where = ex.LineNumber is { } line ? $" (line {line + 1})" : "";
            throw new InvalidOperationException(
                $"The config file {configPath} could not be parsed{where}: it must be valid JSON, with no key repeated. {UnreadableAdvice}", ex);
        }

        // Checked before anything is looked up. The service's provider refuses the file too. Names the key's path,
        // never a value.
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

        try
        {
            ConfigFormatUpgrade.CheckVersion(root);
        }
        catch (JsonException ex)
        {
            // CheckVersion's own message, which shows the version only when it is a number.
            throw new InvalidOperationException($"The config file {configPath} cannot be written: {ex.Message} {UnreadableAdvice}", ex);
        }

        if (ConfigFormatUpgrade.IsVersion1(root))
        {
            try
            {
                root = ConfigFormatUpgrade.FromVersion1(root);
            }
            catch (JsonException ex)
            {
                // FromVersion1's own message, which names keys only.
                throw new InvalidOperationException(
                    $"The config file {configPath} is in the version 1 format and cannot be upgraded: {ex.Message} {UnreadableAdvice}", ex);
            }
        }

        foreach (var (key, value) in root)
        {
            if (value is not null and not JsonObject && ConfigSchema.IsGroup(key))
            {
                throw new InvalidOperationException(
                    $"The '{key}' group of the config file {configPath} is not a JSON object. {UnreadableAdvice}");
            }
        }

        return root;
    }

    // The Group:Key path of the first key that repeats an earlier one at its level in another case, or null.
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

    // The settings of a full write: the existing ones (every value the operator set kept as written, a mistyped one
    // too, for the type check before the write to refuse - never silently replaced by its default), less any key no
    // setting has, with the values this write takes as parameters. Everything else is left to its release default.
    internal static JsonObject BuildRoot(string configSecret, string server, string? agentName, string? javaPath,
        string? controllerCertThumbprint, JsonObject? existingRoot)
    {
        var root = (JsonObject?)existingRoot?.DeepClone() ?? new JsonObject();
        ConfigSchema.RemoveUnknown(root);
        ConfigSchema.Set(root, ConfigKeys.Url, server);
        ConfigSchema.Set(root, ConfigKeys.Secret, configSecret);
        if (agentName is not null)
        {
            ConfigSchema.Set(root, ConfigKeys.AgentName, agentName);
        }

        if (controllerCertThumbprint is not null)
        {
            ConfigSchema.Set(root, ConfigKeys.ControllerCertThumbprint, controllerCertThumbprint);
        }

        if (javaPath is not null)
        {
            ConfigSchema.Set(root, ConfigKeys.Jvm.PathPath, javaPath);
        }

        return root;
    }

    // The text at `path` as the binder reads it: a number or true/false as its text, a list or object as empty.
    private static string StringAt(JsonObject? root, string path) =>
        (root is null ? null : ConfigSchema.Find(root, path)) switch
        {
            JsonValue value when value.TryGetValue<string>(out var text) => text,
            JsonValue value when value.GetValueKind() is JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False
                => value.ToJsonString(),
            _ => "",
        };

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
                "Use another protection for a value this long.", ex);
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

    /// <summary><c>Mode</c> (#113). Not the secret's protection, which a full write takes as its own argument.</summary>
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
    public string[]? Dependencies { get; init; }

    public string? Proxy { get; init; }
    public string? ProxyBypass { get; init; }
    public string? ProxyUsername { get; init; }

    /// <summary>PLAINTEXT. Protected with the config's secret mode on its way into the file; never written as given.</summary>
    public string? ProxyPassword { get; init; }

    /// <summary><c>TrustStore:Type</c> (#189): a KeyStore type or <c>Off</c>.</summary>
    public string? TrustStoreType { get; init; }

    /// <summary><c>TrustStore:Path</c>: the KeyStore file of a file-based type.</summary>
    public string? TrustStorePath { get; init; }

    /// <summary>PLAINTEXT. Protected like <see cref="ProxyPassword"/>.</summary>
    public string? TrustStorePassword { get; init; }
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
            .Append(HttpPassword is null ? "null" : SecretRedactor.Replacement)
            .Append(", ").Append(nameof(TrustStorePassword)).Append(" = ")
            .Append(TrustStorePassword is null ? "null" : SecretRedactor.Replacement);
        return true;
    }

    // Agent JVM runtime (issues #130/#131). An empty MaxHeap/Encoding is a real value here (the JVM default; an
    // empty Encoding is written as Off); the CLI maps its "default" keyword to it, since an empty option value
    // means "unset" there. The two out-of-memory switches are written as one Jvm:OnOutOfMemory choice.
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

    /// <summary>
    /// The on/off members given as <c>default</c> (by <c>nameof</c>; the member itself is then null): the write removes
    /// the key, so the release default applies (#190). A null member not named here is "not specified".
    /// </summary>
    public ImmutableHashSet<string> Defaulted { get; init; } = ImmutableHashSet<string>.Empty;
}
