// Copyright (c) 2024 All rights reserved

using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace JenkinsAsService;

/// <summary>
/// Reads a version 1 <c>appsettings.json</c> (one <c>Jenkins</c> section of <c>Connection</c>, <c>Secret</c>,
/// <c>Agent</c>, <c>Hardening</c>, … and a sibling <c>Telemetry</c>) as version 2 (#190). Used by the service to
/// read such a file at start and by every writer, which then saves the file as version 2.
/// <para>
/// Each value moves to its new key in its new form: a separated list becomes a list, a number of minutes, seconds or
/// milliseconds a duration with its unit, the secret mode and DPAPI scope a scheme on each protected value
/// (<see cref="SecretReference"/>), the two out-of-memory switches one choice, <c>DebugMode</c> a level, and
/// <c>UseWindowsTrustStore</c> a trust-store type (<c>true</c> is <c>Windows-ROOT</c>, <c>false</c> is
/// <c>Off</c>, #189). A value that does not convert moves as written, so the start refuses it under its new name. A
/// value equal to its version 2 default is dropped, since version 1 files held every key; the result is sparse. A key
/// version 1 did not define is dropped, as its upgrade did.
/// </para>
/// </summary>
internal static class ConfigFormatUpgrade
{
    private const string Version1Section = "Jenkins";

    /// <summary>
    /// Whether <paramref name="root"/> is a version 1 file: a <c>Jenkins</c> object and no <c>Version</c> (missing
    /// or <c>null</c>; version 1 files never had one).
    /// </summary>
    internal static bool IsVersion1(JsonObject root) =>
        DeclaredVersion(root) is null
        && ConfigSchema.FindKey(root, Version1Section) is { } key
        && root[key] is JsonObject;

    /// <summary>
    /// Refuses a file that declares a format other than <see cref="ServiceSettings.CurrentVersion"/> (missing or
    /// <c>null</c> declares none: version 1, or a version 2 file written by hand). Read as the current format, a file
    /// from a newer release would lose every key this release does not know on its next write, and its values could
    /// mean something else. Throws <see cref="JsonException"/>, as for any file that cannot be read.
    /// </summary>
    internal static void CheckVersion(JsonObject root)
    {
        if (DeclaredVersion(root) is not { } text
            || text == ServiceSettings.CurrentVersion.ToString(CultureInfo.InvariantCulture))
        {
            return;
        }

        // The value is shown only when it is a number: anything else could be text pasted in the wrong place.
        var shown = int.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var version)
            ? $"declares format version {version}"
            : "has a Version that is not a number";
        throw new JsonException(
            $"{ConfigKeys.FileName} {shown}; this release reads version {ServiceSettings.CurrentVersion} (and version 1, "
            + "which has no Version). A file written by a newer release needs that release, or deleting and writing anew with update-secret.");
    }

    // The Version value as text, or null when the file declares none.
    private static string? DeclaredVersion(JsonObject root) =>
        ConfigSchema.FindKey(root, ConfigKeys.Version) is { } key && root[key] is { } value
            ? ConfigSchema.ScalarText(value).Trim()
            : null;

    /// <summary>
    /// The version 2 tree of version 1 <paramref name="root"/>. Throws <see cref="JsonException"/> when its secret
    /// mode or DPAPI scope names none, since the protected values cannot be read without them.
    /// </summary>
    internal static JsonObject FromVersion1(JsonObject root)
    {
        var jenkins = (JsonObject)root[ConfigSchema.FindKey(root, Version1Section)!]!;
        var result = new JsonObject();

        JsonNode? Get(string path) => ConfigSchema.Find(jenkins, path);

        void Move(string from, string to, Func<JsonNode, JsonNode?>? convert = null)
        {
            if (Get(from) is { } value)
            {
                ConfigSchema.Set(result, to, (convert ?? Same)(value));
            }
        }

        var modeText = Get("Secret:Mode") is { } m ? ConfigSchema.ScalarText(m) : "";
        var scopeText = Get("Secret:DpapiScope") is { } d ? ConfigSchema.ScalarText(d) : "";
        var mode = SecretMode.Unprotected;
        var scope = DpapiScope.Machine;
        if ((modeText.Length > 0 && !EnumNames.TryParse(modeText, out mode))
            || (scopeText.Length > 0 && !EnumNames.TryParse(scopeText, out scope)))
        {
            throw new JsonException(
                "The version 1 settings name no valid Secret:Mode or Secret:DpapiScope, so the protected values cannot "
                + "be carried over. Run update-secret to write the configuration again.");
        }

        JsonNode? Protected(JsonNode value) =>
            ConfigSchema.ScalarText(value) is { Length: > 0 } text
                ? JsonValue.Create(SecretReference.Format(mode, scope, text))
                : null;

        Move("Connection:Mode", ConfigKeys.Mode);
        Move("Connection:Url", ConfigKeys.Url);
        Move("Connection:Method", ConfigKeys.Inbound.MethodPath);
        Move("Connection:AgentName", ConfigKeys.AgentName);
        Move("Connection:ControllerCertThumbprint", ConfigKeys.ControllerCertThumbprint);
        Move("Connection:Proxy", ConfigKeys.Proxy.UrlPath);
        Move("Connection:ProxyBypass", ConfigKeys.Proxy.BypassPath, SeparatedList);
        Move("Connection:ProxyUsername", ConfigKeys.Proxy.UsernamePath);
        Move("Connection:ProxyPassword", ConfigKeys.Proxy.PasswordPath, Protected);
        Move("Connection:Tunnel", ConfigKeys.Inbound.TunnelPath);
        Move("Connection:CaCertificate", ConfigKeys.CaCertificate);
        Move("Connection:WebSocketHeaders", ConfigKeys.Inbound.WebSocketHeadersPath, Protected);
        Move("Connection:Direct", ConfigKeys.Inbound.DirectPath);
        Move("Connection:InstanceIdentity", ConfigKeys.Inbound.InstanceIdentityPath);
        Move("Connection:JnlpUrl", ConfigKeys.Inbound.JnlpUrlPath);
        Move("Connection:HttpUsername", ConfigKeys.HttpAuth.UsernamePath);
        Move("Connection:HttpPassword", ConfigKeys.HttpAuth.PasswordPath, Protected);
        Move("Secret:Value", ConfigKeys.Secret, Protected);
        Move("Secret:ViaFile", ConfigKeys.Inbound.SecretViaFilePath);

        Move("Agent:JavaPath", ConfigKeys.Jvm.PathPath);
        Move("Agent:JvmArguments", ConfigKeys.Jvm.ArgumentsPath, ArgumentList);
        Move("Agent:CustomArguments", ConfigKeys.Remoting.ArgumentsPath, ArgumentList);
        Move("Agent:DataDirectory", ConfigKeys.Folders.DataPath);
        Move("Agent:MaxHeap", ConfigKeys.Jvm.MaxHeapPath);
        Move("Agent:Encoding", ConfigKeys.Jvm.EncodingPath,
            v => ConfigSchema.ScalarText(v).Trim().Length == 0 ? JsonValue.Create(SettingValues.Off) : Same(v));
        Move("Agent:UseWindowsTrustStore", ConfigKeys.TrustStore.TypePath, v => Switch(v) switch
        {
            true => JsonValue.Create(TrustStoreSettings.Version1On),
            false => JsonValue.Create(SettingValues.Off),
            null => Same(v),
        });
        Move("Agent:UseConnectionProxy", ConfigKeys.Proxy.ForAgentPath);
        Move("Agent:PassProxyCredentials", ConfigKeys.Proxy.PassCredentialsPath);
        Move("Agent:InternalDir", ConfigKeys.Folders.InternalPath);
        Move("Agent:FailIfWorkDirIsMissing", ConfigKeys.Remoting.FailIfWorkDirIsMissingPath);
        Move("Agent:NoReconnectAfter", ConfigKeys.Remoting.NoReconnectAfterPath);
        Move("Agent:JarCacheDirectory", ConfigKeys.Folders.JarCachePath);
        Move("Agent:TempDirectory", ConfigKeys.Folders.TempPath);
        Move("Agent:HomeDirectory", ConfigKeys.Folders.HomePath);
        Move("Agent:RemotingLogFile", ConfigKeys.Remoting.LogFilePath);
        Move("Agent:LoggingConfig", ConfigKeys.Remoting.LoggingConfigPath);
        Move("Agent:PriorityClass", ConfigKeys.Limits.PriorityPath);
        Move("Agent:JobMemoryLimitMb", ConfigKeys.Limits.MemoryMbPath);
        Move("Agent:CpuRatePercent", ConfigKeys.Limits.CpuPercentPath);
        Move("Agent:AutoUpdateJar", ConfigKeys.JarUpdate.EnabledPath);
        Move("Agent:JarCheckIntervalMinutes", ConfigKeys.JarUpdate.CheckEveryPath, v => WithUnit(v, "m"));
        Move("Agent:JarUpdateIdleMinutes", ConfigKeys.JarUpdate.IdleForPath, v => WithUnit(v, "m"));
        MoveOutOfMemory(Get("Agent:ExitOnOutOfMemory"), Get("Agent:HeapDumpOnOutOfMemory"), result);

        Move("Remoting:SocketTimeoutMs", ConfigKeys.Remoting.SocketTimeoutPath, v => WithUnit(v, "ms"));
        Move("Remoting:FailOnSocketTimeout", ConfigKeys.Remoting.FailOnSocketTimeoutPath);
        Move("Remoting:DisableNioChannelHub", ConfigKeys.Remoting.DisableNioChannelHubPath);

        Move("Hardening:SanitizeEnvironment", ConfigKeys.Environment.SanitizePath);
        Move("Hardening:AllowedEnvironmentVariables", ConfigKeys.Environment.AllowedPath, SeparatedList);
        // The key was ProcessMitigations in earlier builds; the newer one wins when both are there.
        Move("Hardening:ProcessMitigations", ConfigKeys.ExternalDllExeProtection, Edep);
        Move("Hardening:ExternalDllExeProtection", ConfigKeys.ExternalDllExeProtection, Edep);

        Move("Logging:DebugMode", ConfigKeys.Logging.LevelPath, v => Switch(v) switch
        {
            true => JsonValue.Create(nameof(ServiceLogLevel.Debug)),
            false => JsonValue.Create(nameof(ServiceLogLevel.Information)),
            null => Same(v),
        });
        Move("Logging:CompactLog", ConfigKeys.Logging.CompactPath);
        Move("Logging:RetainedLogs", ConfigKeys.Logging.RetainedPath);
        Move("Recovery:MaxRetries", ConfigKeys.Recovery.MaxRetriesPath);
        Move("Service:StopTimeoutSeconds", ConfigKeys.Service.StopTimeoutPath, v => WithUnit(v, "s"));
        Move("Service:DelayedAutoStart", ConfigKeys.Service.DelayedAutoStartPath);
        Move("Service:Dependencies", ConfigKeys.Service.DependenciesPath, SeparatedList);

        if (ConfigSchema.FindKey(root, ConfigKeys.Telemetry.Name) is { } telemetry && root[telemetry] is JsonObject t)
        {
            foreach (var key in new[]
                     {
                         ConfigKeys.Telemetry.Enabled, ConfigKeys.Telemetry.OtlpEndpoint, ConfigKeys.Telemetry.ServiceName,
                     })
            {
                if (ConfigSchema.Find(t, key) is { } value)
                {
                    ConfigSchema.Set(result, ConfigKeys.Telemetry.Name + ":" + key, value.DeepClone());
                }
            }
        }

        ConfigSchema.RemoveDefaults(result);
        return Stamp(result);
    }

    /// <summary>
    /// The version 2 path version 1 key <paramref name="path"/> (<c>Connection:Proxy</c>) moved to, or null when it is
    /// no version 1 key. Found by upgrading a tree of that key alone, so it follows <see cref="FromVersion1"/>. Both
    /// switch values are tried: one of them can be the target's default, which the upgrade drops.
    /// </summary>
    internal static string? Version1Target(string path)
    {
        if (string.Equals(path, "Secret:Mode", StringComparison.OrdinalIgnoreCase)
            || string.Equals(path, "Secret:DpapiScope", StringComparison.OrdinalIgnoreCase))
        {
            return ConfigKeys.Secret;
        }

        foreach (var probe in new[] { "true", "false" })
        {
            var jenkins = new JsonObject();
            ConfigSchema.Set(jenkins, path, JsonValue.Create(probe));
            JsonObject upgraded;
            try
            {
                upgraded = FromVersion1(new JsonObject { [Version1Section] = jenkins });
            }
            catch (Exception ex) when (ex is JsonException or FormatException or InvalidOperationException)
            {
                return null;
            }

            upgraded.Remove(ConfigKeys.Schema);
            upgraded.Remove(ConfigKeys.Version);
            if (FirstLeaf(upgraded, "") is { } target)
            {
                return target;
            }
        }

        return null;

        static string? FirstLeaf(JsonObject node, string prefix)
        {
            foreach (var (key, value) in node)
            {
                var keyPath = prefix.Length == 0 ? key : prefix + ":" + key;
                var leaf = value is JsonObject child ? FirstLeaf(child, keyPath) : keyPath;
                if (leaf is not null)
                {
                    return leaf;
                }
            }

            return null;
        }
    }

    /// <summary><paramref name="root"/> with <c>$schema</c> and <c>Version</c> first, the rest in its order.</summary>
    internal static JsonObject Stamp(JsonObject root)
    {
        var stamped = new JsonObject
        {
            [ConfigKeys.Schema] = ConfigKeys.SchemaUrl,
            [ConfigKeys.Version] = ServiceSettings.CurrentVersion,
        };
        foreach (var (key, value) in root.ToList())
        {
            if (!string.Equals(key, ConfigKeys.Schema, StringComparison.Ordinal)
                && !string.Equals(key, ConfigKeys.Version, StringComparison.OrdinalIgnoreCase))
            {
                root.Remove(key);
                stamped[key] = value;
            }
        }

        return stamped;
    }

    private static JsonNode? Same(JsonNode value) => value.DeepClone();

    // "true"/"false" in either form, or null when the value is neither (moved as written, refused at start).
    private static bool? Switch(JsonNode value) =>
        bool.TryParse(ConfigSchema.ScalarText(value), out var on) ? on : null;

    internal static JsonNode? SeparatedList(JsonNode value) => value is JsonValue
        ? new JsonArray([
            .. ConfigSchema.ScalarText(value)
                .Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(item => (JsonNode?)JsonValue.Create(item)),
        ])
        : Same(value);

    // One command line, split as the agent's launcher split it; an unclosed quote is moved as written.
    internal static JsonNode? ArgumentList(JsonNode value) =>
        value is JsonValue && ConfigSchema.ScalarText(value) is var text && !AgentArgumentParser.HasUnclosedQuote(text)
            ? new JsonArray([.. AgentArgumentParser.Parse(text).Select(item => (JsonNode?)JsonValue.Create(item))])
            : Same(value);

    internal static JsonNode? WithUnit(JsonNode value, string unit) =>
        long.TryParse(ConfigSchema.ScalarText(value), NumberStyles.None, CultureInfo.InvariantCulture, out var n)
            ? JsonValue.Create(n.ToString(CultureInfo.InvariantCulture) + unit)
            : Same(value);

    private static JsonNode? Edep(JsonNode value)
    {
        var text = ConfigSchema.ScalarText(value);
        // Written back in the canonical named form, whatever spelling (or legacy form) it had; an unreadable value
        // is kept, so the write is refused on it rather than resetting it.
        if (ExternalDllExeProtectionMask.TryParse(text, out var mask)
            || ExternalDllExeProtectionMask.TryFromLegacy(text, out mask))
        {
            return JsonValue.Create(mask.ToString());
        }

        return Same(value);
    }

    private static void MoveOutOfMemory(JsonNode? exit, JsonNode? dump, JsonObject result)
    {
        if (exit is null && dump is null)
        {
            return;
        }

        bool? onExit = exit is null ? false : Switch(exit);
        bool? onDump = dump is null ? false : Switch(dump);
        if (onExit is null || onDump is null)
        {
            // Not both switches: moved as written, which the start refuses as no OnOutOfMemory choice.
            ConfigSchema.Set(result, ConfigKeys.Jvm.OnOutOfMemoryPath,
                JsonValue.Create(ConfigSchema.ScalarText(onExit is null ? exit : dump)));
            return;
        }

        var action = (onExit.Value, onDump.Value) switch
        {
            (true, true) => OutOfMemoryAction.Both,
            (true, false) => OutOfMemoryAction.Exit,
            (false, true) => OutOfMemoryAction.HeapDump,
            _ => OutOfMemoryAction.Off,
        };
        ConfigSchema.Set(result, ConfigKeys.Jvm.OnOutOfMemoryPath, JsonValue.Create(action.ToString()));
    }
}
