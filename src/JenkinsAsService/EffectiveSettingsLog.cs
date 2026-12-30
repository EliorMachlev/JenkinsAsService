// Copyright (c) 2024 All rights reserved

using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Serilog.Events;

namespace JenkinsAsService;

/// <summary>
/// Describes, for the log at each service start, every setting's effective value and whether it was set or is the
/// release default (#190): the file is sparse, so it alone does not say what a machine runs with.
/// <para>
/// A stored secret appears only as its protection, and URLs lose their userinfo and query. Everything else is shown as
/// it was set. The JVM and remoting arguments, which may hold a credential, are only counted unless the log is at Debug,
/// where the launch command shows them as well.
/// </para>
/// </summary>
internal static class EffectiveSettingsLog
{
    /// <summary>The group shown for the settings at the file's root.</summary>
    internal const string RootGroup = "General";

    private const string None = "none";

    /// <summary>The settings holding a <see cref="SecretReference"/>.</summary>
    private static readonly HashSet<string> Secrets = new(
        ProtectedSetting.All.Select(s => s.Path).Append(ConfigKeys.Secret), StringComparer.Ordinal);

    private static readonly HashSet<string> Urls = new(StringComparer.Ordinal)
    {
        ConfigKeys.Url, ConfigKeys.Proxy.UrlPath, ConfigKeys.Inbound.JnlpUrlPath, ConfigKeys.Telemetry.OtlpEndpointPath,
    };

    private static readonly HashSet<string> Arguments = new(StringComparer.Ordinal)
    {
        ConfigKeys.Jvm.ArgumentsPath, ConfigKeys.Remoting.ArgumentsPath,
    };

    /// <summary>One setting: its group and name, its value as it may be logged, whether it was set, and what stands for
    /// the value above Debug, if anything does.</summary>
    internal readonly record struct Entry(string Group, string Setting, string Value, bool IsSet, string? Brief = null)
    {
        internal string Origin => IsSet ? "set" : "default";

        /// <summary>What was set is logged at Information; a default only at Debug.</summary>
        internal LogEventLevel Level => IsSet ? LogEventLevel.Information : LogEventLevel.Debug;
    }

    /// <summary>
    /// Writes the entries under a line naming their group. A group with nothing set has that line at Debug as well.
    /// </summary>
    internal static void Write(Serilog.ILogger log, ServiceSettings settings, IConfiguration section)
    {
        var full = log.IsEnabled(LogEventLevel.Debug);
        foreach (var group in Describe(settings, section).GroupBy(e => e.Group))
        {
            log.Write(group.Max(e => e.Level), "Settings: [{Group}]", group.Key);

            // The text does not repeat the group, but the compact log carries it as a field on each entry.
            var groupLog = log.ForContext("Group", group.Key);
            foreach (var entry in group)
            {
                groupLog.Write(entry.Level, "Settings:   {Setting}={Value} ({Origin})",
                    entry.Setting, full ? entry.Value : entry.Brief ?? entry.Value, entry.Origin);
            }
        }
    }

    /// <summary>
    /// One entry per setting: those at the file's root, then each group's, in the order of
    /// <see cref="ServiceSettings"/>. <paramref name="section"/> is the configuration <paramref name="settings"/> was
    /// bound from; a key it holds counts as set, wherever it came from and even when it equals the default.
    /// </summary>
    internal static IReadOnlyList<Entry> Describe(ServiceSettings settings, IConfiguration section)
    {
        var root = ConfigSchema.Serialize(settings);

        // Defaults that depend on the machine or on another setting, which the settings hold as "unset".
        SetIfBlank(root, ConfigKeys.AgentName, Environment.MachineName);
        SetIfBlank(root, ConfigKeys.Folders.DataPath, DataPaths.ComputeDataDirectory(null));
        SetIfBlank(root, ConfigKeys.ExternalDllExeProtection, ExternalDllExeProtectionMask.AllName);
        SetIfBlank(root, ConfigKeys.Jvm.EncodingPath, SettingValues.Off);
        SetIfBlank(root, ConfigKeys.TrustStore.TypePath,
            settings.EffectiveTrustStore.Type is { Length: > 0 } type ? type : TrustStoreSettings.DefaultType);

        var atRoot = root.Where(p => p.Value is not JsonObject)
            .Select(p => Describe(section, RootGroup, p.Key, p.Key, p.Value));
        var grouped = root.Where(p => p.Value is JsonObject)
            .SelectMany(g => g.Value!.AsObject()
                .Select(p => Describe(section, g.Key, p.Key, $"{g.Key}:{p.Key}", p.Value)));
        return [.. atRoot, .. grouped];
    }

    private static Entry Describe(IConfiguration section, string group, string setting, string path, JsonNode? value) =>
        new(group, setting, OneLine(Shown(path, value)), IsSet(path, section.GetSection(path)),
            Arguments.Contains(path) && value is JsonArray { Count: > 0 } list ? $"[{list.Count} shown at Debug]" : null);

    // A blank value is what leaving the key out means, and an empty list never reaches the configuration. Not so for
    // Jvm:Encoding: blank is Off, and leaving it out is UTF-8.
    private static bool IsSet(string path, IConfigurationSection setting) =>
        !string.IsNullOrWhiteSpace(setting.Value) || setting.GetChildren().Any()
        || (path == ConfigKeys.Jvm.EncodingPath && setting.Value is not null);

    private static string Shown(string path, JsonNode? value)
    {
        if (value is JsonArray list)
        {
            return "[" + string.Join(", ", list.Select(ConfigSchema.ScalarText)) + "]";
        }

        var text = ConfigSchema.ScalarText(value);
        if (string.IsNullOrWhiteSpace(text))
        {
            return None;
        }

        if (Secrets.Contains(path))
        {
            return Protection(text);
        }

        return Urls.Contains(path) ? Url(text) : text;
    }

    /// <summary>How a stored secret is protected: never its payload, which may be the plaintext.</summary>
    private static string Protection(string stored)
    {
        var secret = SecretReference.Parse(stored);
        var mode = secret is { Mode: SecretMode.Dpapi, Scope: DpapiScope.User } ? "Dpapi, user scope" : secret.Mode.ToString();
        return $"{SecretRedactor.Replacement} [{mode}]";
    }

    private static string Url(string url)
    {
        var shown = ControllerUrl.WithoutUserInfo(url);
        var end = shown.IndexOfAny(['?', '#']);
        return end < 0 ? shown : shown[..(end + 1)] + SecretRedactor.Replacement;
    }

    // A line break in a value would read as another log entry.
    private static string OneLine(string text) => string.Concat(text.Select(c => char.IsControl(c) ? ' ' : c));

    private static void SetIfBlank(JsonObject root, string path, string value)
    {
        if (string.IsNullOrWhiteSpace(ConfigSchema.ScalarText(ConfigSchema.Find(root, path))))
        {
            // In place, not ConfigSchema.Set, which moves the key to the end of its group.
            var segments = path.Split(':');
            var group = segments.Length == 1 ? root : root[segments[0]]!.AsObject();
            group[segments[^1]] = value;
        }
    }
}
