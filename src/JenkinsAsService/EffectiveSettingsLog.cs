// Copyright (c) 2024 All rights reserved

using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using Serilog.Events;

namespace JenkinsAsService;

/// <summary>
/// Describes, for the log at each service start, every setting's effective value and whether it was set or is the
/// release default (#190): the file is sparse, so it alone does not say what a machine runs with.
/// <para>
/// No credential is shown. A stored secret appears only as its protection; the values of JVM and remoting arguments,
/// which can hold anything, are hidden unless they are plain <c>-X</c> options; URLs lose their userinfo and query.
/// </para>
/// </summary>
internal static partial class EffectiveSettingsLog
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

    private static readonly HashSet<string> ArgumentLists = new(StringComparer.Ordinal)
    {
        ConfigKeys.Jvm.ArgumentsPath, ConfigKeys.Remoting.ArgumentsPath,
    };

    /// <summary>One setting: its group and name, its value as it may be logged, and whether it was set.</summary>
    internal readonly record struct Entry(string Group, string Setting, string Value, bool IsSet)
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
        foreach (var group in Describe(settings, section).GroupBy(e => e.Group))
        {
            log.Write(group.Max(e => e.Level), "Settings: [{Group}]", group.Key);

            // The text does not repeat the group, but the compact log carries it as a field on each entry.
            var groupLog = log.ForContext("Group", group.Key);
            foreach (var entry in group)
            {
                groupLog.Write(entry.Level, "Settings:   {Setting}={Value} ({Origin})",
                    entry.Setting, entry.Value, entry.Origin);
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
        new(group, setting, OneLine(Shown(path, value)), IsSet(section.GetSection(path)));

    // A blank value is what leaving the key out means, and an empty list never reaches the configuration.
    private static bool IsSet(IConfigurationSection setting) =>
        !string.IsNullOrWhiteSpace(setting.Value) || setting.GetChildren().Any();

    private static string Shown(string path, JsonNode? value)
    {
        if (value is JsonArray list)
        {
            var items = list.Select(ConfigSchema.ScalarText);
            return "[" + string.Join(", ", ArgumentLists.Contains(path) ? items.Select(Argument) : items) + "]";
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

    /// <summary>
    /// An argument with its value hidden: <c>-Dname=*****</c>. A <c>-X</c> option is shown whole when it has no value
    /// or a number or size for one; anything that is not an option (<c>-proxyCredentials</c>'s value) is hidden whole.
    /// </summary>
    internal static string Argument(string argument)
    {
        if (PlainJvmOption().IsMatch(argument))
        {
            return argument;
        }

        // Empty when it is not an option.
        var name = OptionName().Match(argument).Value;
        return name.Length > 0 && name.Length == argument.Length ? argument : name + SecretRedactor.Replacement;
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

    [GeneratedRegex(@"^-X(m[nsx]|ss)[0-9]+[kKmMgGtT]?\z|^-XX:([+-][A-Za-z0-9]+|[A-Za-z0-9]+=[0-9.]+[kKmMgGtT]?)\z",
        RegexOptions.CultureInvariant)]
    private static partial Regex PlainJvmOption();

    // Up to and including the first '=' or ':'; "-XX:Name=" keeps its name.
    [GeneratedRegex(@"^-(XX:)?[A-Za-z0-9_.\-]+([=:]|\z)", RegexOptions.CultureInvariant)]
    private static partial Regex OptionName();
}
