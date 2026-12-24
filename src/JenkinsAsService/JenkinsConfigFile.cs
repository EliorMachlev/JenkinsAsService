// Copyright (c) 2024 All rights reserved

using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService;

/// <summary>
/// Reads <c>appsettings.json</c> into configuration (#190). The file's root holds the settings, and is loaded under
/// the <see cref="ConfigKeys.Section"/> prefix so they bind to <see cref="ServiceSettings"/> as one section and an
/// environment override reads <c>Jenkins__Proxy__Url</c>. Unlike the stock JSON provider:
/// <list type="bullet">
/// <item>a <c>null</c> value is no value at all, so the setting takes its default (the stock provider binds it as
/// an empty string, which a number or a switch refuses);</item>
/// <item><c>$schema</c> is the editor's link and is skipped;</item>
/// <item><c>Inbound:WebSocketHeaders</c> may be an object, read as one <c>NAME=VALUE</c> line per header;</item>
/// <item>a version 1 file (a <c>Jenkins</c> section and no <c>Version</c>) is read through
/// <see cref="ConfigFormatUpgrade"/>, so an install keeps running until its file is rewritten.</item>
/// </list>
/// </summary>
internal static class JenkinsConfigFile
{
    /// <summary>Adds the settings file at <paramref name="path"/> (fully qualified).</summary>
    internal static IConfigurationBuilder AddJenkinsConfigFile(this IConfigurationBuilder builder, string path,
        bool optional, bool reloadOnChange = false)
    {
        var directory = System.IO.Path.GetDirectoryName(path) ?? ".";
        return builder.Add(new JenkinsConfigSource
        {
            FileProvider = new Microsoft.Extensions.FileProviders.PhysicalFileProvider(directory),
            Path = System.IO.Path.GetFileName(path),
            Optional = optional,
            ReloadOnChange = reloadOnChange,
        });
    }

    /// <summary>
    /// Parses a settings file's text into its version 2 tree: a version 1 file is upgraded in memory and
    /// <paramref name="upgraded"/> set. Throws <see cref="JsonException"/> for text that is not a JSON object, and
    /// for a file declaring a format version this release does not read (<see cref="ConfigFormatUpgrade.CheckVersion"/>).
    /// </summary>
    internal static JsonObject Parse(string json, out bool upgraded)
    {
        if (JsonNode.Parse(json, documentOptions: ConfigSchema.ParseOptions) is not JsonObject root)
        {
            throw new JsonException($"{ConfigKeys.FileName} must hold a JSON object.");
        }

        ConfigFormatUpgrade.CheckVersion(root);
        upgraded = ConfigFormatUpgrade.IsVersion1(root);
        return upgraded ? ConfigFormatUpgrade.FromVersion1(root) : root;
    }

    /// <summary>The configuration keys and values of a version 2 tree, under <see cref="ConfigKeys.Section"/>.</summary>
    internal static Dictionary<string, string?> Flatten(JsonObject root)
    {
        var data = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in root)
        {
            if (!string.Equals(key, ConfigKeys.Schema, StringComparison.Ordinal))
            {
                Add(data, key, value);
            }
        }

        return data;
    }

    /// <summary>The <c>NAME=VALUE</c> lines of a WebSocket header object, as <c>update-secret</c> takes them.</summary>
    internal static string HeaderLines(JsonObject headers) =>
        string.Join('\n', headers.Select(h => h.Key + "=" + ConfigSchema.ScalarText(h.Value)));

    private static void Add(Dictionary<string, string?> data, string path, JsonNode? node)
    {
        switch (node)
        {
            case null:
                return;
            case JsonObject headers when string.Equals(path, ConfigKeys.Inbound.WebSocketHeadersPath,
                StringComparison.OrdinalIgnoreCase):
                Put(data, path, HeaderLines(headers));
                return;
            case JsonObject obj:
                foreach (var (key, value) in obj)
                {
                    Add(data, path + ":" + key, value);
                }

                return;
            case JsonArray array:
                for (var i = 0; i < array.Count; i++)
                {
                    Add(data, path + ":" + i.ToString(CultureInfo.InvariantCulture), array[i]);
                }

                return;
            default:
                Put(data, path, node.GetValueKind() switch
                {
                    JsonValueKind.True => "true",
                    JsonValueKind.False => "false",
                    _ => ConfigSchema.ScalarText(node),
                });
                return;
        }
    }

    private static void Put(Dictionary<string, string?> data, string path, string value)
    {
        var key = ConfigKeys.Key(path);
        if (!data.TryAdd(key, value))
        {
            // Configuration keys are case-insensitive: "Url" and "url" would silently be one setting.
            throw new FormatException($"{ConfigKeys.FileName} sets '{path}' twice (keys are not case-sensitive).");
        }
    }
}

/// <summary>The source of <see cref="JenkinsConfigProvider"/>.</summary>
internal sealed class JenkinsConfigSource : FileConfigurationSource
{
    public override IConfigurationProvider Build(IConfigurationBuilder builder)
    {
        EnsureDefaults(builder);
        return new JenkinsConfigProvider(this);
    }
}

/// <summary>Loads <c>appsettings.json</c> through <see cref="JenkinsConfigFile"/>.</summary>
internal sealed class JenkinsConfigProvider(JenkinsConfigSource source) : FileConfigurationProvider(source)
{
    public override void Load(Stream stream)
    {
        using var reader = new StreamReader(stream);
        try
        {
            Data = JenkinsConfigFile.Flatten(JenkinsConfigFile.Parse(reader.ReadToEnd(), out _));
        }
        catch (JsonException ex)
        {
            // As the stock JSON provider reports it; InstalledConfig and Program catch this type.
            throw new FormatException($"Could not parse {ConfigKeys.FileName}: {ex.Message}", ex);
        }
    }
}
