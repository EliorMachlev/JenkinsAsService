// Copyright (c) 2024 All rights reserved

using System.Text.Json;
using System.Text.Json.Nodes;

namespace JenkinsAsService;

/// <summary>
/// Brings an existing <c>appsettings.json</c> to the current format (#190), on MSI upgrade and after every full write:
/// a version 1 file is rewritten as version 2 (<see cref="ConfigFormatUpgrade"/>), a key no setting has is pruned
/// (the start refuses one, so a key a later release drops must not stop the service), and <c>$schema</c> and
/// <c>Version</c> are stamped first. Nothing is added: an absent setting takes its release default, so a default
/// changed by a later release reaches the agent. Every value the file sets is kept as written, a mistyped one too, for
/// the start to refuse by name. Pure: no I/O, no secret handling.
/// </summary>
internal static class ServiceSettingsNormalizer
{
    /// <param name="existingJson">The config file's text; empty or whitespace reads as no settings.</param>
    /// <param name="upgraded">True when the text was a version 1 file.</param>
    /// <returns>The normalized text, the paths pruned, and whether anything changed; unparseable text is returned
    /// unchanged.</returns>
    internal static (string Json, IReadOnlyList<string> Removed, bool Changed) NormalizeJson(string existingJson,
        out bool upgraded)
    {
        upgraded = false;
        JsonObject root;
        try
        {
            root = string.IsNullOrWhiteSpace(existingJson)
                ? new JsonObject()
                : JenkinsConfigFile.Parse(existingJson, out upgraded);
        }
        catch (JsonException)
        {
            // Not a JSON object, a key repeated, or a version 1 secret mode naming none: left as written, for the
            // start to refuse with the parser's message rather than an upgrade failing on it.
            upgraded = false;
            return (existingJson, [], false);
        }

        var removed = ConfigSchema.RemoveUnknown(root);
        var stamped = ConfigFormatUpgrade.Stamp(root);
        var json = stamped.ToJsonString(ConfigSchema.Options);
        var changed = upgraded || removed.Count > 0 || !IsStamped(existingJson);
        return (json, removed, changed);
    }

    // Whether the text already starts with the current $schema and Version, so an up-to-date file is left untouched
    // (its formatting and comments included).
    private static bool IsStamped(string json)
    {
        try
        {
            return JsonNode.Parse(json, documentOptions: ConfigSchema.ParseOptions) is JsonObject root
                   && root.Count >= 2
                   && root.ElementAt(0) is { Key: ConfigKeys.Schema } schema
                   && ConfigSchema.ScalarText(schema.Value) == ConfigKeys.SchemaUrl
                   && root.ElementAt(1) is { Key: ConfigKeys.Version } version
                   && ConfigSchema.ScalarText(version.Value) == ServiceSettings.CurrentVersion.ToString(
                       System.Globalization.CultureInfo.InvariantCulture);
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
