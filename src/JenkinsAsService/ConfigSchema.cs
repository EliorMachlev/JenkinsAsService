// Copyright (c) 2024 All rights reserved

using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService;

/// <summary>
/// The shape of <c>appsettings.json</c>, format version 2, derived from <see cref="ServiceSettings"/>: the one table
/// of defaults, the keys a file may hold, and how a value is written. Nothing here restates a default; each comes from
/// the POCO.
/// </summary>
internal static class ConfigSchema
{
    /// <summary>How settings are written: enums by name, durations as text, indented.</summary>
    internal static readonly JsonSerializerOptions Options = new()
    {
        Converters = { new JsonStringEnumConverter() },
        WriteIndented = true,
    };

    /// <summary>
    /// How a settings file is read: comments and trailing commas allowed, as the configuration providers allow them,
    /// and a repeated key refused at the parse (a <see cref="JsonObject"/> would otherwise throw when enumerated).
    /// </summary>
    internal static readonly JsonDocumentOptions ParseOptions = new()
    {
        AllowDuplicateProperties = false,
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    private static readonly Lazy<JsonObject> DefaultTree = new(() => Serialize(new ServiceSettings()));

    /// <summary>Every setting at its default, enums as their names: the schema as JSON.</summary>
    internal static JsonObject Defaults() => (JsonObject)DefaultTree.Value.DeepClone();

    /// <summary><paramref name="settings"/> as the JSON a file would hold, every key present.</summary>
    internal static JsonObject Serialize(ServiceSettings settings) =>
        JsonSerializer.SerializeToNode(settings, Options)!.AsObject();

    /// <summary>The default at <paramref name="path"/> (<c>Proxy:Url</c>), or null when no setting has that path.</summary>
    internal static JsonNode? DefaultAt(string path) => Find(DefaultTree.Value, path);

    /// <summary>Whether <paramref name="path"/> names a group (<c>Proxy</c>) rather than a value.</summary>
    internal static bool IsGroup(string path) => DefaultAt(path) is JsonObject;

    /// <summary>Whether <paramref name="path"/> names a list (<c>Proxy:Bypass</c>).</summary>
    internal static bool IsList(string path) => DefaultAt(path) is JsonArray;

    /// <summary>Whether <paramref name="value"/> is what the setting at <paramref name="path"/> defaults to, compared as
    /// the binder reads it: text case-insensitively, <c>"true"</c> as <c>true</c>, a list item by item.</summary>
    internal static bool IsDefault(string path, JsonNode? value) =>
        DefaultAt(path) is { } fallback && SameValue(fallback, value);

    /// <summary>
    /// The keys under the <see cref="ConfigKeys.Section"/> configuration that name no setting, as file paths
    /// (<c>Proxy:Ur1</c>). A misspelt key in a sparse file would otherwise be silently ignored and its setting left at
    /// the default, so the start refuses it. A key nested under a value is reported at its full path.
    /// </summary>
    /// <summary>
    /// <see cref="UnknownKeys"/> of the whole configuration <paramref name="jenkinsSection"/>, split. A key in the
    /// config file (<paramref name="fileSection"/>, null when it was not read) is always <c>Unknown</c>: the upgrade
    /// moves every version 1 key there, so one left is misspelt. A key from elsewhere (a <c>Jenkins__</c> variable,
    /// the command line) that is a version 1 key is <c>Version1</c> with the key it moved to, since the upgrade
    /// rewrites only the file and the service must still start after it; any other key is <c>Unknown</c>.
    /// </summary>
    internal static (IReadOnlyList<string> Unknown, IReadOnlyList<(string Key, string Target)> Version1) SortUnknownKeys(
        IConfiguration jenkinsSection, IConfiguration? fileSection)
    {
        var inFile = new HashSet<string>(fileSection is null ? [] : UnknownKeys(fileSection),
            StringComparer.OrdinalIgnoreCase);
        var unknown = new List<string>();
        var version1 = new List<(string, string)>();
        foreach (var key in UnknownKeys(jenkinsSection))
        {
            if (inFile.Contains(key))
            {
                unknown.Add(key);
                continue;
            }

            // A relative AsEnumerable leaves the section itself out, so a key that holds the value is added here.
            var section = jenkinsSection.GetSection(key);
            var leaves = section.AsEnumerable(makePathsRelative: true)
                .Where(pair => pair.Value is not null)
                .Select(pair => key + ":" + pair.Key)
                .Prepend(section.Value is null ? null : key)
                .OfType<string>();
            foreach (var leaf in leaves)
            {
                if (ConfigFormatUpgrade.Version1Target(leaf) is { } target)
                {
                    version1.Add((leaf, target));
                }
                else
                {
                    unknown.Add(leaf);
                }
            }
        }

        return (unknown, version1);
    }

    internal static IReadOnlyList<string> UnknownKeys(IConfiguration jenkinsSection)
    {
        var unknown = new List<string>();
        Walk(jenkinsSection.GetChildren(), DefaultTree.Value, "");
        return unknown;

        void Walk(IEnumerable<IConfigurationSection> children, JsonObject schema, string prefix)
        {
            foreach (var child in children)
            {
                var path = prefix.Length == 0 ? child.Key : prefix + ":" + child.Key;
                var key = schema.Select(p => p.Key)
                    .FirstOrDefault(k => string.Equals(k, child.Key, StringComparison.OrdinalIgnoreCase));
                switch (key is null ? null : schema[key])
                {
                    case null when key is null:
                        unknown.Add(path);
                        break;
                    case JsonObject group:
                        Walk(child.GetChildren(), group, path);
                        break;
                    case JsonArray:
                        // A list's items are keyed 0, 1, …; anything nested deeper is no list item.
                        unknown.AddRange(child.GetChildren()
                            .Where(item => !int.TryParse(item.Key, out _) || item.GetChildren().Any())
                            .Select(item => path + ":" + item.Key));
                        break;
                    default:
                        unknown.AddRange(child.GetChildren().Select(item => path + ":" + item.Key));
                        break;
                }
            }
        }
    }

    /// <summary>
    /// Removes every key of <paramref name="root"/> that names no setting (<c>$schema</c> and <c>Version</c> are kept) and
    /// returns their paths. A value's own content is never walked: an object where a value belongs is kept for the
    /// start to refuse, as is <c>Inbound:WebSocketHeaders</c> written as an object.
    /// </summary>
    internal static IReadOnlyList<string> RemoveUnknown(JsonObject root)
    {
        var removed = new List<string>();
        Walk(root, DefaultTree.Value, "");
        return removed;

        void Walk(JsonObject node, JsonObject schema, string prefix)
        {
            foreach (var (key, value) in node.ToList())
            {
                var path = prefix.Length == 0 ? key : prefix + ":" + key;
                if (prefix.Length == 0 && (key == ConfigKeys.Schema
                    || string.Equals(key, ConfigKeys.Version, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                if (FindKey(schema, key) is not { } known)
                {
                    node.Remove(key);
                    removed.Add(path);
                }
                else if (schema[known] is JsonObject group && value is JsonObject child)
                {
                    Walk(child, group, path);
                }
            }
        }
    }

    /// <summary>Drops every value equal to its default and every group left empty: what a sparse file holds.</summary>
    internal static void RemoveDefaults(JsonObject root) => RemoveDefaults(root, "");

    private static void RemoveDefaults(JsonObject node, string prefix)
    {
        foreach (var (key, value) in node.ToList())
        {
            var path = prefix.Length == 0 ? key : prefix + ":" + key;
            if (value is JsonObject group && IsGroup(path))
            {
                RemoveDefaults(group, path);
                if (group.Count == 0)
                {
                    node.Remove(key);
                }
            }
            else if (value is null || IsDefault(path, value))
            {
                node.Remove(key);
            }
        }
    }

    /// <summary>The node at <paramref name="path"/> in <paramref name="root"/>, keys matched case-insensitively.</summary>
    internal static JsonNode? Find(JsonObject root, string path)
    {
        JsonNode? node = root;
        foreach (var segment in path.Split(':'))
        {
            if (node is not JsonObject obj || FindKey(obj, segment) is not { } key)
            {
                return null;
            }

            node = obj[key];
        }

        return node;
    }

    /// <summary>The key of <paramref name="obj"/> that is <paramref name="key"/>: the exact spelling, else one that
    /// differs only in case, as the binder matches it. Null when there is none.</summary>
    internal static string? FindKey(JsonObject obj, string key)
    {
        if (obj.ContainsKey(key))
        {
            return key;
        }

        foreach (var (candidate, _) in obj)
        {
            if (string.Equals(candidate, key, StringComparison.OrdinalIgnoreCase))
            {
                return candidate;
            }
        }

        return null;
    }

    /// <summary>Sets <paramref name="path"/> in <paramref name="root"/>, creating its group; an existing key in another
    /// case is replaced under the schema's spelling. A null <paramref name="value"/> removes the key.</summary>
    internal static void Set(JsonObject root, string path, JsonNode? value)
    {
        var segments = path.Split(':');
        var node = root;
        foreach (var segment in segments[..^1])
        {
            var key = FindKey(node, segment);
            if (key is null || node[key] is not JsonObject child)
            {
                if (key is not null)
                {
                    node.Remove(key);
                }

                child = new JsonObject();
                node[segment] = child;
            }

            node = child;
        }

        if (FindKey(node, segments[^1]) is { } existing)
        {
            node.Remove(existing);
        }

        if (value is not null)
        {
            node[segments[^1]] = value;
        }
    }

    /// <summary>The text the binder reads for a scalar: a string as written, anything else as its JSON.</summary>
    internal static string ScalarText(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue<string>(out var text) ? text : node?.ToJsonString() ?? "";

    private static bool SameValue(JsonNode fallback, JsonNode? value) => (fallback, value) switch
    {
        (_, null) => false,
        (JsonArray a, JsonArray b) => a.Count == b.Count && a.Zip(b).All(p => SameValue(p.First!, p.Second)),
        (JsonArray, _) or (_, JsonArray) or (JsonObject, _) or (_, JsonObject) => false,
        _ => string.Equals(ScalarText(fallback), ScalarText(value), StringComparison.OrdinalIgnoreCase),
    };
}
