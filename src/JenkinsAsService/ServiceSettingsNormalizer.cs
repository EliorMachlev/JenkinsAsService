// Copyright (c) 2024 All rights reserved

using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace JenkinsAsService;

/// <summary>
/// Reconciles an existing appsettings.json against the current POCO schema: adds any schema key that
/// is absent (at its default), preserves the value of every key that is present, and prunes any key or
/// top-level section the schema does not define. Pure and deterministic — no I/O, no secret handling.
/// <para>
/// Keys are matched case-insensitively, as the configuration binder matches them: a hand-edited <c>"jenkins"</c> or
/// <c>"URL"</c> is the setting the service reads, so its value is kept (under the schema's spelling) rather than
/// pruned and replaced by the default - which for <c>Connection:Url</c> or <c>Secret:Value</c> would lose it. An exact
/// match wins over a variant spelling; any other spelling of the same key is pruned.
/// </para>
/// </summary>
internal static class ServiceSettingsNormalizer
{
    // Enums as strings ("Auto", "Unprotected", "Machine") so defaults match the shipped appsettings.json.
    private static readonly JsonSerializerOptions SchemaOptions = new()
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private static readonly JsonSerializerOptions OutputOptions = new() { WriteIndented = true };

    // A repeated key fails the parse, inside the no-op guard below. Left to the default, the parse succeeds and the
    // JsonObject throws an ArgumentException when it is first enumerated, which escaped the upgrade's handler and
    // failed (rolled back) the MSI upgrade over a config the service itself reads.
    // Comments and trailing commas as the service's own config provider and SecretWriter accept them: refused
    // here, the upgrade silently skipped the reconcile (and the EDEP migration) for a config the service runs on.
    private static readonly JsonDocumentOptions ParseOptions = new()
    {
        AllowDuplicateProperties = false,
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    internal static (string mergedJson, IReadOnlyList<string> addedPaths, IReadOnlyList<string> removedPaths)
        NormalizeJson(string existingJson) => NormalizeJson(existingJson, out _);

    /// <param name="existingJson">The config file's text.</param>
    /// <param name="migrated">
    /// True when an earlier build's EDEP setting was moved to its current key or rewritten in the named form. Neither
    /// adds nor removes a schema path, so a caller that writes only on added/removed paths must also write on this:
    /// otherwise the migration is never saved and the service warns about the old form at every start.
    /// </param>
    internal static (string mergedJson, IReadOnlyList<string> addedPaths, IReadOnlyList<string> removedPaths)
        NormalizeJson(string existingJson, out bool migrated)
    {
        migrated = false;
        var schema = new JsonObject
        {
            [ConfigKeys.Section] = SerializeDefaults(new ServiceSettings()),
            [ConfigKeys.TelemetrySection] = SerializeDefaults(new TelemetrySettings())
        };

        JsonObject existing;
        try
        {
            if (JsonNode.Parse(existingJson, documentOptions: ParseOptions) is not JsonObject parsed)
            {
                // Unparseable or non-object root (missing/corrupt file, a repeated key, or e.g. a top-level array) — a no-op,
                // never a destructive rewrite. Hand the original text back untouched.
                return (existingJson, [], []);
            }

            existing = parsed;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return (existingJson, [], []);
        }

        var added = new List<string>();
        var removed = new List<string>();
        var renamed = RenameLegacyEdepKey(existing);
        var merged = Reconcile(schema, existing, prefix: "", added, removed);
        migrated = MigrateEdepFormat(merged) | renamed;

        return (merged.ToJsonString(OutputOptions), added, removed);
    }

    // Earlier builds stored Hardening:ExternalDllExeProtection as Hardening:ProcessMitigations. Moved before the
    // reconcile, which would otherwise prune the old key and add the new one at its default - silently turning back
    // on a protection the operator had switched off for their builds. When both are present the new one wins.
    private static bool RenameLegacyEdepKey(JsonObject existing)
    {
        // Found whatever their case, as the reconcile finds every key: a case-sensitive miss here let the reconcile
        // prune the old key and add the new one at its default.
        if (FindKey(existing, ConfigKeys.Section) is not { } section
            || existing[section] is not JsonObject jenkins
            || FindKey(jenkins, ConfigKeys.Hardening.Name) is not { } hardeningKey
            || jenkins[hardeningKey] is not JsonObject hardening
            || FindKey(hardening, ConfigKeys.Hardening.LegacyProcessMitigations) is not { } oldKey)
        {
            return false;
        }

        var old = hardening[oldKey];
        hardening.Remove(oldKey);
        if (FindKey(hardening, ConfigKeys.Hardening.ExternalDllExeProtection) is null)
        {
            hardening[ConfigKeys.Hardening.ExternalDllExeProtection] = old;
        }

        return true;
    }

    // Hardening:ExternalDllExeProtection in an earlier build's format (three digits, or a level name) is rewritten in the
    // named form with the same effect, so an upgrade converts it once instead of the service warning at every start.
    // Anything else is preserved verbatim like every other value; a malformed one fails the start, not the upgrade.
    private static bool MigrateEdepFormat(JsonObject merged)
    {
        if (merged[ConfigKeys.Section]?[ConfigKeys.Hardening.Name] is JsonObject hardening
            && hardening[ConfigKeys.Hardening.ExternalDllExeProtection] is JsonValue value
            // A hand-written 111 may be a JSON number: the service reads it as "111" all the same.
            && (value.TryGetValue<string>(out var text)
                || (value.GetValueKind() == JsonValueKind.Number && (text = value.ToJsonString()) is not null))
            && !ExternalDllExeProtectionMask.TryParse(text, out _)
            && ExternalDllExeProtectionMask.TryFromLegacy(text, out var legacy))
        {
            hardening[ConfigKeys.Hardening.ExternalDllExeProtection] = legacy.ToString();
            return true;
        }

        return false;
    }

    /// <summary>The schema of <paramref name="poco"/> as JSON: every key at its default, enums as their names.</summary>
    internal static JsonObject Defaults<T>(T poco) => SerializeDefaults(poco);

    private static JsonObject SerializeDefaults<T>(T poco) =>
        JsonNode.Parse(JsonSerializer.Serialize(poco, SchemaOptions))!.AsObject();

    // Builds a new object shaped by `schema`, taking values from `existing` where a key exists and
    // recursing into sub-objects. Records dotted paths added (schema-only) and removed (existing-only).
    private static JsonObject Reconcile(JsonObject schema, JsonObject existing, string prefix,
        List<string> added, List<string> removed)
    {
        var result = new JsonObject();
        var used = new HashSet<string>(StringComparer.Ordinal);

        foreach (var (key, schemaValue) in schema)
        {
            var path = prefix.Length == 0 ? key : prefix + ":" + key;
            var existingKey = FindKey(existing, key);
            if (existingKey is not null)
            {
                used.Add(existingKey);
            }

            if (schemaValue is JsonObject schemaChild)
            {
                if (existingKey is not null && existing[existingKey] is JsonObject existingChild)
                {
                    result[key] = Reconcile(schemaChild, existingChild, path, added, removed);
                }
                else
                {
                    result[key] = (JsonObject)schemaChild.DeepClone();
                    RecordAddedLeaves(schemaChild, path, added);
                    if (existingKey is not null)
                    {
                        removed.Add(path); // existing had a non-object where the schema wants a section
                    }
                }
            }
            else if (existingKey is not null)
            {
                result[key] = existing[existingKey]?.DeepClone(); // preserve existing value verbatim
            }
            else
            {
                result[key] = schemaValue?.DeepClone();    // add default
                added.Add(path);
            }
        }

        foreach (var (key, _) in existing)
        {
            if (!used.Contains(key))
            {
                removed.Add(prefix.Length == 0 ? key : prefix + ":" + key);
            }
        }

        return result;
    }

    // The existing key that holds the schema's `key`: the exact spelling if present, else the first that differs
    // only in case. Null when there is none.
    private static string? FindKey(JsonObject existing, string key)
    {
        if (existing.ContainsKey(key))
        {
            return key;
        }

        foreach (var (candidate, _) in existing)
        {
            if (string.Equals(candidate, key, StringComparison.OrdinalIgnoreCase))
            {
                return candidate;
            }
        }

        return null;
    }

    private static void RecordAddedLeaves(JsonObject subtree, string prefix, List<string> added)
    {
        foreach (var (key, value) in subtree)
        {
            var path = prefix + ":" + key;
            if (value is JsonObject child)
            {
                RecordAddedLeaves(child, path, added);
            }
            else
            {
                added.Add(path);
            }
        }
    }
}
