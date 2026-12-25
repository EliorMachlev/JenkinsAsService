// Copyright (c) 2024 All rights reserved
using System.Text.Json;

namespace JenkinsAsService.Tests;

/// <summary>Reads a written config by its version 2 key path (<c>Logging:Level</c>), as ConfigKeys names it.</summary>
internal static class ConfigJson
{
    internal static JsonElement Read(string basePath) =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(basePath, ConfigKeys.FileName))).RootElement;

    internal static JsonElement At(this JsonElement root, string path)
    {
        foreach (var part in path.Split(':'))
        {
            root = root.GetProperty(part);
        }

        return root;
    }

    internal static bool Has(this JsonElement root, string path)
    {
        foreach (var part in path.Split(':'))
        {
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty(part, out root))
            {
                return false;
            }
        }

        return true;
    }

    internal static string?[] Strings(this JsonElement root, string path) =>
        [.. root.At(path).EnumerateArray().Select(e => e.GetString())];
}
