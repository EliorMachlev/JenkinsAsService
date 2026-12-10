// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// How the service compares paths lexically: full, without a trailing separator, with one separator character, and
/// case-insensitively, as Windows compares them. Lexical only: a link or another alias for the same folder is not
/// seen here (that is <see cref="AgentDirectories.FinalPath"/> and <see cref="FileIdentity"/>).
/// </summary>
internal static class PathRules
{
    /// <summary>
    /// <paramref name="path"/> made full, its trailing separator removed and every <c>/</c> made <c>\</c>: the form
    /// <see cref="SamePath"/> and <see cref="IsStrictlyInside"/> compare. For comparison only, never for opening.
    /// </summary>
    internal static string Normalize(string path) =>
        Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)).Replace('/', '\\');

    /// <summary>Whether two paths name the same file or folder, as far as their text says.</summary>
    internal static bool SamePath(string first, string second) =>
        string.Equals(Normalize(first), Normalize(second), StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Whether <paramref name="path"/> lies below <paramref name="root"/> at any depth (not at it). Both must already
    /// be <see cref="Normalize"/>d.
    /// </summary>
    internal static bool IsStrictlyInside(string path, string root) =>
        path.Length > root.Length + 1
        && path.StartsWith(root, StringComparison.OrdinalIgnoreCase)
        && path[root.Length] == '\\';
}
