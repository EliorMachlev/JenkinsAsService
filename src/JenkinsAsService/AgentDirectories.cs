// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The optional agent folders - <c>Agent:JarCacheDirectory</c> (<c>-jar-cache</c>), <c>Agent:TempDirectory</c>
/// (<c>-Djava.io.tmpdir</c>, and <c>TEMP</c>/<c>TMP</c> for build steps) and <c>Agent:HomeDirectory</c>
/// (<c>-Duser.home</c>) - and the rule all three share. Empty leaves the agent's own default. A relative value
/// is a folder under the data directory (environment variables expanded first), which is where it is meant to
/// go: it inherits the data folder's ACL and uninstall's purge removes it with the tree. A fully qualified
/// value is used as written; the installer neither creates nor ACLs it, and purge leaves it alone.
/// </summary>
internal static class AgentDirectories
{
    private static readonly char[] SeparatorChars = ['\\', '/'];

    // Invalid in a Windows path whatever the host OS (the tests run on Linux too, where only NUL is invalid).
    private static readonly char[] InvalidPathChars = ['"', '<', '>', '|', '*', '?'];

    /// <summary>
    /// Whether <paramref name="value"/> is usable: empty, a fully qualified path (<c>D:\cache</c>,
    /// <c>\\server\share\cache</c>), or a relative path that stays under the data directory (no <c>..</c>
    /// segment climbing out). Drive-relative (<c>D:cache</c>) and root-relative (<c>\cache</c>) forms are refused:
    /// they resolve against whatever the current drive or directory is when the service starts.
    /// </summary>
    internal static bool IsValid(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return true;
        }

        var path = Environment.ExpandEnvironmentVariables(value.Trim());
        if (path.IndexOfAny(InvalidPathChars) >= 0 || path.Any(char.IsControl))
        {
            return false;
        }

        if (IsFullyQualified(path))
        {
            return true;
        }

        if (path.Contains(':', StringComparison.Ordinal) || SeparatorChars.Contains(path[0]))
        {
            return false;
        }

        var depth = 0;
        foreach (var segment in path.Split(SeparatorChars, StringSplitOptions.RemoveEmptyEntries))
        {
            depth += segment switch
            {
                ".." => -1,
                "." => 0,
                _ => 1,
            };
            if (depth < 0)
            {
                return false;
            }
        }

        return depth > 0;
    }

    /// <summary>
    /// The absolute folder <paramref name="value"/> names, or null when it is empty (the agent's default).
    /// Assumes <see cref="IsValid"/>. Does not create it.
    /// </summary>
    internal static string? Resolve(string dataDirectory, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var path = Environment.ExpandEnvironmentVariables(value.Trim());
        var full = IsFullyQualified(path) ? path : Path.Join(dataDirectory, path);
        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(full));
    }

    /// <summary>
    /// Whether the temp folder may be emptied at service start: only when it is a folder of its own strictly
    /// inside the data directory, holding none of the folders in <paramref name="inUse"/> (the work directory,
    /// the agent cache, the home folder, ...). A temp folder set to the data directory, to a shared location
    /// such as <c>C:\Windows\Temp</c>, or to a parent of the work directory is never emptied.
    /// </summary>
    internal static bool MayClean(string tempDirectory, string dataDirectory, IEnumerable<string?> inUse)
    {
        var temp = Normalize(tempDirectory);
        if (!IsStrictlyInside(temp, Normalize(dataDirectory)))
        {
            return false;
        }

        return inUse.OfType<string>().Select(Normalize)
            .All(other => !string.Equals(other, temp, StringComparison.OrdinalIgnoreCase) && !IsStrictlyInside(other, temp));
    }

    /// <summary>
    /// Deletes what a previous run left in <paramref name="tempDirectory"/>, keeping the folder itself.
    /// Best-effort: a file still held open (a build step that outlived the last agent) is skipped and reported.
    /// Returns the number of entries that could not be deleted.
    /// </summary>
    internal static int Clean(string tempDirectory, Action<string>? warn = null)
    {
        var info = new DirectoryInfo(tempDirectory);
        if (!info.Exists)
        {
            return 0;
        }

        var skipped = 0;
        foreach (var entry in info.EnumerateFileSystemInfos())
        {
            try
            {
                // A link (junction or symlink) is removed itself, never followed: its target is not ours.
                if (entry is DirectoryInfo directory && entry.LinkTarget is null)
                {
                    directory.Delete(recursive: true);
                }
                else
                {
                    entry.Delete();
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                skipped++;
            }
        }

        if (skipped > 0)
        {
            warn?.Invoke($"{ConfigKeys.Agent.TempDirectoryPath}: {skipped} item(s) from an earlier run are in use and were left in place.");
        }

        return skipped;
    }

    private static bool IsFullyQualified(string path) =>
        Path.IsPathFullyQualified(path)
        || (path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && SeparatorChars.Contains(path[2]))
        || path.StartsWith(@"\\", StringComparison.Ordinal);

    private static string Normalize(string path) =>
        Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)).Replace('/', '\\');

    private static bool IsStrictlyInside(string path, string root) =>
        path.Length > root.Length + 1
        && path.StartsWith(root, StringComparison.OrdinalIgnoreCase)
        && path[root.Length] == '\\';
}
