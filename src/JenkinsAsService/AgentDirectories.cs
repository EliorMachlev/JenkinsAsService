// Copyright (c) 2024 All rights reserved

using System.Security.Principal;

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

    /// <summary>What a folder setting accepts, in words: the validator's message and <c>update-secret</c>'s share it.</summary>
    internal const string FolderFormat = "a folder under the data directory (e.g. temp) or a fully qualified path "
        + "(e.g. D:\\agent\\temp), without \" < > | * ? and without .. climbing out of the data directory";

    /// <summary>What a file setting accepts, in words, with <paramref name="example"/> as the relative example.</summary>
    internal static string FileFormat(string example) => $"a file under the data directory (e.g. {example}) or a fully "
        + "qualified path, without \" < > | * ? and without .. climbing out of the data directory";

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
            var step = SegmentDepth(segment);
            if (step is null)
            {
                return false;
            }

            depth += step.Value;
            if (depth < 0)
            {
                return false;
            }
        }

        return depth > 0;
    }

    // How a relative segment moves the depth, judged by the name Windows actually uses: it strips trailing
    // periods and spaces, so ".. ." or "..." would otherwise count as a folder while naming none (the path
    // resolving to the data directory itself, or above it). Only the exact "." and ".." keep their meaning;
    // any other segment that normalizes to nothing is refused (null).
    private static int? SegmentDepth(string segment) => segment switch
    {
        ".." => -1,
        "." => 0,
        _ when segment.TrimEnd('.', ' ').Length == 0 => null,
        _ => 1,
    };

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
    /// such as <c>C:\Windows\Temp</c>, or to a parent of the work directory is never emptied. Nor is one at or
    /// inside a folder of <paramref name="owned"/> (a temp folder inside the work directory stays eligible; one
    /// inside the remoting internal folder or the home folder does not).
    /// </summary>
    internal static bool MayClean(string tempDirectory, string dataDirectory, IEnumerable<string?> inUse,
        IEnumerable<string?>? owned = null)
    {
        var temp = PathRules.Normalize(tempDirectory);
        var data = PathRules.Normalize(dataDirectory);
        if (!PathRules.IsStrictlyInside(temp, data) || IsLinkedBelow(tempDirectory, dataDirectory))
        {
            return false;
        }

        // Compared by where each folder really is, so a junction cannot hide an in-use folder inside the temp folder
        // (Agent:HomeDirectory = home, with data\home a junction to data\temp). An unresolvable link: skip cleanup.
        // On Windows also by file identity, which catches the aliases with no link on them (FileIdentity).
        var realTemp = FinalPath(tempDirectory);
        if (realTemp is null)
        {
            return false;
        }

        foreach (var other in inUse.OfType<string>())
        {
            var lexical = PathRules.Normalize(other);
            var real = FinalPath(other);
            if (real is null || Overlaps(lexical, temp) || Overlaps(real, realTemp) || FileIdentity.IsAtOrBelow(real, realTemp))
            {
                return false;
            }
        }

        // A folder whose whole tree belongs to something else (remoting's internal folder with its logs, the home
        // folder with .m2): a temp folder inside it would empty part of that tree.
        foreach (var other in (owned ?? []).OfType<string>())
        {
            var lexical = PathRules.Normalize(other);
            var real = FinalPath(other);
            if (real is null || Overlaps(temp, lexical) || Overlaps(realTemp, real) || FileIdentity.IsAtOrBelow(realTemp, real))
            {
                return false;
            }
        }

        return true;
    }

    // An in-use folder at or below the temp folder would lose its contents. The reverse is fine: a temp folder
    // inside the work directory empties only itself.
    private static bool Overlaps(string other, string temp) =>
        string.Equals(other, temp, StringComparison.OrdinalIgnoreCase) || PathRules.IsStrictlyInside(other, temp);

    /// <summary>
    /// <paramref name="path"/> with every junction or symbolic link on it, at any level, replaced by its final
    /// target (normalized like <see cref="PathRules.Normalize"/>), or null when a link cannot be resolved. The part from the
    /// first missing folder on is kept as written: nothing exists there for a link to redirect.
    /// </summary>
    internal static string? FinalPath(string path) => Resolved(path, 0) is { } resolved ? PathRules.Normalize(resolved) : null;

    // Windows gives up after 63 reparse points; a deeper chain is a loop (a link into a folder below itself).
    private const int MaxLinkDepth = 63;

    private static string? Resolved(string path, int depth)
    {
        if (depth > MaxLinkDepth)
        {
            return null;
        }

        try
        {
            var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
            var root = Path.GetPathRoot(full) ?? "";
            var current = root;
            var parts = full[root.Length..].Split(SeparatorChars, StringSplitOptions.RemoveEmptyEntries);
            for (var i = 0; i < parts.Length; i++)
            {
                var next = Path.Join(current, parts[i]);
                // The link test comes first: a dangling link (or a loop) does not "exist", but it is not a missing
                // folder either, and where it leads cannot be told, so it fails the whole check.
                var info = new DirectoryInfo(next);
                if (info.LinkTarget is not null)
                {
                    var target = info.ResolveLinkTarget(returnFinalTarget: true);
                    if (target is null || !target.Exists)
                    {
                        return null;
                    }

                    // The target's own ancestors may be links too: resolve it from the top again.
                    var resolved = Resolved(target.FullName, depth + 1);
                    if (resolved is null)
                    {
                        return null;
                    }

                    next = resolved;
                }
                else if (!info.Exists)
                {
                    return Path.Join([next, .. parts[(i + 1)..]]);
                }

                current = next;
            }

            return current;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    // Containment above is lexical. A junction or symlink at the temp folder, or at any folder between it and the
    // data directory, would make it name some other directory (a shared one, say) whose contents Clean would
    // then delete: enumerating the root follows the link. So any link on that stretch disqualifies it.
    private static bool IsLinkedBelow(string path, string root) => IsLinkedBelow(path, root, IsLink);

    /// <summary>
    /// <see cref="IsLinkedBelow(string, string)"/> with the per-folder test passed in, so a test can make it fail.
    /// A folder that cannot be examined (access denied on its attributes or its link target, say) counts as a
    /// link: cleanup is optional, and an exception here would otherwise stop the service starting.
    /// </summary>
    internal static bool IsLinkedBelow(string path, string root, Func<string, bool> isLink)
    {
        try
        {
            var top = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
            for (var current = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
                 current is not null && current.Length > top.Length;
                 current = Path.GetDirectoryName(current))
            {
                if (isLink(current))
                {
                    return true;
                }
            }

            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return true;
        }
    }

    private static bool IsLink(string folder)
    {
        var info = new DirectoryInfo(folder);
        return info.Exists && (info.Attributes.HasFlag(FileAttributes.ReparsePoint) || info.LinkTarget is not null);
    }

    /// <summary>
    /// Deletes what a previous run left in <paramref name="tempDirectory"/>, keeping the folder itself.
    /// Best-effort: a file still held open (a build step that outlived the last agent) is skipped and reported,
    /// and a folder that cannot be listed is left as it is - an optional cleanup must never stop the agent
    /// starting. Returns the number of entries that could not be deleted (an unlisted remainder counts as one).
    /// <para>
    /// On Windows the folder is first given the service-only DACL (<see cref="ServiceFolderAcl"/>): the data folder
    /// inherits ProgramData's "Users may create" entry, so another local user could otherwise plant a tree here
    /// and swap a folder in it for a junction while the service deletes it. A temp folder that user owns is not
    /// touched at all, and inside it only folders owned by SYSTEM, Administrators or the service identity are
    /// entered - nobody else can rearrange those - so a folder planted before the DACL changed is left in place.
    /// Links are removed, never followed; read-only files are deleted too (build tools leave plenty).
    /// </para>
    /// </summary>
    internal static int Clean(string tempDirectory, Action<string>? warn = null, CancellationToken cancellationToken = default)
    {
        var info = new DirectoryInfo(tempDirectory);
        if (!info.Exists)
        {
            return 0;
        }

        // Read once: every folder of the tree is checked against it.
        SecurityIdentifier? serviceIdentity = null;
        if (OperatingSystem.IsWindows())
        {
            serviceIdentity = ServiceFolderAcl.CurrentUser();
            if (!ServiceFolderAcl.IsOwnedByService(info, serviceIdentity))
            {
                warn?.Invoke($"{ConfigKeys.Agent.TempDirectoryPath}: the folder is not owned by SYSTEM, Administrators or " +
                    "the service account, so it is not emptied. Delete it and let the service re-create it.");
                return 1;
            }

            if (ServiceFolderAcl.Restrict(tempDirectory) is { } aclError)
            {
                warn?.Invoke($"{ConfigKeys.Agent.TempDirectoryPath}: the folder's access could not be restricted to the " +
                    $"service ({aclError}), so it is not emptied.");
                return 1;
            }
        }

        var skipped = 0;
        string? listingError = null;
        try
        {
            skipped = DeleteContents(info, serviceIdentity, cancellationToken);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            listingError = ex.Message;
            skipped++;
        }

        if (listingError is not null)
        {
            warn?.Invoke($"{ConfigKeys.Agent.TempDirectoryPath}: the folder could not be listed ({listingError}), " +
                "so what an earlier run left in it stays in place.");
        }
        else if (skipped > 0)
        {
            warn?.Invoke($"{ConfigKeys.Agent.TempDirectoryPath}: {skipped} item(s) from an earlier run could not be " +
                "deleted (in use, or not owned by the service) and were left in place.");
        }

        return skipped;
    }

    private const string AsideMarker = ".old-";

    /// <summary>
    /// Moves what is in <paramref name="tempDirectory"/> out of the way: the folder is renamed to a sibling
    /// <c>&lt;name&gt;.old-&lt;8 hex digits&gt;</c> and an empty one takes its place, so the agent can start at once and
    /// the old tree is deleted later (<see cref="RemoveAside"/>). Returns false when the move is refused (a build
    /// process still holds something open inside it); the caller then empties the folder in place instead.
    /// <paramref name="aside"/> is null when there was nothing to move.
    /// </summary>
    internal static bool TrySetAside(string tempDirectory, out string? aside)
    {
        aside = null;
        var info = new DirectoryInfo(tempDirectory);
        try
        {
            if (!info.Exists || !info.EnumerateFileSystemInfos().Any())
            {
                return true;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false; // Clean restricts its access first, then lists it, or warns: never fatal to the start
        }

        // A folder another user owns is not touched at all, as Clean leaves it (and warns): moved aside, it would
        // only become an aside RemoveAside refuses to delete.
        if (OperatingSystem.IsWindows() && !ServiceFolderAcl.IsOwnedByService(info, ServiceFolderAcl.CurrentUser()))
        {
            return false;
        }

        var target = Path.Join(Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(info.FullName)),
            info.Name + AsideMarker + Guid.NewGuid().ToString("N")[..AsideSuffixLength]);
        try
        {
            info.MoveTo(target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }

        aside = target;
        try
        {
            Directory.CreateDirectory(tempDirectory);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Moved already: the aside is still deleted later, and the folder is re-created, with a warning naming
            // the setting, before each bring-up.
        }

        return true;
    }

    private const int AsideSuffixLength = 8;

    /// <summary>
    /// The folders <see cref="TrySetAside"/> left next to <paramref name="tempDirectory"/> - from this run's move or
    /// from a run that stopped before it finished deleting. Matches the exact name shape only, never a look-alike.
    /// </summary>
    internal static IReadOnlyList<string> FindAside(string tempDirectory)
    {
        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(tempDirectory));
        var parent = Path.GetDirectoryName(full);
        if (parent is null || !Directory.Exists(parent))
        {
            return [];
        }

        var prefix = Path.GetFileName(full) + AsideMarker;
        return [.. Directory.EnumerateDirectories(parent, prefix + "*")
            .Where(d => IsAsideName(Path.GetFileName(d), prefix))];
    }

    private static bool IsAsideName(string name, string prefix) =>
        name.Length == prefix.Length + AsideSuffixLength
        && name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
        && name[prefix.Length..].All(Uri.IsHexDigit);

    /// <summary>
    /// Deletes a folder <see cref="FindAside"/> found, with what is in it. A link is removed as itself and never
    /// entered; the folder is held open (<see cref="DirectoryGuard"/>) from before it is inspected until it is
    /// emptied. What cannot be deleted (in use, not owned by the service) is reported through
    /// <paramref name="warn"/> and left for the next start.
    /// </summary>
    internal static void RemoveAside(string aside, Action<string>? warn, CancellationToken cancellationToken)
    {
        var info = new DirectoryInfo(aside);
        int skipped;
        using (var guard = DirectoryGuard.Open(aside))
        {
            if (guard is null)
            {
                warn?.Invoke($"{aside} could not be opened to delete the temp files an earlier run left in it.");
                return;
            }

            if (guard.IsLink)
            {
                skipped = -1;
            }
            else
            {
                skipped = Clean(aside, warn, cancellationToken);
            }
        }

        if (skipped <= 0)
        {
            try
            {
                info.Delete(); // empty, or a link: removed as itself
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                warn?.Invoke($"{aside} could not be removed: {ex.Message}");
            }
        }
    }

    // The entries of the top folder; a listing failure there propagates (reported as "could not be listed").
    private static int DeleteContents(DirectoryInfo directory, SecurityIdentifier? serviceIdentity,
        CancellationToken cancellationToken)
    {
        var skipped = 0;
        foreach (var entry in directory.EnumerateFileSystemInfos())
        {
            cancellationToken.ThrowIfCancellationRequested();
            skipped += TryDelete(entry, serviceIdentity, cancellationToken) ? 0 : 1;
        }

        return skipped;
    }

    private static bool TryDelete(FileSystemInfo entry, SecurityIdentifier? serviceIdentity, CancellationToken cancellationToken)
    {
        try
        {
            // A link (junction or symlink) is removed itself, never followed: its target is not ours. So is any
            // other reparse point; a non-empty one fails the delete below and is left.
            var isLink = entry.LinkTarget is not null || entry.Attributes.HasFlag(FileAttributes.ReparsePoint);
            if (entry is DirectoryInfo directory && !isLink
                && OperatingSystem.IsWindows() && !ServiceFolderAcl.IsOwnedByService(directory, serviceIdentity))
            {
                return false;
            }

            // Read-only files and folders refuse a plain delete (and off Windows a read-only folder refuses the
            // delete of its contents), so the flag goes first. A link's own attributes are left: they are its
            // target's on some systems.
            if (!isLink && entry.Attributes.HasFlag(FileAttributes.ReadOnly))
            {
                entry.Attributes &= ~FileAttributes.ReadOnly;
            }

            if (entry is DirectoryInfo folder && !isLink && DeleteContents(folder, serviceIdentity, cancellationToken) > 0)
            {
                return false;
            }

            entry.Delete();
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool IsFullyQualified(string path) =>
        Path.IsPathFullyQualified(path)
        || (path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && SeparatorChars.Contains(path[2]))
        || path.StartsWith(@"\\", StringComparison.Ordinal);
}
