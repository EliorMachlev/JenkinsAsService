// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// Removes what the MSI cannot: the CA-generated <c>appsettings.json</c> and the runtime data directory.
/// <para>
/// Windows Installer only removes files it installed. <c>appsettings.json</c> is written by the
/// <c>WriteConfig</c> custom action rather than laid down as a tracked file, and everything under the data
/// directory (logs, the cached <c>agent.jar</c>, the work tree) is created at runtime — so an uninstall left
/// all of it on disk, including a file holding the agent secret. This is the other half of the uninstall.
/// </para>
/// <para>
/// Invoked as the <c>purge</c> command from a deferred custom action sequenced before <c>RemoveFiles</c>
/// and conditioned on a genuine uninstall. It must <em>not</em> run during a major upgrade: WiX removes the
/// old product first (<c>Schedule="afterInstallInitialize"</c>), so a purge there would delete the config the
/// upgrade is supposed to reconcile and preserve.
/// </para>
/// </summary>
internal static class UninstallCleanup
{
    /// <summary>
    /// Minimum path segments below the root. One segment (<c>C:\Data</c>) is too close to the root to be a
    /// deliberate data directory, and too expensive to get wrong.
    /// </summary>
    private const int MinimumSegmentsBelowRoot = 2;

    /// <summary>Per-item failures listed in the uninstall log before the summary line; the rest are counted.</summary>
    private const int MaxReportedFailures = 10;

    /// <summary>
    /// Directories that must never be deleted as a data directory, even if configured as one.
    /// <para>
    /// Resolved once at first use rather than on every call: <see cref="Environment.GetFolderPath"/> hits the
    /// shell API per invocation, and this list is fixed for the life of the process. A
    /// <see cref="StringComparer.OrdinalIgnoreCase"/> set also turns the check into one hash lookup instead
    /// of a linear scan of string comparisons.
    /// </para>
    /// </summary>
    private static readonly HashSet<string> ProtectedPaths = BuildProtectedPaths();

    private static HashSet<string> BuildProtectedPaths()
    {
        Environment.SpecialFolder[] folders =
        [
            Environment.SpecialFolder.Windows,
            Environment.SpecialFolder.System,
            Environment.SpecialFolder.SystemX86,
            Environment.SpecialFolder.ProgramFiles,
            Environment.SpecialFolder.ProgramFilesX86,
            Environment.SpecialFolder.CommonApplicationData,
            Environment.SpecialFolder.UserProfile,
        ];

        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var folder in folders)
        {
            var path = Environment.GetFolderPath(folder);
            if (!string.IsNullOrEmpty(path))
            {
                paths.Add(PathRules.Normalize(path));
            }
        }

        return paths;
    }

    /// <summary>
    /// Whether <paramref name="path"/> is safe to delete recursively.
    /// <para>
    /// <c>Agent:DataDirectory</c> is operator-supplied, and this runs as SYSTEM during uninstall with a
    /// recursive delete — the one place in this product where a bad config value could take the machine with
    /// it. A path is rejected unless it is absolute, is not a drive root, sits at least two levels below the
    /// root (so <c>C:\Data</c> is refused), and is not a well-known system directory.
    /// </para>
    /// </summary>
    internal static bool IsSafeToDelete(string? path) =>
        TryResolveOwnFolder(path, out var full, out var root)
        // Deleting C:\Something wholesale is never what was meant.
        && CountSegments(full.AsSpan(root.Length)) >= MinimumSegmentsBelowRoot;

    /// <summary>
    /// Whether <paramref name="path"/> may be given a DACL of its own (<c>grant-data-access</c>): the checks of
    /// <see cref="IsSafeToDelete"/> without the depth minimum, so <c>D:\Jenkins</c> qualifies but a drive root,
    /// a well-known system folder or a path that is not fully qualified does not. Replacing the DACL of
    /// <c>%ProgramData%</c> itself would lock every local user out of it.
    /// </summary>
    internal static bool IsSafeToRestrict(string? path) => TryResolveOwnFolder(path, out _, out _);

    private static bool TryResolveOwnFolder(string? path, out string full, out string root)
    {
        full = string.Empty;
        root = string.Empty;
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        var trimmed = path.Trim();

        // Must be fully qualified BEFORE resolving. Path.GetFullPath would happily resolve "data\jenkins"
        // against the current directory - which, for a deferred custom action, is whatever msiexec happened
        // to be started from - and the result could then look deep enough to pass every check below.
        // Also rejects the drive-relative "C:dir" form.
        if (!Path.IsPathFullyQualified(trimmed))
        {
            return false;
        }

        try
        {
            full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(trimmed));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        root = Path.GetPathRoot(full) ?? string.Empty;
        if (root.Length == 0 || PathRules.SamePath(full, root))
        {
            return false; // a drive root, or not rooted at all
        }

        return !ProtectedPaths.Contains(PathRules.Normalize(full));
    }

    /// <summary>
    /// Counts non-empty path segments. Walks the span rather than calling <c>Split</c>, which would allocate
    /// an array and a string per segment purely to read its <c>Length</c>.
    /// </summary>
    private static int CountSegments(ReadOnlySpan<char> relativePath)
    {
        var count = 0;
        var inSegment = false;

        foreach (var c in relativePath)
        {
            if (c == Path.DirectorySeparatorChar || c == Path.AltDirectorySeparatorChar)
            {
                inSegment = false;
            }
            else if (!inSegment)
            {
                inSegment = true;
                count++;
            }
        }

        return count;
    }

    /// <summary>
    /// Deletes the data directory and the generated config. Never throws: an uninstall must complete even if
    /// a log file is still held open, so every failure is reported and swallowed.
    /// </summary>
    /// <param name="basePath">The install folder holding <c>appsettings.json</c>.</param>
    /// <param name="dataDirectory">The resolved data directory, or <c>null</c> to skip it.</param>
    internal static void Purge(string basePath, string? dataDirectory, Action<string> report)
    {
        if (string.IsNullOrWhiteSpace(dataDirectory))
        {
            report("No data directory configured — nothing to remove.");
        }
        else if (!IsSafeToDelete(dataDirectory))
        {
            // Loud, not silent: leaving data behind is recoverable, deleting the wrong tree is not.
            report($"Refusing to delete data directory '{dataDirectory}' — it is a system or root path.");
        }
        else if (Directory.Exists(dataDirectory))
        {
            RemoveDataDirectory(dataDirectory, report);
        }

        var configPath = Path.Combine(basePath, ConfigKeys.FileName);
        if (File.Exists(configPath))
        {
            TryDo(() => File.Delete(configPath),
                $"Removed {configPath}", $"Could not remove {configPath}", report);
        }
    }

    /// <summary>
    /// Deletes the data tree as SYSTEM without following a link anywhere in it.
    /// <para>
    /// The tree was writable by the service account, and on older installs by every local user (it inherited
    /// <c>%ProgramData%</c>'s DACL). A junction swapped in for a folder while a SYSTEM recursive delete walked it
    /// would redirect the delete to wherever it points. So the root is refused when it is a link, its DACL is first
    /// reduced to SYSTEM and Administrators (<see cref="ServiceFolderAcl"/>, propagated to every child that
    /// inherits) so nobody else can add entries while the walk runs, and the walk removes a link itself rather
    /// than descending into it. A user who owns a folder in the tree can still re-grant themselves access to it, so
    /// every folder is held open (<see cref="DirectoryGuard"/>) from before it is inspected until its contents are
    /// gone: it cannot be renamed or replaced by a junction in between, and neither can any folder above it.
    /// </para>
    /// </summary>
    private static void RemoveDataDirectory(string dataDirectory, Action<string> report)
    {
        // No trailing separator: with one, the link check would look at the link's target instead.
        var root = new DirectoryInfo(Path.TrimEndingDirectorySeparator(Path.GetFullPath(dataDirectory)));

        // Held for the whole walk, opened before it is inspected: nobody can swap the root for a link meanwhile.
        var rootGuard = DirectoryGuard.Open(root.FullName);
        if (rootGuard is null)
        {
            report($"Could not open data directory '{dataDirectory}' to remove it; it is left in place.");
            return;
        }

        var failures = new List<string>();
        try
        {
            if (rootGuard.IsLink)
            {
                report($"Refusing to delete data directory '{dataDirectory}' — it is a link (junction or symbolic "
                    + "link); its target is left alone.");
                return;
            }

            // As SYSTEM, ServiceFolderAcl leaves SYSTEM and Administrators only (the service is stopped by now).
            if (OperatingSystem.IsWindows() && ServiceFolderAcl.Restrict(root.FullName) is { } aclError)
            {
                // Still deleted: the walk below never follows a link, this only narrows who can race it.
                report($"Could not restrict data directory {dataDirectory} before removing it: {aclError}");
            }

            DeleteTree(root, failures);
        }
        finally
        {
            rootGuard.Dispose(); // an open folder cannot be removed
        }

        if (failures.Count == 0)
        {
            TryDo(() => root.Delete(recursive: false),
                $"Removed data directory {dataDirectory}", $"Could not remove data directory {dataDirectory}", report);
            return;
        }

        foreach (var failure in failures.Take(MaxReportedFailures))
        {
            report(failure);
        }

        report($"Could not remove data directory {dataDirectory}: {failures.Count} item(s) could not be removed.");
    }

    /// <summary>
    /// Deletes everything below <paramref name="directory"/> (not the folder itself). A link of any kind is
    /// deleted as an entry of its own; a real folder is re-checked immediately before it is descended into.
    /// </summary>
    private static void DeleteTree(DirectoryInfo directory, List<string> failures)
    {
        List<FileSystemInfo> entries;
        try
        {
            entries = directory.EnumerateFileSystemInfos("*", new EnumerationOptions
            {
                AttributesToSkip = 0,
                IgnoreInaccessible = false,
                RecurseSubdirectories = false,
            }).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            failures.Add($"Could not remove {directory.FullName}: {ex.Message}");
            return;
        }

        foreach (var entry in entries)
        {
            try
            {
                DeleteEntry(entry, failures);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                failures.Add($"Could not remove {entry.FullName}: {ex.Message}");
            }
        }
    }

    private static void DeleteEntry(FileSystemInfo entry, List<string> failures)
    {
        if (entry is DirectoryInfo folder)
        {
            // Held before it is inspected (DirectoryGuard): a folder the user owns cannot be swapped for a junction
            // between the link check and the walk, nor while the walk is inside it.
            var guard = DirectoryGuard.Open(folder.FullName);
            if (guard is null)
            {
                failures.Add($"Could not remove {folder.FullName}: it could not be opened to walk it safely.");
                return;
            }

            if (!guard.IsLink)
            {
                var before = failures.Count;
                try
                {
                    DeleteTree(folder, failures);
                }
                finally
                {
                    guard.Dispose(); // an open folder cannot be removed, so the guard goes before the folder
                }

                if (failures.Count == before)
                {
                    folder.Delete(recursive: false);
                }

                return;
            }

            guard.Dispose(); // a link is removed as itself, below; it is never entered
            folder.Refresh();

            // Windows removes a junction or directory symlink with RemoveDirectory; elsewhere a link is a file.
            if (OperatingSystem.IsWindows())
            {
                folder.Delete(recursive: false);
                return;
            }
        }
        else if (!IsLink(entry) && entry.Attributes.HasFlag(FileAttributes.ReadOnly))
        {
            // Git marks its object files read-only; Windows refuses to delete those until the flag is cleared.
            entry.Attributes &= ~FileAttributes.ReadOnly;
        }

        File.Delete(entry.FullName);
    }

    private static bool IsLink(FileSystemInfo entry) =>
        entry.Attributes.HasFlag(FileAttributes.ReparsePoint) || entry.LinkTarget is not null;

    private static void TryDo(Action action, string success, string failure, Action<string> report)
    {
        try
        {
            action();
            report(success);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            report($"{failure}: {ex.Message}");
        }
    }
}
