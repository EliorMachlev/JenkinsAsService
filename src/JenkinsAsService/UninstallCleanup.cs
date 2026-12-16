// Copyright (c) 2024 All rights reserved

using System.Runtime.Versioning;
using System.Security.AccessControl;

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
    /// Directories that must never be deleted or restricted as a data directory, even if configured as one.
    /// <para>
    /// Resolved once at first use rather than on every call: <see cref="Environment.GetFolderPath"/> hits the
    /// shell API per invocation, and these lists are fixed for the life of the process.
    /// </para>
    /// </summary>
    private static readonly ProtectedLocations Protected = ProtectedLocations.Build();

    /// <summary>
    /// The four ways a path can be off limits.
    /// <list type="bullet">
    /// <item><see cref="Exact"/>: the folder itself (<c>%ProgramData%</c>, the running account's profile). Folders
    /// below it are fine; the shipped default lives in <c>%ProgramData%</c>.</item>
    /// <item><see cref="Trees"/>: the folder and everything below it. Nothing under <c>%WINDIR%</c> is a data
    /// directory of ours, and <c>C:\Windows\System32\drivers</c> passes a depth check easily.</item>
    /// <item><see cref="DeleteOnlyTrees"/>: Program Files. A tree for a recursive delete (<c>C:\Program Files\Java</c>
    /// must never go), but only the folder itself for a restriction: earlier releases accepted a data folder such as
    /// <c>C:\Program Files\JenkinsAgentData</c>, an upgrade recovers it, and the checked <c>grant-data-access</c>
    /// refusing it would abort that upgrade.</item>
    /// <item><see cref="ProfileRoots"/>: the folder holding the user profiles (<c>C:\Users</c>) and each profile in
    /// it. This runs as SYSTEM, whose own profile sits under <c>%WINDIR%</c>, so the <c>UserProfile</c> entry alone
    /// never covered <c>C:\Users\alice</c>, which is two levels deep and would otherwise pass.</item>
    /// </list>
    /// All entries are <see cref="PathRules.Normalize"/>d.
    /// </summary>
    private sealed record ProtectedLocations(
        HashSet<string> Exact, string[] Trees, string[] DeleteOnlyTrees, string[] ProfileRoots)
    {
        internal static ProtectedLocations Build()
        {
            var exact = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var folder in (Environment.SpecialFolder[])
                [Environment.SpecialFolder.CommonApplicationData, Environment.SpecialFolder.UserProfile])
            {
                AddFolder(exact, Environment.GetFolderPath(folder));
            }

            var trees = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var folder in (Environment.SpecialFolder[])
                [
                    Environment.SpecialFolder.Windows,
                    Environment.SpecialFolder.System,
                    Environment.SpecialFolder.SystemX86,
                ])
            {
                AddFolder(trees, Environment.GetFolderPath(folder));
            }

            var deleteOnlyTrees = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var folder in (Environment.SpecialFolder[])
                [Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86])
            {
                AddFolder(deleteOnlyTrees, Environment.GetFolderPath(folder));
            }

            // %PUBLIC% is C:\Users\Public for every account, SYSTEM included; the current profile's parent covers
            // an interactive run (tests, the console commands).
            var profileRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            AddFolder(profileRoots, ParentOf(Environment.GetEnvironmentVariable("PUBLIC")));
            AddFolder(profileRoots, ParentOf(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)));

            return new ProtectedLocations(exact, [.. trees], [.. deleteOnlyTrees], [.. profileRoots]);
        }

        internal bool Covers(string normalized, bool forDelete)
        {
            if (Exact.Contains(normalized))
            {
                return true;
            }

            foreach (var tree in Trees)
            {
                if (IsOrIsInside(normalized, tree))
                {
                    return true;
                }
            }

            foreach (var tree in DeleteOnlyTrees)
            {
                if (forDelete ? IsOrIsInside(normalized, tree)
                    : string.Equals(normalized, tree, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            foreach (var profiles in ProfileRoots)
            {
                if (string.Equals(normalized, profiles, StringComparison.OrdinalIgnoreCase)
                    || (PathRules.IsStrictlyInside(normalized, profiles)
                        && normalized.IndexOf('\\', profiles.Length + 1) < 0))
                {
                    return true; // the profiles folder, or one whole profile in it
                }
            }

            return false;
        }

        private static bool IsOrIsInside(string normalized, string tree) =>
            string.Equals(normalized, tree, StringComparison.OrdinalIgnoreCase)
            || PathRules.IsStrictlyInside(normalized, tree);

        private static string? ParentOf(string? path) =>
            string.IsNullOrEmpty(path) || !Path.IsPathFullyQualified(path) ? null : Path.GetDirectoryName(path);

        private static void AddFolder(HashSet<string> set, string? path)
        {
            if (!string.IsNullOrEmpty(path) && Path.IsPathFullyQualified(path))
            {
                // A drive root is refused by its own check; as a tree it would cover the whole drive.
                var root = Path.GetPathRoot(path);
                if (string.IsNullOrEmpty(root) || !PathRules.SamePath(path, root))
                {
                    set.Add(PathRules.Normalize(path));
                }
            }
        }
    }

    /// <summary>
    /// Whether <paramref name="path"/> is safe to delete recursively.
    /// <para>
    /// <c>Agent:DataDirectory</c> is operator-supplied, and this runs as SYSTEM during uninstall with a
    /// recursive delete — the one place in this product where a bad config value could take the machine with
    /// it. A path is rejected unless it is absolute, is not a drive root, sits at least two levels below the
    /// root (so <c>C:\Data</c> is refused), is not a well-known system directory, does not lie inside
    /// <c>%WINDIR%</c> or Program Files, and is not a whole user profile.
    /// </para>
    /// </summary>
    internal static bool IsSafeToDelete(string? path) =>
        TryResolveOwnFolder(path, forDelete: true, out var full, out var root)
        // Deleting C:\Something wholesale is never what was meant.
        && CountSegments(full.AsSpan(root.Length)) >= MinimumSegmentsBelowRoot;

    /// <summary>
    /// Whether <paramref name="path"/> may be given a DACL of its own (<c>grant-data-access</c>): the checks of
    /// <see cref="IsSafeToDelete"/> without the depth minimum, so <c>D:\Jenkins</c> qualifies but a drive root,
    /// a well-known system folder or a path that is not fully qualified does not. Replacing the DACL of
    /// <c>%ProgramData%</c> itself would lock every local user out of it. A folder inside Program Files qualifies
    /// here though not for a delete: earlier releases accepted one as the data folder, and upgrades must keep it.
    /// </summary>
    internal static bool IsSafeToRestrict(string? path) => TryResolveOwnFolder(path, forDelete: false, out _, out _);

    private static bool TryResolveOwnFolder(string? path, bool forDelete, out string full, out string root)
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

        return !Protected.Covers(PathRules.Normalize(full), forDelete);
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
    internal static void Purge(string basePath, string? dataDirectory, Action<string> report, bool keepDataDirectory = false)
    {
        if (keepDataDirectory)
        {
            report("Data directory kept (--config-only).");
        }
        else if (string.IsNullOrWhiteSpace(dataDirectory))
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

        // The installer's copy of the config (config-snapshot) holds the same secret; a crash can leave it behind.
        // So does a temp file ConfigFileWriter left when the process died between write and rename
        // (appsettings.json.<guid>.tmp, and the snapshot's); left behind, it also keeps the install folder.
        // Listed up front and guarded: a folder that cannot be listed must not stop the fixed names below.
        List<string> leftovers = [];
        try
        {
            if (Directory.Exists(basePath))
            {
                leftovers = Directory.EnumerateFiles(basePath, ConfigKeys.FileName + ".*.tmp")
                    .Where(p => p.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase))
                    .Select(Path.GetFileName)
                    .OfType<string>()
                    .ToList();
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            report($"Could not list {basePath} for leftover config temp files: {ex.Message}");
        }

        foreach (var name in new[] { ConfigKeys.FileName, ConfigSnapshotCommand.SnapshotFileName,
                     ConfigSnapshotCommand.NoConfigMarkerFileName }.Concat(leftovers))
        {
            var path = Path.Combine(basePath, name);
            if (File.Exists(path))
            {
                TryDo(() => File.Delete(path), $"Removed {path}", $"Could not remove {path}", report);
            }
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
        // With DELETE, so the root itself is removed through this handle once it is empty. Asking for DELETE is
        // refused while a process has the folder as its working folder (a console left open in it); its contents are
        // still removed then, through a guard without DELETE, and only the folder itself stays.
        // With WRITE_DAC too where granted, so the restriction below goes through the handle as well.
        var rootGuard = DirectoryGuard.OpenToDelete(root.FullName, secure: true)
            ?? DirectoryGuard.OpenToDelete(root.FullName);
        var rootDeletable = rootGuard is not null;
        rootGuard ??= DirectoryGuard.OpenToSecure(root.FullName) ?? DirectoryGuard.Open(root.FullName);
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

            // The link check covers only the last segment: a folder above it swapped for a junction would point the
            // restrict and the delete below at another tree.
            if (OperatingSystem.IsWindows() && !rootGuard.IsAt(root.FullName))
            {
                report($"Refusing to delete data directory '{dataDirectory}' — it is really at "
                    + $"'{rootGuard.FinalPath ?? "(unknown)"}' (a folder above it is a link); that is left alone.");
                return;
            }

            // As SYSTEM this leaves SYSTEM and Administrators only (the service is stopped by now). Through the held
            // handle, never by name: a held, empty root its owner turns into a junction in place would otherwise
            // send this SYSTEM DACL write to the junction's target.
            if (OperatingSystem.IsWindows() && RestrictHeld(rootGuard) is { } aclError)
            {
                // Still deleted: the walk below never follows a link, this only narrows who can race it.
                report($"Could not restrict data directory {dataDirectory} before removing it: {aclError}");
            }

            // With backup/restore enabled where the token holds them: the service-only folder (DataPaths.
            // ServiceFolderName) grants Administrators nothing, so an administrator's purge could not otherwise
            // remove it. Every entry is still held and checked before it is deleted (DirectoryGuard).
            if (OperatingSystem.IsWindows())
            {
                SecurityPrivileges.Run(() => DeleteTree(root, rootGuard.FinalPath, failures));
            }
            else
            {
                DeleteTree(root, rootGuard.FinalPath, failures);
            }

            if (failures.Count == 0 && OperatingSystem.IsWindows())
            {
                if (!rootDeletable)
                {
                    report($"Removed the contents of data directory {dataDirectory}; the folder itself is in use by "
                        + "another process and is left in place.");
                    return;
                }

                // Through the handle, not by name: it is gone when the guard is disposed below.
                TryDo(rootGuard.DeleteHeld, $"Removed data directory {dataDirectory}",
                    $"Could not remove data directory {dataDirectory}", report);
                return;
            }
        }
        finally
        {
            rootGuard.Dispose(); // an open folder cannot be removed by name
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

    /// <summary>The data folder's DACL reduced to SYSTEM and Administrators, written through the held handle.
    /// Returns the error message, or null on success.</summary>
    [SupportedOSPlatform("windows")]
    private static string? RestrictHeld(DirectoryGuard guard)
    {
        try
        {
            guard.WriteDacl(ServiceAcl.ProtectedDirectory(ServiceAcl.CurrentUserUnlessPrivileged(), FileSystemRights.Modify));
            return null;
        }
        catch (Exception ex) when (ServiceAcl.IsAclException(ex) || ex is InvalidOperationException)
        {
            return ex.Message;
        }
    }

    /// <summary>
    /// Deletes everything below <paramref name="directory"/> (not the folder itself). A link of any kind is
    /// deleted as an entry of its own; a real folder is re-checked immediately before it is descended into.
    /// <para>
    /// Holding a folder does not stop its owner turning it, once empty, into a junction in place, and the listing
    /// below is by name. So, as in <see cref="DataDirectoryAcl"/>, every entry is held and must really be at
    /// <paramref name="finalPath"/> (the held folder's final path) plus its name: a junction's target fails that,
    /// and nothing in it is deleted. Null only off Windows, where there is no final path to compare.
    /// </para>
    /// </summary>
    private static void DeleteTree(DirectoryInfo directory, string? finalPath, List<string> failures)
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
                DeleteEntry(entry, finalPath, failures);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                failures.Add($"Could not remove {entry.FullName}: {ex.Message}");
            }
        }
    }

    private static void DeleteEntry(FileSystemInfo entry, string? parentFinalPath, List<string> failures)
    {
        // Held before it is inspected (DirectoryGuard): an entry the user owns cannot be swapped for a junction
        // between the checks and the delete, nor, for a folder, while the walk is inside it.
        // Without DELETE when that is refused (a folder that is some process's working folder): its contents are
        // still removed, and only it is reported.
        var guard = DirectoryGuard.OpenToDelete(entry.FullName);
        var deletable = guard is not null;
        guard ??= DirectoryGuard.OpenEntry(entry.FullName);
        if (guard is null)
        {
            if (DirectoryGuard.ExistsAsWritten(entry.FullName))
            {
                failures.Add($"Could not remove {entry.FullName}: it could not be opened to remove it safely.");
            }

            return; // or gone since it was listed
        }

        if (OperatingSystem.IsWindows()
            && (guard.FinalPath is null || parentFinalPath is null
                || !string.Equals(guard.FinalPath, Path.Join(parentFinalPath, entry.Name), StringComparison.OrdinalIgnoreCase)))
        {
            guard.Dispose();
            failures.Add($"Could not remove {entry.FullName}: it is not where it was listed (a folder above it was "
                + "replaced by a link during the delete); it and what is below it are left alone.");
            return;
        }

        if (OperatingSystem.IsWindows())
        {
            // Deleted through the handle it was checked with: by name, after the handle is let go, a folder above it
            // that its owner emptied and turned into a junction would send the delete into the junction's target.
            // The held entry decides file, folder or link, not the listing, which may be stale.
            using (guard)
            {
                if (guard.IsDirectory && !guard.IsLink)
                {
                    var before = failures.Count;
                    DeleteTree(DirectoryGuard.ListingOf(entry.FullName), guard.FinalPath, failures);
                    if (failures.Count != before)
                    {
                        return;
                    }
                }

                if (!deletable)
                {
                    failures.Add($"Could not remove {entry.FullName}: another process has it open (as its working "
                        + "folder, or a file it has not shared for deletion).");
                    return;
                }

                guard.DeleteHeld(); // a link is removed as itself; it is never entered
            }

            return;
        }

        if (entry is not DirectoryInfo folder)
        {
            guard.Dispose(); // a file held without FILE_SHARE_DELETE cannot be deleted
            if (!IsLink(entry) && entry.Attributes.HasFlag(FileAttributes.ReadOnly))
            {
                // Git marks its object files read-only; Windows refuses to delete those until the flag is cleared.
                entry.Attributes &= ~FileAttributes.ReadOnly;
            }
        }
        else
        {
            if (!guard.IsLink)
            {
                var before = failures.Count;
                try
                {
                    DeleteTree(folder, guard.FinalPath, failures);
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

            guard.Dispose(); // a link is removed as itself, below; it is never entered (off Windows a link is a file)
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
