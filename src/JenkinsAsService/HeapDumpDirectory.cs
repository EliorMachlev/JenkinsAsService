// Copyright (c) 2024 All rights reserved

using System.Runtime.Versioning;

namespace JenkinsAsService;

/// <summary>
/// The folder the agent JVM writes heap dumps into when <c>Agent:HeapDumpOnOutOfMemory</c> is on:
/// <c>&lt;data dir&gt;\heapdumps</c> (<see cref="DataPaths.ResolveHeapDumpDirectory"/>).
/// <para>
/// <b>Access.</b> A heap dump is a copy of the agent's memory, so it holds the agent secret and whatever
/// credentials the builds handed the agent. The rest of the data tree inherits its parent's DACL (the MSI adds
/// the service account to it); this folder instead gets the same shape as the secret file
/// (<see cref="AgentSecretFile"/>): inheritance off, SYSTEM and Administrators full control, the service
/// identity Modify - so a user who can read the data folder still cannot read a dump.
/// </para>
/// <para>
/// <b>Retention.</b> The JVM writes one <c>java_pid&lt;pid&gt;.hprof</c> per process, at most once, and each
/// is as large as the heap. Before every agent start the folder is pruned to the
/// <see cref="RetainedDumps"/> newest dumps, so disk use is bounded at roughly that many heaps plus the one a
/// running agent may write. Uninstall's purge deletes the data directory recursively, this folder included.
/// </para>
/// </summary>
internal static class HeapDumpDirectory
{
    /// <summary>Dumps kept at each agent start; older ones are deleted.</summary>
    internal const int RetainedDumps = 2;

    internal const string DumpSearchPattern = "*.hprof";

    /// <summary>
    /// Creates (if needed), restricts and prunes the heap-dump folder; returns its path, or <see langword="null"/>
    /// when the folder cannot be trusted (<see cref="TrustProblem"/>), in which case heap dumps are off for this
    /// run. Never throws: a failed ACL or delete is reported through <paramref name="warn"/> and the agent still
    /// starts.
    /// </summary>
    internal static string? Prepare(string dataDirectory, Action<string>? warn = null)
    {
        var directory = DataPaths.ResolveHeapDumpDirectory(dataDirectory);

        if (TrustProblem(directory) is { } problem)
        {
            // A dump holds the agent's memory, secret included: never write one where another user has a say.
            warn?.Invoke($"Heap dumps are off for this run: the heap-dump folder '{directory}' {problem}. "
                + "Delete it so the service re-creates it.");
            return null;
        }

        if (!Directory.Exists(directory))
        {
            // Not created (a file has its name, or access was refused): the JVM would take the path as the dump
            // file's own name, writing over that file, or fail the dump.
            warn?.Invoke($"Heap dumps are off for this run: the heap-dump folder '{directory}' could not be created"
                + (File.Exists(directory) ? " because a file has that name. Delete the file." : "."));
            return null;
        }

        if (OperatingSystem.IsWindows())
        {
            TryRestrict(directory, warn);
        }

        Prune(directory, RetainedDumps, warn);
        return directory;
    }

    /// <summary>
    /// Why an existing heap-dump folder cannot be used, or <see langword="null"/> when it can (or does not exist).
    /// A link would send the dump (and the prune) wherever it points; a folder owned by another principal (for
    /// example created by a local user before the service first ran) lets that owner re-grant itself access to
    /// whatever lands in it, whatever DACL the service sets.
    /// </summary>
    internal static string? TrustProblem(string directory)
    {
        var info = new DirectoryInfo(directory);
        try
        {
            if (!info.Exists)
            {
                return null;
            }

            if (info.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                return "is a link (junction or symbolic link)";
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return $"cannot be inspected ({ex.Message})";
        }

        return OperatingSystem.IsWindows() && !ServiceFolderAcl.IsOwnedByService(info)
            ? "is not owned by SYSTEM, Administrators or the service account"
            : null;
    }

    /// <summary>
    /// Deletes every dump left in the folder (heap dumps hold the agent's memory, secret included) without
    /// creating it. Used when dumping is switched off. Never throws; a link is not followed.
    /// </summary>
    internal static void Clear(string dataDirectory, Action<string>? warn = null)
    {
        var directory = DataPaths.HeapDumpFolderPath(dataDirectory); // the non-creating resolve
        if (Directory.Exists(directory) && !new DirectoryInfo(directory).Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            Prune(directory, 0, warn);
        }
    }

    /// <summary>
    /// Deletes every <c>*.hprof</c> in <paramref name="directory"/> except the <paramref name="keep"/> newest
    /// (by last write time). Returns the paths deleted. Never throws.
    /// </summary>
    internal static IReadOnlyList<string> Prune(string directory, int keep, Action<string>? warn = null)
    {
        var deleted = new List<string>();
        FileInfo[] dumps;
        try
        {
            dumps = new DirectoryInfo(directory).GetFiles(DumpSearchPattern, SearchOption.TopDirectoryOnly);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            warn?.Invoke($"Could not list heap dumps in '{directory}': {ex.Message}");
            return deleted;
        }

        foreach (var dump in dumps.OrderByDescending(f => f.LastWriteTimeUtc).Skip(Math.Max(keep, 0)))
        {
            try
            {
                dump.Delete();
                deleted.Add(dump.FullName);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                // Still being written by a live JVM, or held open by whoever is analysing it - try next start.
                warn?.Invoke($"Could not delete old heap dump '{dump.FullName}': {ex.Message}");
            }
        }

        return deleted;
    }

    [SupportedOSPlatform("windows")]
    private static void TryRestrict(string directory, Action<string>? warn)
    {
        // Defense in depth on top of the data folder's own ACL; the dump is still written if this fails.
        if (ServiceFolderAcl.Restrict(directory) is { } error)
        {
            warn?.Invoke($"Could not restrict the ACL on heap-dump folder '{directory}': {error}");
        }
    }
}
