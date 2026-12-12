// Copyright (c) 2024 All rights reserved

using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace JenkinsAsService;

/// <summary>
/// Gives the runtime data directory a DACL of its own: SYSTEM and Administrators full control, the
/// (low-privilege) service account Modify, all inheritable by its files and subfolders, and nothing inherited
/// from the parent.
/// <para>
/// The parent is normally <c>%ProgramData%</c>, which lets every local user create files and folders and gives
/// their creator full control of them. Inherited into the data folder, that let any local user plant content the
/// service later trusts: remoting loads <c>jarCache</c> jars without a checksum, and the jar download stages
/// through a file in <c>agent\</c>. Setting the DACL propagates to every child that inherits, so an existing
/// tree loses those entries too. Propagation leaves a child's owner and explicit entries alone, so
/// <see cref="ResetChildren"/> walks the tree (never into a link), takes over what an untrusted principal owns and
/// drops explicit entries for anyone but SYSTEM, Administrators and the service account; the secret file, the
/// heap-dump folder and the cleaned temp folder carry only those, so they keep their own protected DACLs. A folder not owned by SYSTEM, Administrators, TrustedInstaller or the caller is taken
/// over first (its owner could otherwise re-grant itself access), and a link at the path is refused rather than
/// followed, because the DACL would land on its target.
/// </para>
/// <para>Applied by the MSI's <c>grant-data-access</c> custom action; see the installer .wixproj for why.</para>
/// </summary>
public static class DataDirectoryAcl
{
    // NT SERVICE\TrustedInstaller, which owns folders Windows itself creates.
    private const string TrustedInstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    /// <summary>
    /// Replaces the DACL of <paramref name="directoryPath"/> with <see cref="SecurityFor"/>, creating the folder
    /// when missing. Idempotent: install, upgrade and repair all run it. No-op on non-Windows platforms.
    /// </summary>
    /// <returns><see langword="true"/> when the DACL was applied (or is not applicable to this platform).</returns>
    public static bool Grant(string directoryPath, string serviceAccount, Action<string>? log = null)
    {
        if (!OperatingSystem.IsWindows())
        {
            return true;
        }

        if (!UninstallCleanup.IsSafeToRestrict(directoryPath))
        {
            // Replacing the DACL of a drive root or a system folder would lock the machine's own users out of it.
            log?.Invoke("Error: the --path directory must be a fully qualified folder of its own, not a drive "
                + "root or a system folder.");
            return false;
        }

        try
        {
            GrantWindows(directoryPath, serviceAccount);
            log?.Invoke($"Restricted '{directoryPath}' to SYSTEM, Administrators and '{serviceAccount}' (Modify).");
            return true;
        }
        catch (Exception ex) when (ServiceAcl.IsAclException(ex) || ex is ArgumentException or InvalidOperationException)
        {
            // Reported rather than thrown, so the caller decides whether this fails the install.
            // Names the options, not their values - supplied values are never echoed by us. The exception
            // message is kept: this is not a secret path, and it is the diagnostic MSI logs need.
            log?.Invoke(
                $"Error: could not grant the --account identity access to the --path directory: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// The DACL the data directory is given: SYSTEM and Administrators FullControl, <paramref name="account"/>
    /// Modify, each inherited by files and subfolders, and inheritance from the parent off.
    /// </summary>
    [SupportedOSPlatform("windows")]
    internal static DirectorySecurity SecurityFor(SecurityIdentifier account) =>
        ServiceAcl.ProtectedDirectory(account, FileSystemRights.Modify);

    [SupportedOSPlatform("windows")]
    private static void GrantWindows(string directoryPath, string serviceAccount)
    {
        // Resolved first, so an unresolvable account changes nothing. AccountSid computes an NT SERVICE SID.
        var security = SecurityFor(AccountSid.Resolve(serviceAccount));

        // Normally already created by the DataFolderAcl component; created here so a missing directory is
        // not an install failure for the very thing this action exists to set up. No trailing separator: with one,
        // the link check would look at the link's target instead.
        Directory.CreateDirectory(directoryPath);
        var directory = new DirectoryInfo(Path.TrimEndingDirectorySeparator(Path.GetFullPath(directoryPath)));

        // Held before it is inspected and until the walk is done: a folder a local user pre-created (and owns) could
        // otherwise be swapped for a junction between the link check and the DACL write, which would land on, and
        // propagate through, the junction's target.
        using var rootGuard = Hold(directory.FullName);
        if (rootGuard.IsLink || !rootGuard.IsDirectory)
        {
            throw new IOException("The directory is a link (junction or symbolic link); its target is not changed.");
        }

        using var caller = WindowsIdentity.GetCurrent();
        var owner = directory.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier));
        if (owner is SecurityIdentifier ownerSid && !IsTrustedOwner(ownerSid, caller.User))
        {
            // The caller's own SID is always a valid owner; a group may not be.
            security.SetOwner(caller.User!);
        }

        // Persisted by name, so Windows propagates the inheritable entries to every child that inherits.
        directory.SetAccessControl(security);

        // Propagation only rewrites *inherited* entries. What a local user left on a child they pre-created
        // (an owner, explicit ACEs, inheritance switched off) is not touched by it.
        ResetChildren(directory, rootGuard, AccountSid.Resolve(serviceAccount), caller.User);
    }

    /// <summary>
    /// Walks everything below <paramref name="root"/> without following links, takes over what an untrusted
    /// principal owns, and drops explicit entries for anyone but SYSTEM, Administrators and the service account.
    /// The folders the service hardened itself (secret file, heap dumps, cleaned temp) carry exactly those three
    /// principals, so they come through unchanged.
    /// <para>
    /// This runs as SYSTEM over folders a local user may own, so nothing is judged by its path alone (see
    /// <see cref="DirectoryGuard"/>): each entry is held open before it is checked for a link, and stays held while
    /// its DACL is read and written; a folder stays held until everything below it is done, so neither it nor any
    /// folder above it can be renamed or replaced meanwhile. Each held entry must also really be where the walk
    /// expects it (its final path is its parent's plus its name): that catches a held, empty folder its owner turned
    /// into a junction in place, which holding alone does not prevent.
    /// </para>
    /// </summary>
    [SupportedOSPlatform("windows")]
    private static void ResetChildren(DirectoryInfo root, DirectoryGuard rootGuard, SecurityIdentifier account,
        SecurityIdentifier? caller)
    {
        var open = new Stack<(DirectoryGuard Guard, IEnumerator<FileSystemInfo> Entries)>();
        try
        {
            open.Push((rootGuard, root.EnumerateFileSystemInfos().GetEnumerator()));
            while (open.Count > 0)
            {
                var (parent, entries) = open.Peek();
                if (!entries.MoveNext())
                {
                    open.Pop();
                    entries.Dispose();
                    if (open.Count > 0)
                    {
                        parent.Dispose(); // the root guard belongs to the caller
                    }

                    continue;
                }

                var entry = entries.Current;
                var guard = DirectoryGuard.OpenEntry(entry.FullName);
                if (guard is null)
                {
                    if (!Path.Exists(entry.FullName))
                    {
                        continue; // gone since it was listed: nothing left to secure
                    }

                    throw new IOException(
                        $"'{entry.FullName}' could not be opened to secure it: another process holds it open for deletion, or access is denied.");
                }

                var pushed = false;
                try
                {
                    if (parent.FinalPath is { } parentPath
                        && !string.Equals(guard.FinalPath, Path.Join(parentPath, entry.Name), StringComparison.OrdinalIgnoreCase))
                    {
                        throw new IOException($"'{entry.FullName}' is not where it was listed (a folder above it was "
                            + "replaced by a link while it was being secured); nothing below it is changed.");
                    }

                    if (guard.IsLink)
                    {
                        continue; // its target is not ours to change, and not ours to descend into
                    }

                    // The held entry decides file or folder, not the listing, which may be stale.
                    FileSystemInfo held = guard.IsDirectory ? new DirectoryInfo(entry.FullName) : new FileInfo(entry.FullName);
                    ResetEntry(held, account, caller);
                    if (held is DirectoryInfo folder)
                    {
                        open.Push((guard, folder.EnumerateFileSystemInfos().GetEnumerator()));
                        pushed = true;
                    }
                }
                finally
                {
                    if (!pushed)
                    {
                        guard.Dispose();
                    }
                }
            }
        }
        finally
        {
            while (open.Count > 0)
            {
                var (guard, entries) = open.Pop();
                entries.Dispose();
                if (open.Count > 0)
                {
                    guard.Dispose();
                }
            }
        }
    }

    /// <summary>
    /// Holds <paramref name="path"/> with attributes-only access (<see cref="DirectoryGuard.OpenEntry"/>): no data
    /// access, so the DACL writes by path that follow never meet a sharing conflict with it.
    /// </summary>
    [SupportedOSPlatform("windows")]
    private static DirectoryGuard Hold(string path) =>
        DirectoryGuard.OpenEntry(path)
        ?? throw new IOException("The directory could not be opened to secure it: another process holds it open for deletion, or access is denied.");

    [SupportedOSPlatform("windows")]
    private static void ResetEntry(FileSystemInfo entry, SecurityIdentifier account, SecurityIdentifier? caller)
    {
        var security = Read(entry);
        var changed = false;

        // Owner first: its owner can re-grant itself whatever is stripped below.
        if (security.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner
            && !IsTrustedOwner(owner, caller) && caller is not null)
        {
            security.SetOwner(caller);
            Apply(entry, security);
            security = Read(entry);
        }

        foreach (FileSystemAccessRule rule in security.GetAccessRules(includeExplicit: true, includeInherited: false,
                     typeof(SecurityIdentifier)))
        {
            var sid = (SecurityIdentifier)rule.IdentityReference;
            // A Deny entry is never ours, whoever it names: it could lock SYSTEM or the service out.
            if (rule.AccessControlType == AccessControlType.Allow && (ServiceAcl.IsPrivileged(sid) || sid == account))
            {
                continue;
            }

            security.RemoveAccessRuleSpecific(rule);
            changed = true;
        }

        // A folder that blocks inheritance and has no SYSTEM entry left would be unusable to everyone else.
        if (security.AreAccessRulesProtected && !HasRuleFor(security, ServiceAcl.LocalSystem))
        {
            security.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
            changed = true;
        }

        if (changed)
        {
            Apply(entry, security);
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool HasRuleFor(FileSystemSecurity security, SecurityIdentifier sid) =>
        security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Any(r => (SecurityIdentifier)r.IdentityReference == sid);

    [SupportedOSPlatform("windows")]
    private static FileSystemSecurity Read(FileSystemInfo entry) =>
        entry is DirectoryInfo directory ? directory.GetAccessControl() : ((FileInfo)entry).GetAccessControl();

    [SupportedOSPlatform("windows")]
    private static void Apply(FileSystemInfo entry, FileSystemSecurity security)
    {
        if (entry is DirectoryInfo directory)
        {
            directory.SetAccessControl((DirectorySecurity)security);
        }
        else
        {
            ((FileInfo)entry).SetAccessControl((FileSecurity)security);
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool IsTrustedOwner(SecurityIdentifier owner, SecurityIdentifier? caller) =>
        ServiceAcl.IsPrivileged(owner)
        || owner.Value == TrustedInstallerSid
        || owner == caller;
}
