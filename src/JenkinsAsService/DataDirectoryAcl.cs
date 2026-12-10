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
        // not an install failure for the very thing this action exists to set up.
        var directory = Directory.CreateDirectory(directoryPath);
        if (directory.Attributes.HasFlag(FileAttributes.ReparsePoint))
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
        ResetChildren(directory, AccountSid.Resolve(serviceAccount), caller.User);
    }

    /// <summary>
    /// Walks everything below <paramref name="root"/> without following links, takes over what an untrusted
    /// principal owns, and drops explicit entries for anyone but SYSTEM, Administrators and the service account.
    /// The folders the service hardened itself (secret file, heap dumps, cleaned temp) carry exactly those three
    /// principals, so they come through unchanged.
    /// </summary>
    [SupportedOSPlatform("windows")]
    internal static void ResetChildren(DirectoryInfo root, SecurityIdentifier account, SecurityIdentifier? caller)
    {
        var pending = new Stack<DirectoryInfo>();
        pending.Push(root);
        while (pending.Count > 0)
        {
            var directory = pending.Pop();
            foreach (var entry in directory.EnumerateFileSystemInfos())
            {
                if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint))
                {
                    continue; // its target is not ours to change, and not ours to descend into
                }

                ResetEntry(entry, account, caller);
                if (entry is DirectoryInfo child)
                {
                    pending.Push(child);
                }
            }
        }
    }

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
