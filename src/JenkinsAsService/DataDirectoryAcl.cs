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
/// tree loses those entries too; the secret file, the heap-dump folder and the cleaned temp folder keep their
/// own protected DACLs. A folder not owned by SYSTEM, Administrators, TrustedInstaller or the caller is taken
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
        catch (Exception ex) when (ConfigAclHardener.IsAclFailure(ex) || ex is InvalidOperationException)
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
    internal static DirectorySecurity SecurityFor(SecurityIdentifier account)
    {
        const InheritanceFlags inherited = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, inherited, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl, inherited, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(account,
            FileSystemRights.Modify, inherited, PropagationFlags.None, AccessControlType.Allow));
        return security;
    }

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
    }

    [SupportedOSPlatform("windows")]
    private static bool IsTrustedOwner(SecurityIdentifier owner, SecurityIdentifier? caller) =>
        owner.IsWellKnown(WellKnownSidType.LocalSystemSid)
        || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)
        || owner.Value == TrustedInstallerSid
        || owner == caller;
}
