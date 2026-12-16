// Copyright (c) 2024 All rights reserved

using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace JenkinsAsService;

/// <summary>
/// The one shape every ACL this product writes takes: inheritance from the parent off, SYSTEM and Administrators
/// FullControl, and at most one more principal with the rights its job needs. Used for the config file
/// (<see cref="ConfigAclHardener"/>), the data folder (<see cref="DataDirectoryAcl"/>), the folders the service
/// keeps to itself (<see cref="ServiceFolderAcl"/>) and the launch files (<see cref="AgentSecretFile"/>); the TPM key
/// (<see cref="TpmSecretProtector"/>) takes the two SIDs. Account names resolve through <see cref="AccountSid"/>.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class ServiceAcl
{
    private const InheritanceFlags InheritedByChildren = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

    internal static SecurityIdentifier LocalSystem => new(WellKnownSidType.LocalSystemSid, null);

    internal static SecurityIdentifier Administrators => new(WellKnownSidType.BuiltinAdministratorsSid, null);

    /// <summary>True for SYSTEM and Administrators, which every ACL here already grants FullControl.</summary>
    internal static bool IsPrivileged(SecurityIdentifier sid) =>
        sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);

    /// <summary>
    /// The identity this thread runs as (the service account, at run time), or null when it has no SID or is SYSTEM
    /// or Administrators - already granted FullControl, so a lesser entry would only add noise.
    /// </summary>
    internal static SecurityIdentifier? CurrentUserUnlessPrivileged()
    {
        using var current = WindowsIdentity.GetCurrent();
        return current.User is { } user && !IsPrivileged(user) ? user : null;
    }

    /// <summary>
    /// A protected file DACL: SYSTEM and Administrators FullControl, and <paramref name="principal"/>
    /// <paramref name="rights"/> unless it is null.
    /// </summary>
    internal static FileSecurity ProtectedFile(SecurityIdentifier? principal, FileSystemRights rights)
    {
        var security = new FileSecurity();
        // Replace the DACL entirely: only the entries below apply, nothing inherited from the parent.
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var rule in Rules(principal, rights, InheritanceFlags.None))
        {
            security.AddAccessRule(rule);
        }

        return security;
    }

    /// <summary>
    /// <see cref="ProtectedFile"/> for a folder, every entry inherited by the files and subfolders in it.
    /// </summary>
    internal static DirectorySecurity ProtectedDirectory(SecurityIdentifier? principal, FileSystemRights rights)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var rule in Rules(principal, rights, InheritedByChildren))
        {
            security.AddAccessRule(rule);
        }

        return security;
    }

    /// <summary>
    /// The one exception to the shape above: a protected folder DACL with SYSTEM and <paramref name="serviceIdentity"/>
    /// FullControl and no Administrators entry, owned by <paramref name="serviceIdentity"/> (SYSTEM for a LocalSystem
    /// service, which would otherwise make Administrators the owner). For the service's own records
    /// (<see cref="DataPaths.ServiceFolderName"/>), which an administrator has no reason to edit: one who must,
    /// takes ownership first. Null <paramref name="serviceIdentity"/> (SYSTEM itself) leaves SYSTEM alone.
    /// </summary>
    internal static DirectorySecurity ServiceOnlyDirectory(SecurityIdentifier? serviceIdentity)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(serviceIdentity ?? LocalSystem);
        security.AddAccessRule(Allow(LocalSystem, FileSystemRights.FullControl, InheritedByChildren));
        if (serviceIdentity is not null && !serviceIdentity.IsWellKnown(WellKnownSidType.LocalSystemSid))
        {
            security.AddAccessRule(Allow(serviceIdentity, FileSystemRights.FullControl, InheritedByChildren));
        }

        return security;
    }

    /// <summary>
    /// What resolving an account or reading or writing an ACL raises when it cannot be done
    /// (<see cref="UnauthorizedAccessException"/> covers <see cref="PrivilegeNotHeldException"/>).
    /// </summary>
    internal static bool IsAclException(Exception ex) =>
        ex is IdentityNotMappedException or UnauthorizedAccessException or System.Security.SecurityException
            or IOException;

    private static IEnumerable<FileSystemAccessRule> Rules(SecurityIdentifier? principal, FileSystemRights rights,
        InheritanceFlags inheritance)
    {
        yield return Allow(LocalSystem, FileSystemRights.FullControl, inheritance);
        yield return Allow(Administrators, FileSystemRights.FullControl, inheritance);
        if (principal is not null)
        {
            yield return Allow(principal, rights, inheritance);
        }
    }

    private static FileSystemAccessRule Allow(SecurityIdentifier sid, FileSystemRights rights, InheritanceFlags inheritance) =>
        new(sid, rights, inheritance, PropagationFlags.None, AccessControlType.Allow);
}
