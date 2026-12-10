// Copyright (c) 2024 All rights reserved

using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace JenkinsAsService;

/// <summary>
/// A folder only the service may touch: inheritance off, SYSTEM and Administrators full control, the service
/// identity Modify - the shape of the secret file (<see cref="AgentSecretFile"/>). Used for the heap-dump folder
/// (a dump holds the agent's memory) and for the agent temp folder that is emptied at start (the data folder
/// inherits ProgramData's "Users may create" entry, and the service must not delete a tree another user can
/// still rearrange under it). Uninstall's purge applies it to the data folder before deleting the tree, for the
/// same reason.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class ServiceFolderAcl
{
    /// <summary>The identity this thread runs as (the service account), or null when it cannot be read.</summary>
    internal static SecurityIdentifier? CurrentUser()
    {
        try
        {
            using var current = WindowsIdentity.GetCurrent();
            return current.User;
        }
        catch (System.Security.SecurityException)
        {
            return null;
        }
    }

    /// <summary>Replaces the DACL of <paramref name="directory"/>. Returns the error message, or null on success.</summary>
    internal static string? Restrict(string directory)
    {
        try
        {
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                system, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));

            // The service identity runs the JVM that writes here and cleans up after it, so it needs Modify.
            // The owner is not reassigned, for the reason given in AgentSecretFile: the low-privilege account
            // cannot hand ownership to a group, and the failed call would lose the whole DACL.
            using var current = WindowsIdentity.GetCurrent();
            if (current.User is not null && current.User != system && current.User != admins)
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    current.User, FileSystemRights.Modify, inherit, PropagationFlags.None, AccessControlType.Allow));
            }

            new DirectoryInfo(directory).SetAccessControl(security);
            return null;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IdentityNotMappedException
                                       or System.Security.SecurityException or InvalidOperationException
                                       or IOException)
        {
            return ex.Message;
        }
    }

    /// <summary>
    /// The refusal for a configured input the agent loads (<paramref name="setting"/> names it) when the file at
    /// <paramref name="path"/> is not owned by SYSTEM, Administrators or the service identity, or null when it is.
    /// The owner of a file can always rewrite its DACL, and so its content: a logging configuration chooses where
    /// the agent writes files and a CA certificate what the agent trusts, both as the service account.
    /// </summary>
    internal static string? UntrustedOwnerProblem(string setting, string path) =>
        IsOwnedByService(new FileInfo(path))
            ? null
            : $"'{setting}': the file {path} is not owned by SYSTEM, Administrators or the service account, so " +
              "another user could change what the agent loads from it. Make Administrators its owner " +
              $"(icacls \"{path}\" /setowner *S-1-5-32-544) and keep it in a folder only administrators can write to.";

    /// <summary>
    /// Whether <paramref name="entry"/> is owned by SYSTEM, Administrators or the service identity - a principal
    /// that already has the service's rights, so nothing it planted can widen what the service deletes. False
    /// when the owner cannot be read.
    /// </summary>
    internal static bool IsOwnedByService(FileSystemInfo entry) => IsOwnedByService(entry, CurrentUser());

    /// <summary>
    /// <see cref="IsOwnedByService(FileSystemInfo)"/> against a service identity the caller read once
    /// (<see cref="CurrentUser"/>), for a walk that checks every folder of a tree.
    /// </summary>
    internal static bool IsOwnedByService(FileSystemInfo entry, SecurityIdentifier? serviceIdentity)
    {
        try
        {
            var security = entry switch
            {
                DirectoryInfo directory => (FileSystemSecurity)directory.GetAccessControl(AccessControlSections.Owner),
                FileInfo file => file.GetAccessControl(AccessControlSections.Owner),
                _ => null,
            };
            if (security?.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner)
            {
                return false;
            }

            if (owner.IsWellKnown(WellKnownSidType.LocalSystemSid) || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
            {
                return true;
            }

            return serviceIdentity is not null && owner == serviceIdentity;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException
                                       or InvalidOperationException or IOException or IdentityNotMappedException)
        {
            return false;
        }
    }
}
