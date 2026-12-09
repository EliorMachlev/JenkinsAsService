// Copyright (c) 2024 All rights reserved

using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace JenkinsAsService;

/// <summary>
/// Locks down the ACL of the generated <c>appsettings.json</c> so that only SYSTEM, the local
/// Administrators group and the service account can read it. Inherited access (notably the
/// <c>Users</c> Read/Execute that Program Files grants by default) is removed, because the file
/// contains the agent secret, and in the default mode (machine-scope DPAPI) any local user who can
/// read the file can also decrypt it.
/// <para>
/// The account is resolved through <see cref="AccountSid"/>, so the installer's default
/// <c>NT SERVICE\Jenkins</c> resolves although the config is written before the service is registered.
/// A failure is an error, not a warning: a config written anyway would hold the secret under the
/// folder's inherited ACL.
/// </para>
/// </summary>
public static class ConfigAclHardener
{
    /// <summary>
    /// Replaces the file's DACL with <see cref="SecurityFor"/>. No-op on non-Windows platforms.
    /// </summary>
    /// <exception cref="InvalidOperationException">The account cannot be resolved or the DACL cannot be set.</exception>
    public static void Harden(string filePath, string serviceAccount)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var security = SecurityFor(serviceAccount);
        try
        {
            new FileInfo(filePath).SetAccessControl(security);
        }
        catch (Exception ex) when (IsAclFailure(ex))
        {
            throw Failure(ex);
        }
    }

    /// <summary>
    /// The protected DACL the config file is created with and kept at: SYSTEM (Full), Administrators (Full),
    /// <paramref name="serviceAccount"/> (Read), inheritance off.
    /// </summary>
    /// <exception cref="InvalidOperationException">The account cannot be resolved.</exception>
    [SupportedOSPlatform("windows")]
    internal static FileSecurity SecurityFor(string serviceAccount)
    {
        SecurityIdentifier account;
        try
        {
            account = AccountSid.Resolve(serviceAccount);
        }
        catch (Exception ex) when (IsAclFailure(ex))
        {
            throw Failure(ex);
        }

        var security = new FileSecurity();

        // Replace the DACL entirely and stop inheriting from the parent directory.
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        security.AddAccessRule(new FileSystemAccessRule(
            system, FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            admins, FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            account, FileSystemRights.Read, AccessControlType.Allow));

        return security;
    }

    // UnauthorizedAccessException covers PrivilegeNotHeldException.
    internal static bool IsAclFailure(Exception ex) =>
        ex is IdentityNotMappedException or UnauthorizedAccessException or System.Security.SecurityException
            or ArgumentException or IOException;

    // Names the option, not the account or path - supplied values are never echoed by us. The exception
    // message is kept: this is not a secret path, and it is the diagnostic MSI logs need.
    private static InvalidOperationException Failure(Exception ex) => new(
        $"Could not restrict the config file to the --service-account account: {ex.Message}", ex);
}
