// Copyright (c) 2024 All rights reserved
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace JenkinsAsService.Tests;

/// <summary>
/// Makes a principal other than SYSTEM, Administrators or the test's own identity (the stand-in for the service
/// account) the owner of a file or folder, so the owner refusals can be exercised without a second account.
/// </summary>
/// <remarks>
/// Naming a third principal as owner needs SeRestorePrivilege. An elevated administrator holds it <b>disabled</b>,
/// and .NET does not enable it (PowerShell's Set-Acl does, which is why a manual probe succeeds where the test
/// silently returned early). It is enabled here on a duplicate of the process token, used only by this thread for
/// the one call: enabling it process-wide would let every parallel test open folders past their DACL, since
/// directory handles are opened with backup semantics.
/// </remarks>
internal static class ForeignOwner
{
    /// <summary>BUILTIN\Users: a principal every machine has that is neither privileged nor the current user.</summary>
    internal static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);

    /// <summary>
    /// Set to <c>1</c> where the run is elevated and the owner tests must really run (as <c>JAS_REQUIRE_TPM</c> does
    /// for the TPM tests): <see cref="TryGiveToUsers"/> then throws instead of returning false.
    /// </summary>
    internal const string RequireVariable = "JAS_REQUIRE_ELEVATION";

    /// <summary>
    /// Sets <see cref="Users"/> as the owner of <paramref name="path"/>. False when this process may not (it is not
    /// elevated): the caller then has nothing to test and returns, unless <see cref="RequireVariable"/> is set.
    /// </summary>
    internal static bool TryGiveToUsers(string path)
    {
        var given = OperatingSystem.IsWindows() && TrySetOwner(path);
        if (!given && Environment.GetEnvironmentVariable(RequireVariable) == "1")
        {
            throw new InvalidOperationException(
                $"{RequireVariable}=1, but this run cannot hand ownership to another principal: run the tests elevated.");
        }

        return given;
    }

    private static bool TrySetOwner(string path)
    {
        using var token = RestoreToken();
        if (token is null)
        {
            return false;
        }

        try
        {
            WindowsIdentity.RunImpersonated(token, () =>
            {
                FileSystemSecurity security = Directory.Exists(path)
                    ? new DirectoryInfo(path).GetAccessControl(AccessControlSections.Owner)
                    : new FileInfo(path).GetAccessControl(AccessControlSections.Owner);
                security.SetOwner(Users);
                if (security is DirectorySecurity directorySecurity)
                {
                    new DirectoryInfo(path).SetAccessControl(directorySecurity);
                }
                else
                {
                    new FileInfo(path).SetAccessControl((FileSecurity)security);
                }
            });
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or InvalidOperationException)
        {
            return false;
        }

        // Only a changed owner makes the caller's test meaningful.
        var owner = Directory.Exists(path)
            ? new DirectoryInfo(path).GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier))
            : new FileInfo(path).GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier));
        return Users.Equals(owner);
    }

    /// <summary>An impersonation copy of the process token with SeRestorePrivilege enabled, or null if it holds none.</summary>
    private static SafeAccessTokenHandle? RestoreToken()
    {
        if (!NativeMethods.OpenProcessToken(NativeMethods.GetCurrentProcess(), NativeMethods.TokenDuplicate, out var process))
        {
            return null;
        }

        using (process)
        {
            if (!NativeMethods.DuplicateTokenEx(process, NativeMethods.TokenAdjustAndImpersonate, IntPtr.Zero,
                    NativeMethods.SecurityImpersonation, NativeMethods.TokenImpersonation, out var duplicate))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            if (!NativeMethods.LookupPrivilegeValue(null, "SeRestorePrivilege", out var luid))
            {
                duplicate.Dispose();
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            var privileges = new NativeMethods.TokenPrivileges
            {
                PrivilegeCount = 1,
                Luid = luid,
                Attributes = NativeMethods.SePrivilegeEnabled,
            };

            // Succeeds with ERROR_NOT_ALL_ASSIGNED when the token does not hold the privilege (a non-elevated run).
            if (!NativeMethods.AdjustTokenPrivileges(duplicate, false, ref privileges, 0, IntPtr.Zero, IntPtr.Zero)
                || Marshal.GetLastWin32Error() == NativeMethods.ErrorNotAllAssigned)
            {
                duplicate.Dispose();
                return null;
            }

            return duplicate;
        }
    }

    private static class NativeMethods
    {
        internal const uint TokenDuplicate = 0x0002;
        internal const uint TokenAdjustAndImpersonate = 0x0004 | 0x0008 | 0x0020; // IMPERSONATE | QUERY | ADJUST_PRIVILEGES
        internal const int SecurityImpersonation = 2;
        internal const int TokenImpersonation = 2;
        internal const uint SePrivilegeEnabled = 0x0002;
        internal const int ErrorNotAllAssigned = 1300;

        // TOKEN_PRIVILEGES with one LUID_AND_ATTRIBUTES; a LUID is two DWORDs, so 4-byte packing, not a padded long.
        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        internal struct TokenPrivileges
        {
            public uint PrivilegeCount;
            public long Luid;
            public uint Attributes;
        }

        [DllImport("kernel32.dll")]
        internal static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern bool OpenProcessToken(IntPtr process, uint access, out SafeAccessTokenHandle token);

        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern bool DuplicateTokenEx(SafeAccessTokenHandle existing, uint access, IntPtr attributes,
            int impersonationLevel, int tokenType, out SafeAccessTokenHandle duplicate);

        [DllImport("advapi32.dll", EntryPoint = "LookupPrivilegeValueW", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern bool LookupPrivilegeValue(string? systemName, string name, out long luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token, bool disableAll,
            ref TokenPrivileges newState, uint bufferLength, IntPtr previousState, IntPtr returnLength);
    }
}
