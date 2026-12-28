// Copyright (c) 2024 All rights reserved

using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace JenkinsAsService;

/// <summary>
/// Runs an action with SeBackupPrivilege, SeRestorePrivilege and SeTakeOwnershipPrivilege enabled, for those of
/// them the process token holds.
/// <para>
/// <see cref="DataDirectoryAcl"/> reads and writes each entry's security through one handle it holds from before the
/// link check (<see cref="DirectoryGuard.OpenToSecure"/>), so every right it needs must be granted when that handle
/// is opened: it cannot take ownership first and reopen by name for <c>WRITE_DAC</c>, as a path-based write does.
/// With <c>FILE_FLAG_BACKUP_SEMANTICS</c> (which <see cref="DirectoryGuard"/> passes), the restore privilege grants
/// <c>WRITE_DAC</c> and <c>WRITE_OWNER</c> and the backup privilege <c>READ_CONTROL</c> whatever the DACL says.
/// SYSTEM and elevated administrators hold all three, disabled; a run without them (a non-elevated test) gets
/// what the DACL grants, as before.
/// </para>
/// <para>
/// Enabled on an impersonation copy of the process token for the length of <paramref name="action"/> only, so the
/// process token itself is never changed. <see cref="KeepOnly"/> is the exception: it lowers the process token for good.
/// </para>
/// </summary>
[SupportedOSPlatform("windows")]
internal static class SecurityPrivileges
{
    private static readonly string[] Names = ["SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege"];

    internal static void Run(Action action)
    {
        using var token = EnabledToken();
        if (token is null)
        {
            action();
            return;
        }

        WindowsIdentity.RunImpersonated(token, action);
    }

    /// <summary>
    /// Removes every privilege but <paramref name="names"/> from this process's token, for good: neither it nor a process
    /// it starts can enable them again. Throws when one is left.
    /// </summary>
    internal static void KeepOnly(IEnumerable<string> names)
    {
        var kept = new HashSet<long>();
        foreach (var name in names)
        {
            if (!NativeMethods.LookupPrivilegeValue(null, name, out var luid))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            kept.Add(luid);
        }

        if (!NativeMethods.OpenProcessToken(NativeMethods.GetCurrentProcess(), NativeMethods.TokenQueryAndAdjust, out var token))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        using (token)
        {
            foreach (var luid in HeldPrivileges(token).Where(l => !kept.Contains(l)))
            {
                var privileges = new NativeMethods.TokenPrivileges
                {
                    PrivilegeCount = 1,
                    Luid = luid,
                    Attributes = NativeMethods.SePrivilegeRemoved,
                };
                if (!NativeMethods.AdjustTokenPrivileges(token, false, ref privileges, 0, IntPtr.Zero, IntPtr.Zero))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }
            }

            if (HeldPrivileges(token).Any(l => !kept.Contains(l)))
            {
                throw new InvalidOperationException("a privilege could not be removed from the process.");
            }
        }
    }

    private static List<long> HeldPrivileges(SafeAccessTokenHandle token)
    {
        // TOKEN_PRIVILEGES: a DWORD count, then 12-byte LUID_AND_ATTRIBUTES. The first call only asks for the size.
        const int entrySize = 12;
        _ = NativeMethods.GetTokenInformation(token, NativeMethods.TokenPrivilegesClass, IntPtr.Zero, 0, out var size);
        var buffer = Marshal.AllocHGlobal(Math.Max(size, sizeof(int)));
        try
        {
            if (!NativeMethods.GetTokenInformation(token, NativeMethods.TokenPrivilegesClass, buffer, size, out _))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            return [.. Enumerable.Range(0, Marshal.ReadInt32(buffer))
                .Select(i => Marshal.ReadInt64(buffer, sizeof(int) + (i * entrySize)))];
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static SafeAccessTokenHandle? EnabledToken()
    {
        if (!NativeMethods.OpenProcessToken(NativeMethods.GetCurrentProcess(), NativeMethods.TokenDuplicate,
                out var process))
        {
            return null;
        }

        using (process)
        {
            if (!NativeMethods.DuplicateTokenEx(process, NativeMethods.TokenAdjustAndImpersonate, IntPtr.Zero,
                    NativeMethods.SecurityImpersonation, NativeMethods.TokenImpersonation, out var duplicate))
            {
                return null;
            }

            var enabled = false;
            foreach (var name in Names)
            {
                if (!NativeMethods.LookupPrivilegeValue(null, name, out var luid))
                {
                    continue;
                }

                var privileges = new NativeMethods.TokenPrivileges
                {
                    PrivilegeCount = 1,
                    Luid = luid,
                    Attributes = NativeMethods.SePrivilegeEnabled,
                };

                // Succeeds with ERROR_NOT_ALL_ASSIGNED when the token does not hold the privilege.
                enabled |= NativeMethods.AdjustTokenPrivileges(duplicate, false, ref privileges, 0, IntPtr.Zero,
                        IntPtr.Zero)
                    && Marshal.GetLastWin32Error() != NativeMethods.ErrorNotAllAssigned;
            }

            if (enabled)
            {
                return duplicate;
            }

            duplicate.Dispose();
            return null;
        }
    }

    private static class NativeMethods
    {
        internal const uint TokenDuplicate = 0x0002;
        internal const uint TokenAdjustAndImpersonate = 0x0004 | 0x0008 | 0x0020; // IMPERSONATE | QUERY | ADJUST_PRIVILEGES
        internal const uint TokenQueryAndAdjust = 0x0008 | 0x0020;
        internal const int TokenPrivilegesClass = 3;
        internal const int SecurityImpersonation = 2;
        internal const int TokenImpersonation = 2;
        internal const uint SePrivilegeEnabled = 0x0002;
        internal const uint SePrivilegeRemoved = 0x0004;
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

        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern bool GetTokenInformation(SafeAccessTokenHandle token, int informationClass, IntPtr information,
            int length, out int returnLength);

        [DllImport("advapi32.dll", EntryPoint = "LookupPrivilegeValueW", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern bool LookupPrivilegeValue(string? systemName, string name, out long luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token, bool disableAll,
            ref TokenPrivileges newState, uint bufferLength, IntPtr previousState, IntPtr returnLength);
    }
}
