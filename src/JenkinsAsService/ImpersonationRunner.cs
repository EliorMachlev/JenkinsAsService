// Copyright (c) 2024 All rights reserved

using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace JenkinsAsService;

// Runs steps under the identity of a local/domain account via LogonUser + RunImpersonated.
// Used for Credential Manager / User-scope DPAPI writes so the secret lands in the service
// account's own store rather than the installing admin's.
internal static class ImpersonationRunner
{
    private const char DomainSeparator = '\\';
    private const string LocalDomain = ".";

    // LogonUser logon-type / provider constants (advapi32)
    private const int Logon32LogonInteractive = 2;
    private const int Logon32LogonService = 5;
    private const int Logon32ProviderDefault = 0;
    private const int ErrorLogonTypeNotGranted = 1385;
    private const int ProfileNoUi = 1; // PI_NOUI

    // Logs the given local/domain account on once and hands body a runner that executes one step under that
    // identity; everything else in body runs as the caller. Only the steps that must touch the account's own
    // stores (DPAPI CurrentUser, its Credential Manager vault) are run as it: the config file sits in the install
    // folder, which the service account can read but not write.
    // The account must have "Log on locally" rights on this machine, or else "Log on as a service" (service
    // accounts are often denied the first).
    // The account's profile is loaded for the duration: its DPAPI master keys and its Credential Manager vault live
    // there, so without it a protect or a store fails, or lands in a temporary profile the service never reads.
    public static void Run(string username, string password, Action<Func<Func<string?>, string?>> body)
    {
        string? domain = LocalDomain;
        var user = username;

        if (username.Contains(DomainSeparator))
        {
            var parts = username.Split(DomainSeparator, 2);
            domain = parts[0];
            user = parts[1];
        }
        else if (username.Contains('@'))
        {
            domain = null; // a UPN: LogonUser takes it whole with no domain ("." would look it up locally only)
        }

        if (!NativeMethods.LogonUser(user, domain, password,
                Logon32LogonInteractive, Logon32ProviderDefault, out var token))
        {
            var err = Marshal.GetLastWin32Error();
            if (err != ErrorLogonTypeNotGranted
                || !NativeMethods.LogonUser(user, domain, password, Logon32LogonService, Logon32ProviderDefault, out token))
            {
                err = err == ErrorLogonTypeNotGranted ? Marshal.GetLastWin32Error() : err;
                throw new InvalidOperationException(
                    $"LogonUser failed for the impersonation account (--username) (Win32 error {err}). " +
                    "Verify the credentials and that the account has 'Log on locally' or 'Log on as a service' rights.");
            }
        }

        using (token)
        {
            var profile = new NativeMethods.ProfileInfo
            {
                dwSize = Marshal.SizeOf<NativeMethods.ProfileInfo>(),
                dwFlags = ProfileNoUi,
                lpUserName = user,
            };
            if (!NativeMethods.LoadUserProfile(token, ref profile))
            {
                var err = Marshal.GetLastWin32Error();
                throw new InvalidOperationException(
                    $"Could not load the profile of the impersonation account (--username) (Win32 error {err}); its " +
                    "DPAPI keys and Credential Manager vault are stored there. Run elevated.");
            }

            try
            {
                body(step => WindowsIdentity.RunImpersonated(token, step));
            }
            finally
            {
                NativeMethods.UnloadUserProfile(token, profile.hProfile);
            }
        }
    }

    private static class NativeMethods
    {
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern bool LogonUser(
            string lpszUsername,
            string? lpszDomain,
            string lpszPassword,
            int dwLogonType,
            int dwLogonProvider,
            out SafeAccessTokenHandle phToken);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct ProfileInfo
        {
            public int dwSize;
            public int dwFlags;
            public string lpUserName;
            public string? lpProfilePath;
            public string? lpDefaultPath;
            public string? lpServerName;
            public string? lpPolicyPath;
            public IntPtr hProfile;
        }

        [DllImport("userenv.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern bool LoadUserProfile(SafeAccessTokenHandle hToken, ref ProfileInfo lpProfileInfo);

        [DllImport("userenv.dll", SetLastError = true)]
        internal static extern bool UnloadUserProfile(SafeAccessTokenHandle hToken, IntPtr hProfile);
    }
}
