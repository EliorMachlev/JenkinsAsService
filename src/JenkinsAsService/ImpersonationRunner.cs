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
    private const int Logon32ProviderDefault = 0;

    // Logs the given local/domain account on once and hands body a runner that executes one step under that
    // identity; everything else in body runs as the caller. Only the steps that must touch the account's own
    // stores (DPAPI CurrentUser, its Credential Manager vault) are run as it: the config file sits in the install
    // folder, which the service account can read but not write.
    // The account must have "Log on locally" rights on this machine.
    public static void Run(string username, string password, Action<Func<Func<string?>, string?>> body)
    {
        var domain = LocalDomain;
        var user = username;

        if (username.Contains(DomainSeparator))
        {
            var parts = username.Split(DomainSeparator, 2);
            domain = parts[0];
            user = parts[1];
        }

        if (!NativeMethods.LogonUser(user, domain, password,
                Logon32LogonInteractive, Logon32ProviderDefault, out var token))
        {
            var err = Marshal.GetLastWin32Error();
            throw new InvalidOperationException(
                $"LogonUser failed for the impersonation account (--username) (Win32 error {err}). " +
                "Verify the credentials and that the account has 'Log on locally' rights.");
        }

        using (token)
        {
            body(step => WindowsIdentity.RunImpersonated(token, step));
        }
    }

    private static class NativeMethods
    {
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern bool LogonUser(
            string lpszUsername,
            string lpszDomain,
            string lpszPassword,
            int dwLogonType,
            int dwLogonProvider,
            out SafeAccessTokenHandle phToken);
    }
}
