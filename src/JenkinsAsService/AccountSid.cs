// Copyright (c) 2024 All rights reserved

using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace JenkinsAsService;

/// <summary>
/// Resolves a service-account name to the SID every ACL in this product is written with: the config file
/// (<see cref="ConfigAclHardener"/>), the data folder (<see cref="DataDirectoryAcl"/>) and the TPM key
/// (<see cref="TpmSecretProtector"/>).
/// <para>
/// Virtual service accounts (<c>NT SERVICE\Name</c>) are computed from the name rather than looked up: their
/// SID is name-derived and the OS cannot translate the name until the service exists, but the installer writes
/// the config (and creates the TPM key) <em>before</em> RegisterService registers it. A lookup there fails, and
/// the grant it was for silently does not happen. Other identities (gMSA, domain and local accounts) are
/// translated normally, after the service manager's spellings (<c>LocalSystem</c>, <c>NT AUTHORITY\NetworkService</c>,
/// <c>.\user</c>) are mapped to names or SIDs the lookup accepts.
/// </para>
/// </summary>
internal static class AccountSid
{
    internal const string VirtualServicePrefix = "NT SERVICE\\";

    private const string LocalMachinePrefix = ".\\";

    private static readonly Dictionary<string, WellKnownSidType> BuiltInSids = new(StringComparer.OrdinalIgnoreCase)
    {
        ["LocalSystem"] = WellKnownSidType.LocalSystemSid,
        ["NT AUTHORITY\\SYSTEM"] = WellKnownSidType.LocalSystemSid,
        ["NT AUTHORITY\\LocalService"] = WellKnownSidType.LocalServiceSid,
        ["NT AUTHORITY\\Local Service"] = WellKnownSidType.LocalServiceSid,
        ["NT AUTHORITY\\NetworkService"] = WellKnownSidType.NetworkServiceSid,
        ["NT AUTHORITY\\Network Service"] = WellKnownSidType.NetworkServiceSid,
    };

    /// <summary>
    /// The SID of <paramref name="account"/>. Throws <see cref="IdentityNotMappedException"/> when an account
    /// that is not a virtual service account cannot be translated, and <see cref="ArgumentException"/> when the
    /// name is empty; the callers turn those into a message naming their own option.
    /// </summary>
    internal static SecurityIdentifier Resolve(string account)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(account);

        if (account.StartsWith(VirtualServicePrefix, StringComparison.OrdinalIgnoreCase))
        {
            var serviceName = account[VirtualServicePrefix.Length..];
            ArgumentException.ThrowIfNullOrWhiteSpace(serviceName, nameof(account));
            return ComputeServiceSid(serviceName);
        }

        // The service manager's own spellings (ObjectName, and what SERVICE_ACCOUNT accepts): the account
        // lookup does not know LocalSystem, the space-less built-in names or the ".\" local prefix.
        if (BuiltInSids.TryGetValue(account.Trim(), out var wellKnown))
        {
            return new SecurityIdentifier(wellKnown, null);
        }

        if (account.StartsWith(LocalMachinePrefix, StringComparison.Ordinal))
        {
            account = Environment.MachineName + "\\" + account[LocalMachinePrefix.Length..];
        }

        return (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));
    }

    // Windows service SID: S-1-5-80-{five LE uint32 of SHA-1(uppercase service name, UTF-16LE)}.
    // SHA-1 here is mandated by the OS service-SID derivation, not used as a security hash.
    private static SecurityIdentifier ComputeServiceSid(string serviceName)
    {
        var nameBytes = Encoding.Unicode.GetBytes(serviceName.ToUpperInvariant());
#pragma warning disable CA5350 // EXCEPTIONS.md #17: Windows defines the service SID with SHA-1
        var hash = SHA1.HashData(nameBytes); // nosemgrep: csharp.lang.security.weak-hash.weak-hash
#pragma warning restore CA5350

        var sid = new StringBuilder("S-1-5-80");
        for (var i = 0; i < 5; i++)
        {
            sid.Append('-').Append(BitConverter.ToUInt32(hash, i * 4));
        }

        return new SecurityIdentifier(sid.ToString());
    }
}
