// Copyright (c) 2024 All rights reserved

using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace JenkinsAsService;

/// <summary>
/// Protects the agent secret with a TPM-resident RSA key via the Microsoft Platform Crypto Provider.
/// Unlike DPAPI — whose key is software-derivable by any local admin/SYSTEM — the private key never
/// leaves the TPM: it is non-exportable and bound to this physical machine, so the ciphertext can only
/// be decrypted on the same box. The key is created at machine scope by the elevated installer, and the
/// (low-privilege) service account is granted use-rights on it so the running service can decrypt.
/// </summary>
internal static class TpmSecretProtector
{
    internal const string ProviderName = "Microsoft Platform Crypto Provider";
    internal const string KeyName = "JenkinsAsService-AgentSecret";
    private const int KeyLengthBits = 2048;

    // NCRYPT_SECURITY_DESCR_PROPERTY + DACL_SECURITY_INFORMATION (0x4), passed through to NCryptSetProperty.
    private const string SecurityDescriptorProperty = "Security Descr";
    private const CngPropertyOptions DaclSecurityInformation = (CngPropertyOptions)0x4;

    // Generic access rights; NCrypt maps these onto key objects (read ⇒ load + use the key).
    private const int GenericRead = unchecked((int)0x80000000);
    private const int GenericAll = 0x10000000;

    private static CngProvider Provider => new(ProviderName);

    /// <summary>Encrypts <paramref name="secret"/> with the machine-scoped TPM key, granting
    /// <paramref name="serviceAccount"/> (if given) use-rights so the service can later decrypt.</summary>
    internal static string Protect(string secret, string? serviceAccount) =>
        Protect(secret, serviceAccount, machineKey: true);

    /// <summary>Decrypts a base64 ciphertext produced by <see cref="Protect(string, string?)"/> using the
    /// machine-scoped TPM key. <paramref name="settingName"/> is the <c>Section:Key</c> the value came from (the
    /// agent secret, the proxy password or the WebSocket headers), named in error messages.</summary>
    internal static string Resolve(string base64Cipher, string settingName) =>
        Resolve(base64Cipher, machineKey: true, settingName);

    // machineKey is overridable so tests can round-trip with a user-scoped key (no elevation required);
    // production always uses machine-scoped keys created by the elevated installer.
    internal static string Protect(string secret, string? serviceAccount, bool machineKey)
    {
        try
        {
            using var key = OpenOrCreateKey(machineKey);
            if (machineKey && !string.IsNullOrWhiteSpace(serviceAccount))
            {
                GrantKeyAccess(key, serviceAccount);
            }

            using var rsa = new RSACng(key);
            return Convert.ToBase64String(Seal(rsa, Encoding.UTF8.GetBytes(secret)));
        }
        catch (CryptographicException ex)
        {
            throw new InvalidOperationException(
                "TPM protection failed. Ensure a TPM 2.0 is present and enabled, and run this elevated — " +
                "machine-scoped TPM keys require administrator privileges.", ex);
        }
    }

    internal static string Resolve(string base64Cipher, bool machineKey, string settingName = ConfigKeys.Secret.ValuePath)
    {
        byte[] cipher;
        try
        {
            cipher = Convert.FromBase64String(base64Cipher);
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException(
                $"{settingName} is not valid Base64. Re-run update-secret with --mode Tpm to re-encrypt.", ex);
        }

        var openOptions = machineKey ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None;
        if (!CngKey.Exists(KeyName, Provider, openOptions))
        {
            throw new InvalidOperationException(
                $"TPM key not found, so {settingName} cannot be decrypted. It was protected on a different machine, or the TPM was " +
                "cleared/reset. Re-run update-secret with --mode Tpm on this machine.");
        }

        try
        {
            using var key = CngKey.Open(KeyName, Provider, openOptions);
            using var rsa = new RSACng(key);
            return Encoding.UTF8.GetString(Open(rsa, cipher));
        }
        catch (CryptographicException ex)
        {
            throw new InvalidOperationException(
                $"TPM decryption failed for {settingName}. The service account may lack use-rights on the TPM key, or the " +
                "ciphertext is corrupt. Re-run update-secret with --mode Tpm and --service-account.", ex);
        }
    }

    // RSA-OAEP-SHA256 on a 2048-bit key: 256 - 2*32 - 2 = 190 bytes of plaintext at most (RFC 8017, 7.1.1).
    private const int RsaBlockBytes = KeyLengthBits / 8;
    internal const int MaxDirectBytes = RsaBlockBytes - (2 * 32) - 2;
    private const int NonceBytes = 12;
    private const int TagBytes = 16;
    private const int DataKeyBytes = 32;

    /// <summary>
    /// Encrypts <paramref name="plain"/> with <paramref name="rsa"/>. Up to <see cref="MaxDirectBytes"/> (the agent
    /// secret, a password) it is one RSA-OAEP block, exactly <see cref="RsaBlockBytes"/> long - the format every
    /// earlier version wrote. Longer values (WebSocket headers carrying a token) are sealed with a fresh AES-256-GCM
    /// key that the RSA key wraps: <c>wrapped key | nonce | tag | ciphertext</c>, always longer than one block, so
    /// <see cref="Open"/> tells the two apart by length.
    /// </summary>
    internal static byte[] Seal(RSA rsa, byte[] plain)
    {
        if (plain.Length <= MaxDirectBytes)
        {
            return rsa.Encrypt(plain, RSAEncryptionPadding.OaepSHA256);
        }

        var dataKey = RandomNumberGenerator.GetBytes(DataKeyBytes);
        try
        {
            var wrapped = rsa.Encrypt(dataKey, RSAEncryptionPadding.OaepSHA256);
            var sealedValue = new byte[wrapped.Length + NonceBytes + TagBytes + plain.Length];
            wrapped.CopyTo(sealedValue, 0);
            var nonce = sealedValue.AsSpan(wrapped.Length, NonceBytes);
            RandomNumberGenerator.Fill(nonce);
            using var aes = new AesGcm(dataKey, TagBytes);
            aes.Encrypt(nonce, plain, sealedValue.AsSpan(wrapped.Length + NonceBytes + TagBytes),
                sealedValue.AsSpan(wrapped.Length + NonceBytes, TagBytes));
            return sealedValue;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    /// <summary>The inverse of <see cref="Seal"/>, for both of its formats.</summary>
    /// <exception cref="CryptographicException">The value is corrupt, or not for this key.</exception>
    internal static byte[] Open(RSA rsa, byte[] sealedValue)
    {
        var block = rsa.KeySize / 8;
        if (sealedValue.Length <= block)
        {
            return rsa.Decrypt(sealedValue, RSAEncryptionPadding.OaepSHA256);
        }

        if (sealedValue.Length < block + NonceBytes + TagBytes)
        {
            throw new CryptographicException("The TPM-protected value is truncated.");
        }

        var dataKey = rsa.Decrypt(sealedValue.AsSpan(0, block).ToArray(), RSAEncryptionPadding.OaepSHA256);
        try
        {
            var plain = new byte[sealedValue.Length - block - NonceBytes - TagBytes];
            using var aes = new AesGcm(dataKey, TagBytes);
            aes.Decrypt(sealedValue.AsSpan(block, NonceBytes), sealedValue.AsSpan(block + NonceBytes + TagBytes),
                sealedValue.AsSpan(block + NonceBytes, TagBytes), plain);
            return plain;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    /// <summary>True when the Platform Crypto Provider is present (a usable TPM). No elevation required.</summary>
    internal static bool IsAvailable()
    {
        try
        {
            // Existence probe for a never-created user key: returns false when the provider is present,
            // throws only when the provider/TPM is absent.
            CngKey.Exists(KeyName + "-probe", Provider, CngKeyOpenOptions.None);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (PlatformNotSupportedException)
        {
            return false;
        }
    }

    // Removes the persisted key. Used by uninstall (SecretPurger) to leave no TPM object behind, and by the
    // round-trip tests so they don't litter the TPM store.
    // False when there was no key to delete.
    internal static bool DeleteKey(bool machineKey)
    {
        var openOptions = machineKey ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None;
        if (!CngKey.Exists(KeyName, Provider, openOptions))
        {
            return false;
        }

        using var key = CngKey.Open(KeyName, Provider, openOptions);
        key.Delete();
        return true;
    }

    private static CngKey OpenOrCreateKey(bool machineKey)
    {
        var openOptions = machineKey ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None;
        if (CngKey.Exists(KeyName, Provider, openOptions))
        {
            return CngKey.Open(KeyName, Provider, openOptions);
        }

        var creationParams = new CngKeyCreationParameters
        {
            Provider = Provider,
            KeyCreationOptions = machineKey ? CngKeyCreationOptions.MachineKey : CngKeyCreationOptions.None,
            ExportPolicy = CngExportPolicies.None, // non-exportable: the private key stays inside the TPM
        };
        creationParams.Parameters.Add(
            new CngProperty("Length", BitConverter.GetBytes(KeyLengthBits), CngPropertyOptions.None));

        return CngKey.Create(CngAlgorithm.Rsa, KeyName, creationParams);
    }

    // SYSTEM and Administrators full control: the installer (SYSTEM) re-protects and uninstall deletes the key.
    private static DiscretionaryAcl BaseKeyDacl()
    {
        var dacl = new DiscretionaryAcl(isContainer: false, isDS: false, capacity: 3);
        dacl.AddAccess(AccessControlType.Allow, ServiceAcl.LocalSystem, GenericAll, InheritanceFlags.None, PropagationFlags.None);
        dacl.AddAccess(AccessControlType.Allow, ServiceAcl.Administrators, GenericAll, InheritanceFlags.None, PropagationFlags.None);
        return dacl;
    }

    // Replaces the key's DACL: SYSTEM + Administrators full control, the service account read/use only.
    private static void GrantKeyAccess(CngKey key, string serviceAccount) =>
        key.SetProperty(new CngProperty(SecurityDescriptorProperty, ReaderOnlyDescriptor(ResolveAccountSid(serviceAccount)),
            DaclSecurityInformation | CngPropertyOptions.Persist));

    /// <summary>The key's whole descriptor: SYSTEM + Administrators full control, <paramref name="account"/> read/use
    /// only, and nobody else.</summary>
    internal static byte[] ReaderOnlyDescriptor(SecurityIdentifier account)
    {
        var dacl = BaseKeyDacl();
        dacl.AddAccess(AccessControlType.Allow, account, GenericRead, InheritanceFlags.None, PropagationFlags.None);

        var sd = new CommonSecurityDescriptor(
            isContainer: false, isDS: false, ControlFlags.DiscretionaryAclPresent, ServiceAcl.Administrators, null, null, dacl);
        var sdBytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(sdBytes, 0);
        return sdBytes;
    }

    /// <summary>
    /// Gives the existing machine key to <paramref name="serviceAccount"/> ALONE: every other reader, the previous
    /// service account included, loses it. For a repair that changes SERVICE_ACCOUNT (update-secret --grant-config),
    /// whose rollback runs this again with the previous account. The key itself is kept: it is non-exportable, so its
    /// DACL is the only way to it, and a new key would mean re-encrypting every protected value during a repair.
    /// False when there is no machine key.
    /// </summary>
    internal static bool ReplaceExistingKeyAccess(string serviceAccount)
    {
        var account = ResolveAccountSid(serviceAccount);
        try
        {
            if (!CngKey.Exists(KeyName, Provider, CngKeyOpenOptions.MachineKey))
            {
                return false;
            }

            using var key = CngKey.Open(KeyName, Provider, CngKeyOpenOptions.MachineKey);
            key.SetProperty(new CngProperty(
                SecurityDescriptorProperty, ReaderOnlyDescriptor(account), DaclSecurityInformation | CngPropertyOptions.Persist));
            return true;
        }
        catch (CryptographicException ex)
        {
            throw new InvalidOperationException(
                $"Could not give {serviceAccount} the TPM key: {ex.Message}", ex);
        }
    }

    /// <summary>
    /// Adds read/use rights for <paramref name="serviceAccount"/> to the existing machine key, keeping every grant it
    /// already has. An upgrade that changes SERVICE_ACCOUNT keeps the secret (and so never calls
    /// <see cref="Protect(string, string?)"/>), which left the key usable only by the previous account. Additive, not a
    /// replacement: a rolled-back upgrade restores the previous account, which must still be able to decrypt.
    /// False when there is no machine key.
    /// </summary>
    internal static bool GrantExistingKeyAccess(string serviceAccount)
    {
        var account = ResolveAccountSid(serviceAccount);
        try
        {
            if (!CngKey.Exists(KeyName, Provider, CngKeyOpenOptions.MachineKey))
            {
                return false;
            }

            using var key = CngKey.Open(KeyName, Provider, CngKeyOpenOptions.MachineKey);
            var current = key.GetProperty(SecurityDescriptorProperty, DaclSecurityInformation).GetValue();
            var updated = WithReader(current, account);
            if (updated is not null)
            {
                key.SetProperty(new CngProperty(
                    SecurityDescriptorProperty, updated, DaclSecurityInformation | CngPropertyOptions.Persist));
            }

            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            // ArgumentException: a descriptor CommonSecurityDescriptor cannot parse.
            throw new InvalidOperationException(
                $"Could not grant {serviceAccount} use-rights on the TPM key: {ex.Message}", ex);
        }
    }

    /// <summary>The key's security descriptor with <paramref name="account"/> allowed to read/use it, or <c>null</c>
    /// when it already is.</summary>
    internal static byte[]? WithReader(byte[]? descriptor, SecurityIdentifier account)
    {
        var sd = descriptor is { Length: > 0 }
            ? new CommonSecurityDescriptor(isContainer: false, isDS: false, descriptor, 0)
            : new CommonSecurityDescriptor(isContainer: false, isDS: false, ControlFlags.DiscretionaryAclPresent,
                ServiceAcl.Administrators, null, null, BaseKeyDacl());
        // A NULL DACL grants everyone everything, and CommonSecurityDescriptor shows it as an Everyone-full-control
        // ACL, so it is detected on the raw form: replace it with the installer's base grants.
        if (descriptor is { Length: > 0 } && new RawSecurityDescriptor(descriptor, 0).DiscretionaryAcl is null)
        {
            sd.DiscretionaryAcl = BaseKeyDacl();
        }
        foreach (var ace in sd.DiscretionaryAcl!)
        {
            if (ace is CommonAce { AceQualifier: AceQualifier.AccessAllowed } allowed
                && allowed.SecurityIdentifier == account && (allowed.AccessMask & GenericRead) == GenericRead)
            {
                return null;
            }
        }

        sd.DiscretionaryAcl.AddAccess(AccessControlType.Allow, account, GenericRead, InheritanceFlags.None, PropagationFlags.None);
        var bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);
        return bytes;
    }

    /// <summary>
    /// Resolves the service account through <see cref="AccountSid"/> (which computes a virtual service account's
    /// SID, since the installer grants key access before the service exists), naming the option on failure.
    /// </summary>
    internal static SecurityIdentifier ResolveAccountSid(string account)
    {
        try
        {
            return AccountSid.Resolve(account);
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or ArgumentException)
        {
            throw new InvalidOperationException(
                "Could not resolve the service account (--service-account) to grant TPM key access.", ex);
        }
    }
}
