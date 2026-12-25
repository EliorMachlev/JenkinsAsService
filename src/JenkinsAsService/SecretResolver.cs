// Copyright (c) 2024 All rights reserved

using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using AdysTech.CredentialManager;

namespace JenkinsAsService;

public sealed class SecretResolver : ISecretResolver
{
    // Shared entropy for DPAPI — must match SecretWriter.ProtectDpapi (write side, same assembly)
    internal static readonly byte[] DpapiEntropy =
        [0x4A, 0x65, 0x6E, 0x6B, 0x69, 0x6E, 0x73, 0x41, 0x73, 0x53, 0x65, 0x72, 0x76, 0x69, 0x63, 0x65];

    public string Resolve(ServiceSettings settings) => ResolveStored(settings.Secret, ConfigKeys.Secret);

    /// <summary>The plaintext of <paramref name="setting"/>, unprotected with the agent secret's mode; "" when unset.</summary>
    public string ResolveProtected(ServiceSettings settings, ProtectedSetting setting)
    {
        var stored = setting.StoredValue(settings);
        return string.IsNullOrWhiteSpace(stored) ? "" : ResolveStored(stored, setting.Path);
    }

    /// <summary>Resolves a stored <see cref="SecretReference"/>: its scheme says how it is protected (#190).</summary>
    internal static string ResolveStored(string stored, string settingName)
    {
        var reference = SecretReference.Parse(stored);
        return ResolveValue(reference.Payload, reference.Mode, reference.Scope, settingName);
    }

    /// <summary>
    /// Unprotects one stored value with <paramref name="mode"/>. Shared by the agent secret and the proxy
    /// password, which is protected with the agent secret's mode. <paramref name="settingName"/> is the
    /// <c>Section:Key</c> named in error messages; the value itself is never echoed.
    /// </summary>
    internal static string ResolveValue(string value, SecretMode mode, DpapiScope scope, string settingName)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new InvalidOperationException($"'{settingName}' is empty — nothing to resolve.");
        }

        return mode switch
        {
            SecretMode.Unprotected => value,
            SecretMode.Dpapi => ResolveDpapi(value, scope, settingName),
            SecretMode.EnvironmentVariable => ResolveEnvironmentVariable(value, settingName),
            SecretMode.CredentialManager => ResolveCredentialManager(value, settingName),
            SecretMode.Tpm => TpmSecretProtector.Resolve(value, settingName),
            _ => throw new InvalidOperationException($"Unknown SecretMode: '{mode}'.")
        };
    }

    private static string ResolveDpapi(string base64Cipher, DpapiScope scope, string settingName)
    {
        byte[] encrypted;
        try
        {
            encrypted = Convert.FromBase64String(base64Cipher);
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException(
                $"{settingName} is not valid Base64. Re-run the installer with DPAPI mode to re-encrypt.", ex);
        }

        try
        {
            var plain = ProtectedData.Unprotect(encrypted, DpapiEntropy, scope.ToProtectionScope());
            return Encoding.UTF8.GetString(plain);
        }
        catch (CryptographicException ex)
        {
            var hint = scope == DpapiScope.User
                ? "The secret must be encrypted by the same identity that runs the service (User-scope DPAPI). " +
                  "Re-run 'update-secret --impersonate' as the service account."
                : "The secret was encrypted on a different machine or the key has been rotated.";
            throw new InvalidOperationException($"DPAPI decryption of {settingName} failed. {hint}", ex);
        }
    }

    private static string ResolveEnvironmentVariable(string variableName, string settingName)
    {
        var value = Environment.GetEnvironmentVariable(variableName, EnvironmentVariableTarget.Machine);
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new InvalidOperationException(
                // The name is not echoed: it comes from the setting, where a misconfigured install may
                // hold the secret itself rather than the name of the variable that holds it.
                $"The system environment variable named by {settingName} was not found or is empty. " +
                "Create it with the secret value, or write the setting again with update-secret.");
        }

        return value;
    }

    private static string ResolveCredentialManager(string targetName, string settingName)
    {
        NetworkCredential? credential;
        try
        {
            credential = CredentialManager.GetCredentials(targetName);
        }
        catch (Exception ex) when (ex is CredentialAPIException or ExternalException)
        {
            // A vault that cannot be read (no logon session, a profile not loaded) is a configuration error like a
            // missing entry, not a crash: callers handle InvalidOperationException.
            throw new InvalidOperationException(
                $"The Windows Credential Manager entry named by {settingName} could not be read: {ex.Message}", ex);
        }

        if (string.IsNullOrEmpty(credential?.Password))
        {
            throw new InvalidOperationException(
                $"The Windows Credential Manager entry named by {settingName} was not found or has no password. " +
                "Write the setting again with update-secret --mode CredentialManager, or add it manually via cmdkey.");
        }

        return credential.Password;
    }
}
