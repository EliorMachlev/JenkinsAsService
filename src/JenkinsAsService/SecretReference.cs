// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// A stored secret setting (<c>Secret</c>, <c>Proxy:Password</c>, <c>HttpAuth:Password</c>,
/// <c>Inbound:WebSocketHeaders</c>): one string whose scheme says how it is protected and whose rest is what that
/// protection stores.
/// <list type="bullet">
/// <item><c>dpapi:BASE64</c> / <c>dpapi-user:BASE64</c>: DPAPI ciphertext, machine or user scope.</item>
/// <item><c>tpm:NAME</c>: ciphertext of a TPM-resident key.</item>
/// <item><c>credman:TARGET</c>: a Windows Credential Manager entry.</item>
/// <item><c>env:NAME</c>: a machine environment variable.</item>
/// <item><c>plain:VALUE</c>, or any value without one of these schemes: the plaintext itself.</item>
/// </list>
/// Each value carries its own scheme, so the settings no longer share one protection mode (version 1 kept it in <c>Secret:Mode</c>).
/// </summary>
public readonly record struct SecretReference(SecretMode Mode, DpapiScope Scope, string Payload)
{
    internal const string Dpapi = "dpapi:";
    internal const string DpapiUser = "dpapi-user:";
    internal const string Tpm = "tpm:";
    internal const string CredentialManager = "credman:";
    internal const string EnvironmentVariable = "env:";
    internal const string Plain = "plain:";

    private static readonly (string Prefix, SecretMode Mode, DpapiScope Scope)[] Schemes =
    [
        (DpapiUser, SecretMode.Dpapi, DpapiScope.User),
        (Dpapi, SecretMode.Dpapi, DpapiScope.Machine),
        (Tpm, SecretMode.Tpm, DpapiScope.Machine),
        (CredentialManager, SecretMode.CredentialManager, DpapiScope.Machine),
        (EnvironmentVariable, SecretMode.EnvironmentVariable, DpapiScope.Machine),
        (Plain, SecretMode.Unprotected, DpapiScope.Machine),
    ];

    /// <summary>The schemes a value may start with, for messages.</summary>
    internal const string SchemeList = "dpapi:, dpapi-user:, tpm:, credman:, env: or plain:";

    /// <summary>Reads <paramref name="stored"/>; a value with no known scheme is plaintext.</summary>
    internal static SecretReference Parse(string? stored)
    {
        var text = stored ?? "";
        foreach (var (prefix, mode, scope) in Schemes)
        {
            if (text.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return new SecretReference(mode, scope, text[prefix.Length..]);
            }
        }

        return new SecretReference(SecretMode.Unprotected, DpapiScope.Machine, text);
    }

    /// <summary>
    /// The stored form of <paramref name="payload"/> under <paramref name="mode"/>. Plaintext is written bare unless
    /// it starts like a scheme, which <c>plain:</c> then keeps from being read as one.
    /// </summary>
    internal static string Format(SecretMode mode, DpapiScope scope, string payload) => mode switch
    {
        SecretMode.Dpapi => (scope == DpapiScope.User ? DpapiUser : Dpapi) + payload,
        SecretMode.Tpm => Tpm + payload,
        SecretMode.CredentialManager => CredentialManager + payload,
        SecretMode.EnvironmentVariable => EnvironmentVariable + payload,
        _ => HasScheme(payload) ? Plain + payload : payload,
    };

    /// <summary>This reference written back in its stored form.</summary>
    internal string Stored => Format(Mode, Scope, Payload);

    /// <summary>The protection only: the payload may be the plaintext, and a record would print it.</summary>
    public override string ToString() => $"SecretReference {{ Mode = {Mode}, Scope = {Scope} }}";

    /// <summary>Whether a value is empty: no secret is set.</summary>
    internal bool IsEmpty => string.IsNullOrWhiteSpace(Payload);

    private static bool HasScheme(string text) =>
        Schemes.Any(s => text.StartsWith(s.Prefix, StringComparison.OrdinalIgnoreCase));
}
