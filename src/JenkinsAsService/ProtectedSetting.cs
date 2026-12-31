// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// A setting other than the agent secret that holds a <see cref="SecretReference"/>: the proxy password (#122), the
/// WebSocket headers (#120) and the HTTP Basic password (#127). <c>update-secret</c> writes each with the protection
/// it writes the agent secret with; each value carries its own scheme, so the service reads it on its own. Each has pointer-store names of its own, so no two ever overwrite each other, and the
/// <c>update-secret</c> option that supplies it again when a mode change cannot carry it over.
/// </summary>
/// <param name="Key">The key inside its group.</param>
/// <param name="Path"><c>Group:Key</c>, for messages and configuration indexers.</param>
/// <param name="EnvironmentVariable">The machine variable under <see cref="SecretMode.EnvironmentVariable"/>.</param>
/// <param name="CredentialTarget">The Credential Manager target under <see cref="SecretMode.CredentialManager"/>.</param>
/// <param name="SupplyOption">The <c>update-secret</c> option(s) that supply the value without putting it on the command line.</param>
/// <remarks>Public only because <see cref="ISecretResolver.ResolveProtected"/> takes one.</remarks>
public sealed record ProtectedSetting(string Key, string Path, string EnvironmentVariable, string CredentialTarget,
    string SupplyOption)
{
    public static ProtectedSetting ProxyPassword { get; } = new(ConfigKeys.Proxy.Password,
        ConfigKeys.Proxy.PasswordPath,
        SecretStoreNames.ProxyPasswordEnvironmentVariable, SecretStoreNames.ProxyPasswordCredentialTarget,
        "--proxy-password-env")
    {
        StoredValue = settings => settings.Proxy.Password,
        SuppliedValue = fields => fields.ProxyPassword,
    };

    public static ProtectedSetting WebSocketHeaders { get; } = new(ConfigKeys.Inbound.WebSocketHeaders,
        ConfigKeys.Inbound.WebSocketHeadersPath,
        SecretStoreNames.WebSocketHeadersEnvironmentVariable, SecretStoreNames.WebSocketHeadersCredentialTarget,
        "--websocket-headers-file or --websocket-headers-env")
    {
        StoredValue = settings => settings.Inbound.WebSocketHeaders,
        SuppliedValue = fields => fields.WebSocketHeaders,
    };

    public static ProtectedSetting HttpPassword { get; } = new(ConfigKeys.HttpAuth.Password,
        ConfigKeys.HttpAuth.PasswordPath,
        SecretStoreNames.HttpPasswordEnvironmentVariable, SecretStoreNames.HttpPasswordCredentialTarget,
        "--basic-auth-password-env")
    {
        StoredValue = settings => settings.HttpAuth.Password,
        SuppliedValue = fields => fields.HttpPassword,
    };

    /// <summary><c>TrustStore:Password</c> (#231).</summary>
    public static ProtectedSetting TrustStorePassword { get; } = new(ConfigKeys.TrustStore.Password,
        ConfigKeys.TrustStore.PasswordPath,
        SecretStoreNames.TrustStorePasswordEnvironmentVariable, SecretStoreNames.TrustStorePasswordCredentialTarget,
        "--trust-store-password-env")
    {
        StoredValue = settings => settings.TrustStore.Password,
        SuppliedValue = fields => fields.TrustStorePassword,
    };

    /// <summary>Every protected setting, in the order they are written and purged.</summary>
    public static IReadOnlyList<ProtectedSetting> All { get; } =
        [ProxyPassword, WebSocketHeaders, HttpPassword, TrustStorePassword];

    /// <summary>The stored value of this setting (a <see cref="SecretReference"/>) in bound settings.</summary>
    public required Func<ServiceSettings, string> StoredValue { get; init; }

    /// <summary>The plaintext a merge supplies for this setting, or null when it leaves the setting unchanged.</summary>
    public required Func<ConfigMergeFields, string?> SuppliedValue { get; init; }
}
