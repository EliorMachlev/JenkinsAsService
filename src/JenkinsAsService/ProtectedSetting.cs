// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// A <c>Connection</c> setting other than the agent secret that is stored protected with the agent secret's
/// <see cref="SecretMode"/> and DPAPI scope: the proxy password (#122), the WebSocket headers (#120) and the HTTP
/// Basic password (#127). Each has pointer-store names of its own, so no two ever overwrite each other, and the
/// <c>update-secret</c> option that supplies it again when a mode change cannot carry it over.
/// </summary>
/// <param name="Key">The key inside <c>Jenkins:Connection</c>.</param>
/// <param name="Path"><c>Connection:Key</c>, for messages and configuration indexers.</param>
/// <param name="EnvironmentVariable">The machine variable under <see cref="SecretMode.EnvironmentVariable"/>.</param>
/// <param name="CredentialTarget">The Credential Manager target under <see cref="SecretMode.CredentialManager"/>.</param>
/// <param name="SupplyOption">The <c>update-secret</c> option(s) that supply the value without putting it on the command line.</param>
/// <remarks>Public only because <see cref="ISecretResolver.ResolveProtected"/> takes one.</remarks>
public sealed record ProtectedSetting(string Key, string Path, string EnvironmentVariable, string CredentialTarget,
    string SupplyOption)
{
    public static ProtectedSetting ProxyPassword { get; } = new(ConfigKeys.Connection.ProxyPassword,
        ConfigKeys.Connection.ProxyPasswordPath,
        SecretStoreNames.ProxyPasswordEnvironmentVariable, SecretStoreNames.ProxyPasswordCredentialTarget,
        "--proxy-password-env")
    {
        StoredValue = connection => connection.ProxyPassword,
        SuppliedValue = fields => fields.ProxyPassword,
    };

    public static ProtectedSetting WebSocketHeaders { get; } = new(ConfigKeys.Connection.WebSocketHeaders,
        ConfigKeys.Connection.WebSocketHeadersPath,
        SecretStoreNames.WebSocketHeadersEnvironmentVariable, SecretStoreNames.WebSocketHeadersCredentialTarget,
        "--websocket-headers-file or --websocket-headers-env")
    {
        StoredValue = connection => connection.WebSocketHeaders,
        SuppliedValue = fields => fields.WebSocketHeaders,
    };

    public static ProtectedSetting HttpPassword { get; } = new(ConfigKeys.Connection.HttpPassword,
        ConfigKeys.Connection.HttpPasswordPath,
        SecretStoreNames.HttpPasswordEnvironmentVariable, SecretStoreNames.HttpPasswordCredentialTarget,
        "--basic-auth-password-env")
    {
        StoredValue = connection => connection.HttpPassword,
        SuppliedValue = fields => fields.HttpPassword,
    };

    /// <summary>Every protected setting, in the order they are written and purged.</summary>
    public static IReadOnlyList<ProtectedSetting> All { get; } = [ProxyPassword, WebSocketHeaders, HttpPassword];

    /// <summary>The stored (protected) value of this setting in a bound <c>Connection</c> section.</summary>
    public required Func<ConnectionSettings, string> StoredValue { get; init; }

    /// <summary>The plaintext a merge supplies for this setting, or null when it leaves the setting unchanged.</summary>
    public required Func<ConfigMergeFields, string?> SuppliedValue { get; init; }
}
