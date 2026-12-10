// Copyright (c) 2024 All rights reserved

using System.Collections.Concurrent;

namespace JenkinsAsService;

/// <summary>
/// Unprotects each stored secret once per process. The agent.jar download client (configured while the host is
/// built) and the worker both need the HTTP and proxy passwords; sharing one instance runs each DPAPI, Credential
/// Manager or TPM unprotect once instead of twice. Only a success is kept: a failure is raised again on every call,
/// so each caller reports it in its own words. Settings are read at startup only, so a kept value cannot go stale.
/// </summary>
internal sealed class CachingSecretResolver(ISecretResolver inner) : ISecretResolver
{
    private readonly ConcurrentDictionary<Key, string> _resolved = new();

    public CachingSecretResolver()
        : this(new SecretResolver())
    {
    }

    public string Resolve(ServiceSettings settings) =>
        Cached(ConfigKeys.Secret.ValuePath, settings.Secret.Value, settings, inner.Resolve);

    public string ResolveProxyPassword(ServiceSettings settings) =>
        Cached(ProtectedSetting.ProxyPassword, settings, inner.ResolveProxyPassword);

    public string ResolveWebSocketHeaders(ServiceSettings settings) =>
        Cached(ProtectedSetting.WebSocketHeaders, settings, inner.ResolveWebSocketHeaders);

    public string ResolveHttpPassword(ServiceSettings settings) =>
        Cached(ProtectedSetting.HttpPassword, settings, inner.ResolveHttpPassword);

    private string Cached(ProtectedSetting setting, ServiceSettings settings, Func<ServiceSettings, string> resolve) =>
        Cached(setting.Path, setting.StoredValue(settings.Connection), settings, resolve);

    // Keyed by everything the plaintext depends on, so the two bindings of one configuration (the host's options
    // and the jar client's own read) share an entry while a different stored value or mode never does.
    private string Cached(string setting, string? stored, ServiceSettings settings, Func<ServiceSettings, string> resolve) =>
        _resolved.GetOrAdd(new Key(setting, stored, settings.Secret.Mode, settings.Secret.DpapiScope), _ => resolve(settings));

    private readonly record struct Key(string Setting, string? Stored, SecretMode Mode, DpapiScope Scope);
}
