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
        Cached(ConfigKeys.Secret, settings.Secret, settings, inner.Resolve);

    public string ResolveProtected(ServiceSettings settings, ProtectedSetting setting) =>
        Cached(setting.Path, setting.StoredValue(settings), settings, s => inner.ResolveProtected(s, setting));

    // Keyed by everything the plaintext depends on, so the two bindings of one configuration (the host's options
    // and the jar client's own read) share an entry while a different stored value never does. The stored value carries
    // its scheme (#190), so a changed protection is a changed value.
    private string Cached(string setting, string? stored, ServiceSettings settings, Func<ServiceSettings, string> resolve) =>
        _resolved.GetOrAdd(new Key(setting, stored), _ => resolve(settings));

    private readonly record struct Key(string Setting, string? Stored);
}
