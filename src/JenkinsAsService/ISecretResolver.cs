// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

public interface ISecretResolver
{
    string Resolve(ServiceSettings settings);

    /// <summary>
    /// The plaintext of <paramref name="setting"/> (the proxy password, the WebSocket headers as one
    /// <c>NAME=VALUE</c> per line, or the HTTP password), unprotected with the agent secret's mode and DPAPI scope,
    /// or an empty string when none is configured.
    /// </summary>
    string ResolveProtected(ServiceSettings settings, ProtectedSetting setting);
}
