// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

public interface ISecretResolver
{
    string Resolve(ServiceSettings settings);

    /// <summary>
    /// The plaintext <c>Connection:ProxyPassword</c>, unprotected with the agent secret's mode and DPAPI scope,
    /// or an empty string when none is configured.
    /// </summary>
    string ResolveProxyPassword(ServiceSettings settings);

    /// <summary>The plaintext <c>Connection:WebSocketHeaders</c> (one <c>NAME=VALUE</c> per line), or "" when none.</summary>
    string ResolveWebSocketHeaders(ServiceSettings settings);

    /// <summary>The plaintext <c>Connection:HttpPassword</c>, or "" when none.</summary>
    string ResolveHttpPassword(ServiceSettings settings);
}
