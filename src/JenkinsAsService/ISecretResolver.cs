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
}
