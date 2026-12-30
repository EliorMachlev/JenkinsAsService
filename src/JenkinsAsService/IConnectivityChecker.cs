// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

public interface IConnectivityChecker
{
    /// <summary>Connects to <paramref name="host"/>; throws <see cref="InvalidOperationException"/> when it cannot.</summary>
    Task Check(string host, int port, int timeoutMs, CancellationToken ct);

    /// <summary>
    /// Asks the HTTP proxy for a tunnel to <paramref name="host"/> (<c>CONNECT</c>) as the agent does, and closes it.
    /// Throws <see cref="InvalidOperationException"/> when the proxy cannot be reached or refuses.
    /// </summary>
    /// <param name="proxyHost">The proxy.</param>
    /// <param name="proxyPort">Its port.</param>
    /// <param name="proxyCredentials"><c>user:password</c> for the proxy, or null; never logged.</param>
    /// <param name="host">The host to reach, an IPv6 address without brackets.</param>
    /// <param name="port">Its port.</param>
    /// <param name="timeoutMs">The limit for each address of the proxy.</param>
    /// <param name="answerTimeoutMs">The limit for its answer, which waits for the proxy's own connection.</param>
    /// <param name="ct">Cancels the check.</param>
    Task CheckThroughProxy(string proxyHost, int proxyPort, string? proxyCredentials, string host, int port,
        int timeoutMs, int answerTimeoutMs, CancellationToken ct);
}
