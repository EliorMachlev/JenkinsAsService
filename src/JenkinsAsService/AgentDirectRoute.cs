// Copyright (c) 2024 All rights reserved

using System.Globalization;
using System.Net;

namespace JenkinsAsService;

/// <summary>
/// How the agent reaches <c>Inbound:Direct</c> (#191): straight, or by HTTP <c>CONNECT</c> through
/// <see cref="ProxyHost"/>. A plain class on purpose: <see cref="ProxyCredentials"/> must not end up in a
/// generated <c>ToString</c>.
/// </summary>
internal sealed class AgentDirectRoute
{
    private const int DefaultProxyPort = 80;

    private AgentDirectRoute(string? proxyHost, int proxyPort, string? proxyCredentials)
    {
        ProxyHost = proxyHost;
        ProxyPort = proxyPort;
        ProxyCredentials = proxyCredentials;
    }

    /// <summary>The HTTP proxy, or null when the agent connects straight.</summary>
    public string? ProxyHost { get; }

    public int ProxyPort { get; }

    /// <summary>The <c>user:password</c> the agent sends the proxy, PLAINTEXT, or null when it sends none.</summary>
    public string? ProxyCredentials { get; }

    /// <summary>
    /// The route for <paramref name="host"/>, read from the flags the agent is launched with rather than from the
    /// <c>Proxy</c> settings, so that it is the agent's: remoting (<c>JnlpAgentEndpointResolver</c>) asks the JVM for
    /// the proxy of an <c>http://</c> address and uses an HTTP one only. A SOCKS proxy is ignored, and a bypass entry
    /// matches on every port, as the JVM's <c>nonProxyHosts</c> has none.
    /// </summary>
    /// <param name="jvmArguments">The JVM options in order; the last of a repeated one wins, as in java.exe.</param>
    /// <param name="remotingArguments"><c>Remoting:Arguments</c>, which may carry <c>-proxyCredentials</c>.</param>
    /// <param name="passedCredentials">The pair the service passes to the agent, or null when it passes none.</param>
    /// <param name="host">The host of <c>Inbound:Direct</c>, an IPv6 address without brackets.</param>
    /// <param name="port">Its port.</param>
    /// <param name="systemProxy">The machine's proxy, used when the JVM is told to use it.</param>
    internal static AgentDirectRoute Resolve(IEnumerable<string> jvmArguments, IReadOnlyList<string> remotingArguments,
        string? passedCredentials, string host, int port, IWebProxy systemProxy)
    {
        var properties = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var argument in jvmArguments)
        {
            if (AgentProxyJvmOptions.PropertyName(argument) is { } name)
            {
                var equals = argument.IndexOf('=', StringComparison.Ordinal);
                properties[name] = equals < 0 ? "" : argument[(equals + 1)..];
            }
        }

        var credentials = RemotingCredentials(remotingArguments)
            ?? properties.GetValueOrDefault(AgentProxyJvmOptions.ProxyCredentialsName)
            ?? passedCredentials;

        if (properties.GetValueOrDefault(AgentProxyJvmOptions.HttpProxyHostName) is { Length: > 0 } proxyHost)
        {
            var nonProxyHosts = properties.GetValueOrDefault(AgentProxyJvmOptions.NonProxyHostsName,
                AgentProxyJvmOptions.LocalNonProxyHosts);
            return AgentProxyJvmOptions.MatchesNonProxyHosts(host, nonProxyHosts)
                ? Straight()
                : new(proxyHost, ProxyPortOf(properties), credentials);
        }

        if (bool.TryParse(properties.GetValueOrDefault(AgentProxyJvmOptions.UseSystemProxiesName), out var system) && system)
        {
            var target = new UriBuilder(Uri.UriSchemeHttp, host, port).Uri;
            if (!systemProxy.IsBypassed(target) && systemProxy.GetProxy(target) is { } via && via != target
                && via.Scheme == Uri.UriSchemeHttp)
            {
                return new(via.Host, via.Port, credentials);
            }
        }

        return Straight();
    }

    private static AgentDirectRoute Straight() => new(null, 0, null);

    private static int ProxyPortOf(Dictionary<string, string> properties) =>
        int.TryParse(properties.GetValueOrDefault(AgentProxyJvmOptions.HttpProxyPortName), NumberStyles.None,
            CultureInfo.InvariantCulture, out var port) && port is > 0 and <= IPEndPoint.MaxPort
            ? port
            : DefaultProxyPort;

    /// <summary>The value of <c>-proxyCredentials</c> in <paramref name="arguments"/>, or null.</summary>
    private static string? RemotingCredentials(IReadOnlyList<string> arguments)
    {
        const string joined = AgentProxyJvmOptions.ProxyCredentialsAgentOption + "=";
        for (var i = 0; i < arguments.Count; i++)
        {
            if (arguments[i].StartsWith(joined, StringComparison.Ordinal))
            {
                return arguments[i][joined.Length..];
            }

            if (arguments[i] == AgentProxyJvmOptions.ProxyCredentialsAgentOption && i + 1 < arguments.Count)
            {
                return arguments[i + 1];
            }
        }

        return null;
    }
}
