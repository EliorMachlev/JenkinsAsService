// Copyright (c) 2024 All rights reserved

using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace JenkinsAsService;

/// <summary>What <c>Proxy:Url</c> asks the <c>agent.jar</c> download to do.</summary>
internal enum ProxyMode
{
    /// <summary>Inherit the machine/WinHTTP proxy configuration — the .NET default, and the default here.</summary>
    System,

    /// <summary>Bypass any configured proxy and connect directly.</summary>
    Direct,

    /// <summary>Use the explicitly configured proxy address.</summary>
    Explicit
}

/// <summary>
/// Turns the <c>Proxy:Url</c> / <c>Proxy:Bypass</c> settings into an <see cref="IWebProxy"/>.
/// <para>
/// Split out from the HTTP wiring so the parsing rules are unit-testable: this is configuration a build node
/// behind a corporate proxy depends on, and a silently-misparsed value looks exactly like an unreachable
/// controller.
/// </para>
/// <para>
/// This builds the .NET-side <c>agent.jar</c> download's proxy. The Java agent's own connection is given the
/// same proxy as JVM flags by <see cref="AgentProxyJvmOptions"/> when <c>Proxy:ForAgent</c> is on.
/// </para>
/// </summary>
internal static class ProxyResolver
{
    private const string DirectKeyword = "direct";
    private const string NoneKeyword = "none";
    private const string SchemeSeparator = "://";
    private const string DefaultScheme = "http://";

    /// <summary>Wildcard an operator may use in a bypass entry, e.g. <c>*.corp.local</c>.</summary>
    private const string Wildcard = @"\*";

    /// <summary>Regex equivalent of <see cref="Wildcard"/>: any run of characters within one URI segment.</summary>
    private const string WildcardPattern = "[^/]*";

    /// <summary>
    /// Wraps a host pattern in the URI shape <see cref="WebProxy.BypassList"/> actually matches against,
    /// with an optional port and path, anchored at both ends. <c>{0}</c> is the escaped host.
    /// </summary>
    private static readonly CompositeFormat BypassUriPattern =
        CompositeFormat.Parse("^[^:]+://{0}(:[0-9]+)?(/.*)?$");

    /// <summary>
    /// <see cref="BypassUriPattern"/> for an entry naming its scheme's default port: <c>{0}</c> the escaped entry,
    /// <c>{1}</c> the schemes that port is the default of, <c>{2}</c> the escaped host without the port.
    /// </summary>
    private static readonly CompositeFormat DefaultPortBypassUriPattern =
        CompositeFormat.Parse("^(?:[^:]+://{0}(:[0-9]+)?|(?:{1})://{2})(/.*)?$");

    /// <summary>A bypass entry ending in a port: a host name or IPv4 address, or a bracketed IPv6 address.</summary>
    private static readonly Regex HostWithPort = new(@"^(?<host>\[[^\]]+\]|[^:\[\]]+):(?<port>[0-9]+)$",
        RegexOptions.CultureInvariant);

    private static readonly char[] BypassSeparators = [';', ','];

    private const int DefaultSocksPort = 1080;

    /// <summary>
    /// The hosts an explicit proxy never sees: the JVM's own <c>http.nonProxyHosts</c> default, which the agent keeps
    /// (<see cref="AgentProxyJvmOptions.LocalNonProxyHosts"/>), so the download and the agent take the same route.
    /// </summary>
    internal static readonly string[] LoopbackBypass = AgentProxyJvmOptions.LocalNonProxyHosts.Split('|');

    /// <summary>
    /// Classifies the configured value: empty/whitespace &rarr; <see cref="ProxyMode.System"/>,
    /// <c>direct</c>/<c>none</c> (case-insensitive) &rarr; <see cref="ProxyMode.Direct"/>, anything else
    /// &rarr; <see cref="ProxyMode.Explicit"/>.
    /// </summary>
    internal static ProxyMode ClassifyMode(string? proxy)
    {
        if (string.IsNullOrWhiteSpace(proxy))
        {
            return ProxyMode.System;
        }

        var trimmed = proxy.Trim();
        return trimmed.Equals(DirectKeyword, StringComparison.OrdinalIgnoreCase)
               || trimmed.Equals(NoneKeyword, StringComparison.OrdinalIgnoreCase)
            ? ProxyMode.Direct
            : ProxyMode.Explicit;
    }

    /// <summary>
    /// Normalizes an explicit proxy address to an absolute URI. A bare <c>host:port</c> is accepted and
    /// given the <c>http</c> scheme, because that is how proxies are conventionally written (and how the
    /// <c>HTTP_PROXY</c> environment variable is usually set) &mdash; requiring a scheme would reject the
    /// form most operators type.
    /// </summary>
    /// <exception cref="InvalidOperationException">The address cannot be parsed as a proxy URI.</exception>
    internal static Uri ParseAddress(string address)
    {
        var trimmed = address.Trim();
        var candidate = trimmed.Contains(SchemeSeparator, StringComparison.Ordinal)
            ? trimmed
            : DefaultScheme + trimmed;

        if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
        {
            // Echoed without any user:pass@ part: the value may carry credentials, and those are a secret.
            throw new InvalidOperationException(
                $"{ConfigKeys.Proxy.UrlPath} is not a valid proxy address: '{ControllerUrl.WithoutUserInfo(address)}'. " +
                "Use host:port, or a full URL such as http://proxy.example.com:8080. " +
                "Leave it empty to use the system proxy, or set it to 'direct' to bypass proxies entirely.");
        }

        // Credentials in the address would sit in appsettings.json in clear text and, once derived into JVM
        // flags, on the agent's command line. They have a protected home instead. Not echoed.
        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new InvalidOperationException(
                $"{ConfigKeys.Proxy.UrlPath} must not contain credentials. Set {ConfigKeys.Proxy.UsernamePath} and " +
                $"{ConfigKeys.Proxy.PasswordPath} (protected like the agent secret) instead.");
        }

        return uri;
    }

    /// <summary>Splits a semicolon/comma-separated bypass list (the <c>--proxy-bypass</c> option), dropping blanks.</summary>
    internal static string[] ParseBypassList(string? bypass) =>
        string.IsNullOrWhiteSpace(bypass)
            ? []
            : [.. bypass.Split(BypassSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];

    /// <summary>The <c>Proxy:Bypass</c> list, trimmed, blanks dropped.</summary>
    internal static string[] ParseBypassList(IEnumerable<string?>? bypass) =>
        [.. (bypass ?? []).Select(e => e?.Trim() ?? "").Where(e => e.Length > 0)];

    /// <summary>
    /// The proxy to attach to the download handler, or <c>null</c> to leave the handler's default (system)
    /// behaviour alone. <see cref="ProxyMode.Direct"/> returns an empty <see cref="WebProxy"/>, which is how
    /// .NET expresses "no proxy" &mdash; the caller must still disable proxy use for a true bypass.
    /// <paramref name="credentials"/> (from <c>Proxy:Username</c>/<c>Password</c>) authenticate to
    /// an explicit proxy; validation guarantees they are only ever configured with one.
    /// </summary>
    internal static IWebProxy? Create(string? proxy, IEnumerable<string?>? bypass, ICredentials? credentials = null)
    {
        if (ClassifyMode(proxy) != ProxyMode.Explicit)
        {
            return null; // System: inherit the handler default. Direct: the caller clears UseProxy instead.
        }

        // Not BypassProxyOnLocal: .NET's "local" also means any dotless host (http://jenkins:8080) and any host in the
        // machine's DNS domain, while the agent JVM's nonProxyHosts keeps only loopback direct. With it, the jar
        // download and the reachability probe went straight to such a controller while the agent went through the
        // proxy, so a start looked healthy up to the agent's own connection. Loopback is listed explicitly instead,
        // the same three entries the JVM gets (AgentProxyJvmOptions.LocalNonProxyHosts).
        return new WebProxy(ParseAddress(proxy!))
        {
            BypassProxyOnLocal = false,
            Credentials = credentials,
            BypassList = [.. ParseBypassList(bypass).Concat(LoopbackBypass).Select(ToBypassRegex)],
        };
    }

    /// <summary>
    /// The proxy the <c>agent.jar</c> download uses for <paramref name="proxy"/>, for deciding where a reachability
    /// probe should go: explicit &rarr; that proxy with its bypass list (no credentials: a probe is a TCP connect);
    /// system (empty) &rarr; <see cref="HttpClient.DefaultProxy"/>, which is what the download's default handler
    /// inherits; <c>direct</c> &rarr; null.
    /// </summary>
    internal static IWebProxy? ForReachability(string? proxy, IEnumerable<string?>? bypass) => ClassifyMode(proxy) switch
    {
        ProxyMode.Explicit => Create(proxy, bypass),
        ProxyMode.System => HttpClient.DefaultProxy,
        _ => null,
    };

    /// <summary>
    /// Where a TCP reachability probe for <paramref name="controller"/> should connect: the proxy
    /// <paramref name="proxy"/> routes it through, else the controller itself. A controller reached only through
    /// a proxy may refuse (or never see) a direct connection, so probing it directly would report a working
    /// configuration as unreachable forever.
    /// </summary>
    internal static (string Host, int Port, bool ViaProxy) ReachabilityTarget(Uri controller, IWebProxy? proxy)
    {
        if (proxy is null || proxy.IsBypassed(controller) || proxy.GetProxy(controller) is not { } via
            || via == controller || string.IsNullOrEmpty(via.Host))
        {
            return (controller.Host, controller.Port, false);
        }

        // A socks:// address has no default port the Uri knows; 1080 is SOCKS's own.
        return (via.Host, via.Port > 0 ? via.Port : DefaultSocksPort, true);
    }

    /// <summary>
    /// Converts a host-shaped bypass entry to the regular expression <see cref="WebProxy.BypassList"/> expects.
    /// <para>
    /// Two traps are handled here. <see cref="WebProxy.BypassList"/> holds <em>regular expressions</em>, not
    /// wildcards, and it matches them against the <strong>whole URI</strong> (<c>https://host:8443/path</c>) —
    /// not the host alone. A naive <c>^*.corp.local$</c> therefore never matches anything. The produced pattern
    /// wraps the host in the URI shape and anchors both ends, so <c>*.corp.local</c> matches
    /// <c>https://jenkins.corp.local:8443/</c> but not <c>https://evil-corp.local.example.com/</c>.
    /// </para>
    /// </summary>
    internal static string ToBypassRegex(string entry)
    {
        // Escape first, then reinstate the wildcard as "any run of non-separator characters", so a '*' is the
        // only metacharacter an operator can use and a literal '.' cannot match an arbitrary character.
        var trimmed = entry.Trim();
        var withPort = HostWithPort.Match(trimmed);
        if (!withPort.Success || DefaultPortSchemes(withPort.Groups["port"].Value) is not { } schemes)
        {
            return string.Format(CultureInfo.InvariantCulture, BypassUriPattern, HostPattern(trimmed));
        }

        // .NET matches the URI with a scheme-default port left out (https://jenkins, not https://jenkins:443), so an
        // entry naming that port must also match its host bare - for that scheme only.
        var host = HostPattern(withPort.Groups["host"].Value);
        return string.Format(CultureInfo.InvariantCulture, DefaultPortBypassUriPattern, HostPattern(trimmed), schemes,
            host);
    }

    private static string HostPattern(string host) =>
        Regex.Escape(host).Replace(Wildcard, WildcardPattern, StringComparison.Ordinal);

    private static string? DefaultPortSchemes(string port) => port switch
    {
        "80" => "http|ws",
        "443" => "https|wss",
        _ => null,
    };
}
