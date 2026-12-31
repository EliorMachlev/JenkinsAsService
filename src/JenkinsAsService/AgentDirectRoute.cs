// Copyright (c) 2024 All rights reserved

using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace JenkinsAsService;

/// <summary>The service cannot tell which route the agent takes, so its check of <c>Inbound:Direct</c> says nothing.</summary>
internal sealed class DirectRouteUnknownException(string message) : InvalidOperationException(message);

/// <summary>
/// How the agent reaches <c>Inbound:Direct</c> (#191): straight, or by HTTP <c>CONNECT</c> through
/// <see cref="ProxyHost"/>. A plain class on purpose: <see cref="ProxyCredentials"/> must not end up in a
/// generated <c>ToString</c>.
/// </summary>
internal sealed partial class AgentDirectRoute
{
    private const int DefaultProxyPort = 80;
    private const string HostSuffix = "Host";
    private const string PortSuffix = "Port";

    /// <summary>The JDK's own bypass entries.</summary>
    private const string JdkNonProxyHosts = AgentProxyJvmOptions.LocalNonProxyHosts + "|0.0.0.0|[::0]";

    /// <summary>The properties the JVM takes an HTTP proxy from, first one first: <c>http.proxyHost</c>, then the old
    /// <c>proxyHost</c>.</summary>
    private static readonly string[] HttpProxyPrefixes = ["http.proxy", "proxy"];

    /// <summary>The variable remoting takes a proxy from when the JVM gives it none.</summary>
    private const string HttpProxyVariable = "http_proxy";

    private AgentDirectRoute(string? proxyHost, int proxyPort, string? proxyCredentials)
    {
        ProxyHost = proxyHost;
        ProxyPort = proxyPort;
        ProxyCredentials = proxyCredentials;
    }

    // No real option value: a command line cannot hold a NUL.
    private const string PassedCredentialsMark = "\0";

    /// <summary>The HTTP proxy, or null when the agent connects straight.</summary>
    public string? ProxyHost { get; }

    public int ProxyPort { get; }

    /// <summary>The <c>user:password</c> the agent sends the proxy, PLAINTEXT, or null when it sends none.</summary>
    public string? ProxyCredentials { get; }

    /// <summary>
    /// The route for <paramref name="host"/>, read from the flags the agent is launched with rather than from the
    /// <c>Proxy</c> settings, so that it is the agent's: remoting (<c>JnlpAgentEndpointResolver</c>) asks the JVM for
    /// the proxy of an <c>http://</c> address and uses an HTTP one only. A SOCKS proxy is ignored, and a bypass entry
    /// matches on every port, as the JVM's <c>nonProxyHosts</c> has none. Without
    /// one from the JVM it takes <c>http_proxy</c>, unless <c>no_proxy</c> exempts the host.
    /// </summary>
    /// <exception cref="InvalidOperationException">The proxy the agent would use has no port, or one out of range.</exception>
    /// <exception cref="DirectRouteUnknownException">The JVM uses the machine's proxy, which is not known.</exception>
    /// <param name="jvmArguments">The JVM options in order. Those in an <c>@file</c> or a Java option variable of
    /// <paramref name="environment"/> are added (<see cref="JavaLauncherOptions"/>); the last of a repeated one wins.</param>
    /// <param name="remotingArguments"><c>Remoting:Arguments</c>, which may carry <c>-proxyCredentials</c>.</param>
    /// <param name="charset">The charset agent.jar reads an <c>@file</c> argument in (<see cref="ArgumentFileCharset"/>).</param>
    /// <param name="workDirectory">Where the agent runs: an <c>@file</c> argument may be relative to it.</param>
    /// <param name="environment">The agent's environment, as <see cref="AgentCommandLine.AgentEnvironment"/> gives it.</param>
    /// <param name="passedCredentials">The pair the service passes to the agent, or null when it passes none.</param>
    /// <param name="host">The host of <c>Inbound:Direct</c>, an IPv6 address without brackets.</param>
    /// <param name="port">Its port.</param>
    /// <param name="machineProxy">The machine's proxy, used when the JVM is told to use it; null when not known.</param>
    internal static AgentDirectRoute Resolve(IEnumerable<string> jvmArguments, IReadOnlyList<string> remotingArguments,
        Encoding charset, string workDirectory, IDictionary<string, string?> environment, string? passedCredentials,
        string host, int port, IWebProxy? machineProxy)
    {
        // The pair is passed on the command line, so it wins over the variables the JVM reads before that. Only its
        // place is marked among the options: the secret itself stays out of them.
        var properties = JavaLauncherOptions.Properties(passedCredentials is null
            ? jvmArguments
            : jvmArguments.Prepend($"-D{AgentProxyJvmOptions.ProxyCredentialsName}={PassedCredentialsMark}"), environment, workDirectory);
        var fromJvm = properties.GetValueOrDefault(AgentProxyJvmOptions.ProxyCredentialsName);
        var credentials = RemotingCredentials(ExpandAtFiles(remotingArguments, workDirectory, charset))
            ?? (fromJvm == PassedCredentialsMark ? passedCredentials : fromJvm);

        // As the JDK's DefaultProxySelector: the bypass list is looked at only when a proxy host is set, never for the
        // machine's proxy. A SOCKS host rules the machine's proxy out, and remoting then ignores it.
        var bypass = properties.GetValueOrDefault(AgentProxyJvmOptions.NonProxyHostsName);
        var prefix = Array.Find(HttpProxyPrefixes, p => IsSet(properties, p + HostSuffix));
        if (prefix is not null)
        {
            // The JVM adds its own entries to the list, unless that is set to nothing.
            if (bypass is "" || !AgentProxyJvmOptions.MatchesNonProxyHosts(host, $"{bypass}|{JdkNonProxyHosts}"))
            {
                return new(properties[prefix + HostSuffix], ProxyPortOf(properties, prefix), credentials);
            }
        }
        else if (!IsSet(properties, AgentProxyJvmOptions.SocksProxyHostName)
            && bool.TryParse(properties.GetValueOrDefault(AgentProxyJvmOptions.UseSystemProxiesName), out var system) && system)
        {
            if (machineProxy is null)
            {
                throw new DirectRouteUnknownException(
                    "the agent uses the machine's proxy, which the service cannot see because its own environment sets " +
                    $"{string.Join(", ", ProxyVariables[..^1])} or {ProxyVariables[^1]}");
            }

            var target = new UriBuilder(Uri.UriSchemeHttp, host, port).Uri;
            if (!machineProxy.IsBypassed(target) && machineProxy.GetProxy(target) is { } via && via != target
                && via.Scheme == Uri.UriSchemeHttp)
            {
                return new(via.Host, via.Port, credentials);
            }
        }

        // Remoting applies the property to http_proxy too, with a matcher of its own.
        return bypass is not null && RemotingBypasses(host, bypass)
            ? Straight()
            : FromVariable(environment, host, credentials);
    }

    /// <summary>The variables .NET takes its default proxy from; only without them is that the machine's.</summary>
    private static readonly string[] ProxyVariables = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"];

    /// <summary>The proxy a JVM with <c>java.net.useSystemProxies</c> uses, or null when the service's own variables
    /// hide it: that JVM does not look at them.</summary>
    internal static IWebProxy? MachineProxy() => MachineProxy(Environment.GetEnvironmentVariable);

    internal static IWebProxy? MachineProxy(Func<string, string?> variable) =>
        Array.Exists(ProxyVariables, name =>
            !string.IsNullOrEmpty(variable(name)) || !string.IsNullOrEmpty(variable(name.ToLowerInvariant())))
            ? null
            : HttpClient.DefaultProxy;

    /// <summary>The charset agent.jar reads an <c>@file</c> argument in: its JVM's default. The parameters are those of
    /// <see cref="Resolve"/>; <paramref name="jvmArguments"/> must include what <c>Jvm:Encoding</c> adds.</summary>
    internal static Encoding ArgumentFileCharset(IEnumerable<string> jvmArguments, IDictionary<string, string?> environment,
        string workDirectory, int? javaMajor) =>
        AgentJvmOptions.DefaultCharset(JavaLauncherOptions.Properties(jvmArguments, environment, workDirectory)
            .GetValueOrDefault(AgentJvmOptions.FileEncodingProperty), javaMajor);

    // Unlike the JDK, remoting reads one '*' only, the leading one if there are two, and knows no brackets around IPv6.
    private static bool RemotingBypasses(string host, string entries) =>
        entries.Split('|', StringSplitOptions.RemoveEmptyEntries).Any(entry =>
            entry.StartsWith('*') ? host.EndsWith(entry[1..], StringComparison.OrdinalIgnoreCase)
            : entry.EndsWith('*') ? host.StartsWith(entry[..^1], StringComparison.OrdinalIgnoreCase)
            : host.Equals(entry, StringComparison.OrdinalIgnoreCase));

    // Only a full URL, as java.net.URL needs; its user info is not used.
    private static AgentDirectRoute FromVariable(IDictionary<string, string?> environment, string host, string? credentials)
    {
        if (!Uri.TryCreate(environment.TryGetValue(HttpProxyVariable, out var value) ? value : null, UriKind.Absolute, out var proxy)
            || (proxy.Scheme != Uri.UriSchemeHttp && proxy.Scheme != Uri.UriSchemeHttps)
            || RemotingNoProxy.Exempts(NoProxyOf(environment), host))
        {
            return Straight();
        }

        // Remoting takes no default port: the agent fails with "port out of range:-1". Uri would say 80.
        return WrittenPort().IsMatch(proxy.OriginalString)
            ? new(proxy.IdnHost, proxy.Port, credentials)
            : throw new InvalidOperationException(
                $"the agent cannot use the proxy '{proxy.IdnHost}' of the {HttpProxyVariable} variable, which has no port; " +
                "write it as http://HOST:PORT");
    }

    [GeneratedRegex(@"^[^:]+://[^/?#]*:[0-9]+(?:[/?#]|\s*$)", RegexOptions.CultureInvariant)]
    private static partial Regex WrittenPort();

    private static bool IsSet(Dictionary<string, string> properties, string name) =>
        properties.GetValueOrDefault(name) is { Length: > 0 };

    private static string? NoProxyOf(IDictionary<string, string?> environment) =>
        environment.TryGetValue(AgentProxyJvmOptions.NoProxyVariableLower, out var lower) && lower is not null
            ? lower
            : environment.TryGetValue(AgentProxyJvmOptions.NoProxyVariable, out var upper) ? upper : null;

    private static AgentDirectRoute Straight() => new(null, 0, null);

    // The port that goes with the host, else the other property's, else 80: the JDK's order.
    private static int ProxyPortOf(Dictionary<string, string> properties, string prefix)
    {
        var port = HttpProxyPrefixes.OrderBy(p => p != prefix)
            .Select(p => DecodeInteger(properties.GetValueOrDefault(p + PortSuffix)))
            .FirstOrDefault(p => p != 0, DefaultProxyPort);
        return port is > 0 and <= IPEndPoint.MaxPort
            ? port
            : throw new InvalidOperationException($"the agent's Java cannot use the proxy port {port}, which is out of range");
    }

    // Java's Integer.decode, which reads the port properties: a sign, then 0x, # or 0 for another base. 0 if no number.
    private static int DecodeInteger(string? text)
    {
        var digits = text ?? "";
        var negative = digits.StartsWith('-');
        digits = negative || digits.StartsWith('+') ? digits[1..] : digits;
        (var radix, digits) = digits switch
        {
            ['0', 'x' or 'X', ..] => (16, digits[2..]),
            ['#', ..] => (16, digits[1..]),
            ['0', _, ..] => (8, digits[1..]),
            _ => (10, digits),
        };

        var limit = negative ? -(long)int.MinValue : int.MaxValue;
        long value = 0;
        foreach (var c in digits)
        {
            var digit = DigitOf(c);
            value = (value * radix) + digit;
            if (digit < 0 || digit >= radix || value > limit)
            {
                return 0;
            }
        }

        return (int)(negative ? -value : value);
    }

    // Java's Character.digit: the decimal digits of any script, and Latin letters, also full-width ones. -1 if neither.
    private static int DigitOf(char c)
    {
        const int fullWidthOffset = 'Ａ' - 'A';
        var letter = char.ToLowerInvariant(c is >= 'Ａ' and <= 'ｚ' ? (char)(c - fullWidthOffset) : c);
        return letter is >= 'a' and <= 'z' ? letter - 'a' + 10 : CharUnicodeInfo.GetDecimalDigitValue(c);
    }

    /// <summary>
    /// The <c>-proxyCredentials</c> the agent uses, PLAINTEXT, when it comes from an <c>@file</c> in
    /// <paramref name="remotingArguments"/>; null when there is none, or when the arguments themselves show it.
    /// </summary>
    internal static string? CredentialsInAtFile(IReadOnlyList<string> remotingArguments, string workDirectory, Encoding charset)
    {
        var used = RemotingCredentials(ExpandAtFiles(remotingArguments, workDirectory, charset));
        return used == RemotingCredentials([.. remotingArguments]) ? null : used;
    }

    /// <summary>
    /// The arguments as agent.jar's parser (args4j) sees them: one that starts with <c>@</c> stands for the lines of
    /// that file. One that cannot be read is left out; agent.jar refuses to start with it and names it.
    /// </summary>
    private static List<string> ExpandAtFiles(IReadOnlyList<string> arguments, string workDirectory, Encoding charset)
    {
        var expanded = new List<string>();
        foreach (var argument in arguments)
        {
            if (!argument.StartsWith('@'))
            {
                expanded.Add(argument);
                continue;
            }

            try
            {
                expanded.AddRange(File.ReadAllLines(Path.Combine(workDirectory, argument[1..]), charset));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException
                or NotSupportedException)
            {
                // Left out.
            }
        }

        return expanded;
    }

    /// <summary>The value of the last <c>-proxyCredentials</c> in <paramref name="arguments"/>, the one agent.jar
    /// uses, or null.</summary>
    private static string? RemotingCredentials(List<string> arguments)
    {
        const string joined = AgentProxyJvmOptions.ProxyCredentialsAgentOption + "=";
        string? credentials = null;
        for (var i = 0; i < arguments.Count; i++)
        {
            if (arguments[i].StartsWith(joined, StringComparison.Ordinal))
            {
                credentials = arguments[i][joined.Length..];
            }
            else if (arguments[i] == AgentProxyJvmOptions.ProxyCredentialsAgentOption && i + 1 < arguments.Count)
            {
                credentials = arguments[++i];
            }
        }

        return credentials;
    }
}
