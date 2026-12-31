// Copyright (c) 2024 All rights reserved

using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace JenkinsAsService;

/// <summary>
/// Gives the agent a proxy port where it would fail on the one it has: 80 for http and 443 for https. Java throws on a
/// port that is negative or above 65535, and remoting takes no default for an <c>http_proxy</c> without one. What the agent is launched with is
/// changed, not only what the service checks, so that both use the same proxy.
/// </summary>
internal static partial class AgentProxyPorts
{
    /// <summary>The variable remoting takes a proxy from when the JVM gives it none.</summary>
    internal const string HttpProxyVariable = "http_proxy";
    private const int Http = 80;
    private const int Https = 443;

    private static readonly Dictionary<string, int> Defaults = new(StringComparer.Ordinal)
    {
        [AgentProxyJvmOptions.HttpProxyPortName] = Http,
        [AgentProxyJvmOptions.HttpsProxyPortName] = Https,
        ["proxyPort"] = Http, // the old name, which the JVM still reads
    };

    /// <summary><c>Jvm:Arguments</c> with every proxy port out of range replaced; <paramref name="replaced"/> gets the
    /// property, its value and the port used instead.</summary>
    internal static List<string> Complete(IEnumerable<string> jvmArguments, Action<string, string, int> replaced)
    {
        var arguments = new List<string>();
        foreach (var argument in jvmArguments)
        {
            var value = argument[(argument.IndexOf('=', StringComparison.Ordinal) + 1)..];
            if (AgentProxyJvmOptions.PropertyName(argument) is { } name && Defaults.TryGetValue(name, out var port)
                && AgentDirectRoute.DecodeInteger(value) is < 0 or > IPEndPoint.MaxPort)
            {
                replaced(name, value, port);
                arguments.Add($"{AgentJvmOptions.SystemPropertyPrefix}{name}={port.ToString(CultureInfo.InvariantCulture)}");
            }
            else
            {
                arguments.Add(argument);
            }
        }

        return arguments;
    }

    /// <summary>Writes the port into the agent's <c>http_proxy</c> when it has none, or one that is not from 1 to 65535;
    /// <paramref name="replaced"/> gets the latter and the port used instead. One that Java reads but .NET does not
    /// (<c>+3128</c>, or the digits of another script) is written in plain digits.</summary>
    internal static void Complete(IDictionary<string, string?> environment, Action<string, int> replaced)
    {
        if (environment.TryGetValue(HttpProxyVariable, out var value) && value?.Trim() is { } proxy
            && ProxyUrl().Match(proxy) is { Success: true } match)
        {
            var written = match.Groups["port"].Value;
            if (!TryReadPort(written, out var port))
            {
                port = DefaultOf(match.Groups["scheme"].Value);
                if (written.Length > 0)
                {
                    replaced(written, port);
                }
            }

            environment[HttpProxyVariable] = string.Create(CultureInfo.InvariantCulture,
                $"{match.Groups["address"].Value}:{port}{match.Groups["rest"].Value}");
        }
    }

    // False when it is missing, negative, 0 or above the limit, however many digits it has.
    private static bool TryReadPort(string written, out int port)
    {
        port = 0;
        return !written.StartsWith('-')
            && int.TryParse(string.Concat(written.TrimStart('+').Select(CharUnicodeInfo.GetDecimalDigitValue)),
                NumberStyles.None, CultureInfo.InvariantCulture, out port)
            && port is > 0 and <= IPEndPoint.MaxPort;
    }

    private static int DefaultOf(string scheme) =>
        scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ? Https : Http;

    // The port is apart from the host, so that a port Java cannot read leaves the value alone.
    [GeneratedRegex(
        @"^(?<address>(?<scheme>https?)://([^/?#@]*@)?(\[[^\]/?#@]*\]|[^:/?#@\[\]]+))(:(?<port>[+-]?\d+)?)?(?<rest>[/?#].*)?$",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture)]
    private static partial Regex ProxyUrl();
}
