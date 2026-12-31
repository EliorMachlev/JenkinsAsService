// Copyright (c) 2024 All rights reserved

using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace JenkinsAsService;

/// <summary>Where the agent connects: through <c>Url</c>, straight to the TCP agent port, or by a JNLP file.</summary>
internal enum AgentEndpoint
{
    /// <summary><c>-url</c> (the default): the controller URL, WebSocket or direct TCP.</summary>
    Url,

    /// <summary><c>-direct</c> with <c>-instanceIdentity</c> (<c>Inbound:Direct</c>): always direct TCP.</summary>
    Direct,

    /// <summary><c>-jnlpUrl</c> (<c>Inbound:JnlpUrl</c>, legacy): always direct TCP.</summary>
    JnlpUrl,
}

/// <summary>
/// The rules behind the connection settings that change how <c>agent.jar</c> reaches the controller:
/// <c>Inbound:Direct</c>/<c>InstanceIdentity</c> (#115), <c>JnlpUrl</c> (#114), <c>CaCertificate</c> (#121),
/// <c>WebSocketHeaders</c> (#120) and <c>HttpUsername</c>/<c>HttpPassword</c> (#127). Stated once for the startup
/// validator, the worker and <c>update-secret</c>. Pure: no I/O, no logging.
/// <para>
/// Each cross-field rule is one remoting itself enforces (jenkinsci/remoting <c>Launcher</c>: the <c>forbids</c> and
/// <c>depends</c> of its options, and <c>-jnlpUrl</c>'s re-parse of its arguments), so a configuration that passes here
/// is not then refused by the agent, which would only show as a crash loop.
/// </para>
/// </summary>
internal static partial class AgentConnectionOptions
{
    internal const string DirectOption = "-direct";
    internal const string InstanceIdentityOption = "-instanceIdentity";
    internal const string JnlpUrlOption = "-jnlpUrl";
    internal const string CertOption = "-cert";
    internal const string CredentialsOption = "-credentials";
    internal const string WebSocketHeaderOption = "-webSocketHeader";

    /// <summary>The endpoint <paramref name="connection"/> selects.</summary>
    internal static AgentEndpoint EndpointOf(ServiceSettings connection) =>
        !string.IsNullOrWhiteSpace(connection.Inbound.Direct) ? AgentEndpoint.Direct
        : !string.IsNullOrWhiteSpace(connection.Inbound.JnlpUrl) ? AgentEndpoint.JnlpUrl
        : AgentEndpoint.Url;

    /// <summary>
    /// The method the transport logic works with: <c>Inbound:Method</c>, except that <c>-direct</c> and
    /// <c>-jnlpUrl</c> are always direct TCP (remoting refuses <c>-webSocket</c> with either), so Auto has nothing
    /// to alternate with and is <see cref="ConnectionMethod.Https"/> there.
    /// </summary>
    internal static ConnectionMethod TransportMethod(ServiceSettings connection) =>
        EndpointOf(connection) == AgentEndpoint.Url ? connection.Inbound.Method : ConnectionMethod.Https;

    /// <summary>What <c>Inbound:Direct</c> accepts, in words: the validator's message and <c>update-secret</c>'s share it.</summary>
    internal const string DirectFormat = "HOST:PORT (or [IPv6]:PORT) with a port of 1-65535";

    /// <summary>
    /// Whether <paramref name="value"/> is a usable <c>Inbound:Direct</c>: empty, or <c>HOST:PORT</c> /
    /// <c>[IPv6]:PORT</c> with both halves (remoting's <c>HostPort</c>; there is no controller to fill one in).
    /// </summary>
    internal static bool IsValidDirect(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return true;
        }

        return AgentRemotingOptions.ParseHostPort(value) is { Host.Length: > 0, Port: not null };
    }

    /// <summary>What <c>Inbound:DirectProbe</c> accepts, in words.</summary>
    internal static readonly string DirectProbeNames = AgentJobLimits.OrList(Enum.GetNames<DirectProbe>());

    /// <summary>What <c>Inbound:InstanceIdentity</c> accepts, in words: the validator's message and <c>update-secret</c>'s share it.</summary>
    internal const string InstanceIdentityFormat =
        "the controller's instance identity: the base64 RSA public key shown at /instance-identity/ (one line, no spaces)";

    /// <summary>
    /// Whether <paramref name="value"/> is a usable <c>Inbound:InstanceIdentity</c>: empty, or the base64 of an
    /// RSA public key (X.509 SubjectPublicKeyInfo), which is what remoting decodes it as. Strict base64, as remoting's
    /// decoder is: no whitespace or line breaks inside.
    /// </summary>
    internal static bool IsValidInstanceIdentity(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return true;
        }

        var text = value.Trim();
        if (!Base64Pattern().IsMatch(text))
        {
            return false;
        }

        try
        {
            var der = Convert.FromBase64String(text);
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(der, out var read);
            return read == der.Length; // nothing after the key
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            return false;
        }
    }

    /// <summary>What <c>Inbound:JnlpUrl</c> accepts, in words: the validator's message and <c>update-secret</c>'s share it.</summary>
    internal const string JnlpUrlFormat =
        "an absolute http(s) URL without credentials, e.g. https://ci.example.com:8443/computer/NAME/jenkins-agent.jnlp";

    /// <summary>Whether <paramref name="value"/> is a usable <c>Inbound:JnlpUrl</c>: empty, or an absolute
    /// <c>http(s)</c> URL with a host and no user info (credentials belong in <c>HttpUsername</c>/<c>HttpPassword</c>).</summary>
    internal static bool IsValidJnlpUrl(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return true;
        }

        return Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri)
               && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
               && !string.IsNullOrEmpty(uri.Host)
               && string.IsNullOrEmpty(uri.UserInfo);
    }

    /// <summary>What <c>HttpAuth:Username</c> accepts, in words: the validator's message and <c>update-secret</c>'s share it.</summary>
    internal const string HttpUsernameFormat = "a user name without ':' or control characters";

    /// <summary>
    /// Whether <paramref name="value"/> is a usable <c>HttpAuth:Username</c>: empty, or a name without a
    /// colon (remoting sends <c>USER:PASSWORD</c> and the server splits at the first colon) and without control
    /// characters (it travels as one line of an argument file).
    /// </summary>
    internal static bool IsValidHttpUsername(string? value) =>
        string.IsNullOrEmpty(value) || (!value.Contains(':', StringComparison.Ordinal) && !value.Any(char.IsControl));

    /// <summary>Why a resolved <c>HttpAuth:Password</c> is unusable, or null: it travels as one line of an
    /// argument file, so it must not be empty or hold line breaks or other control characters.</summary>
    internal static string? CheckHttpPassword(string password) =>
        password.Length == 0 || password.Any(char.IsControl)
            ? $"'{ConfigKeys.HttpAuth.PasswordPath}' must not be empty or contain line breaks or other control characters."
            : null;

    /// <summary>The first JDK whose default charset is UTF-8 whatever the locale (JEP 400).</summary>
    internal const int FirstJdkDefaultingToUtf8 = 18;

    /// <summary>
    /// Whether the agent JVM reads the argument files, which the service writes in UTF-8, as UTF-8: remoting's
    /// <c>@file</c> expansion uses the default charset. That is <c>Jvm:Encoding</c> when set (it becomes
    /// <c>file.encoding</c>), else UTF-8 from JDK 18 and the Windows code page before it. An undetected JDK counts
    /// as an old one.
    /// </summary>
    internal static bool ArgumentFilesReadAsUtf8(int? javaMajor, string? encoding) =>
        string.IsNullOrWhiteSpace(encoding)
            ? javaMajor >= FirstJdkDefaultingToUtf8
            : encoding.Trim().Replace("-", "", StringComparison.Ordinal).Equals("UTF8", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The <c>file.encoding</c> the agent JVM runs with and the setting it comes from: the last
    /// <c>-Dfile.encoding=</c> in <paramref name="userJvmArguments"/> (<c>Jvm:Arguments</c>, which replaces the
    /// generated one, see <see cref="AgentJvmOptions.Build"/>; the JVM keeps the last of repeated properties), else
    /// <paramref name="encoding"/> (<c>Jvm:Encoding</c>). A null value means the JDK default.
    /// </summary>
    internal static (string? Value, string Setting) EffectiveEncoding(IEnumerable<string> userJvmArguments, string? encoding)
    {
        return AgentJvmOptions.LastPropertyValue(userJvmArguments, AgentJvmOptions.FileEncodingProperty) is { } user
            ? (user, ConfigKeys.Jvm.ArgumentsPath)
            : (encoding, ConfigKeys.Jvm.EncodingPath);
    }

    /// <summary>
    /// The first of <paramref name="values"/> (setting, value) holding a non-ASCII character when the agent would not
    /// read its argument file as UTF-8 (<see cref="ArgumentFilesReadAsUtf8"/>, with the encoding from
    /// <see cref="EffectiveEncoding"/>), as a message; otherwise <see langword="null"/>. Such a character would reach
    /// the controller as different bytes.
    /// </summary>
    internal static string? ArgumentFileCharsetProblem(int? javaMajor, IEnumerable<string> userJvmArguments, string? encoding,
        IEnumerable<(string Setting, string? Value)> values)
    {
        var (effective, source) = EffectiveEncoding(userJvmArguments, encoding);
        if (ArgumentFilesReadAsUtf8(javaMajor, effective))
        {
            return null;
        }

        foreach (var (setting, value) in values)
        {
            if (value is not null && value.Any(c => c > '\u007F'))
            {
                var how = source == ConfigKeys.Jvm.ArgumentsPath
                    ? $"Make the -D{AgentJvmOptions.FileEncodingProperty} in '{source}' UTF-8"
                    : $"Set '{source}' to UTF-8";
                return $"'{setting}' holds non-ASCII characters, which this Java ({(javaMajor is { } major ? $"version {major}" : "version unknown")}) " +
                       $"reads from the agent's argument file in {(string.IsNullOrWhiteSpace(effective) ? "the Windows code page" : $"'{effective.Trim()}'")}, " +
                       $"not the UTF-8 it is written in. {how}, or use Java {FirstJdkDefaultingToUtf8} or later" +
                       $"{(source == ConfigKeys.Jvm.ArgumentsPath ? " without that override" : "")}.";
            }
        }

        return null;
    }

    /// <summary>
    /// The headers in a resolved <c>Inbound:WebSocketHeaders</c>: one <c>NAME=VALUE</c> per line, blank lines
    /// ignored. Null with <paramref name="problem"/> set when a line is not a header: NAME must be an HTTP token
    /// and VALUE must have no control characters (it becomes one line of an argument file and one header). The
    /// problem names the line number only: the values are secrets.
    /// </summary>
    internal static IReadOnlyList<KeyValuePair<string, string>>? ParseWebSocketHeaders(string text, out string? problem)
    {
        problem = null;
        var headers = new List<KeyValuePair<string, string>>();
        var lines = text.ReplaceLineEndings("\n").Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (line.Length == 0)
            {
                continue;
            }

            var separator = line.IndexOf('=', StringComparison.Ordinal);
            var name = separator < 0 ? "" : line[..separator].Trim();
            var value = separator < 0 ? "" : line[(separator + 1)..].Trim();
            if (!HeaderNamePattern().IsMatch(name) || value.Any(char.IsControl))
            {
                problem = $"'{ConfigKeys.Inbound.WebSocketHeadersPath}' line {i + 1} must be NAME=VALUE, with NAME an " +
                          "HTTP header name (letters, digits and ! # $ % & ' * + - . ^ _ ` | ~) and VALUE without control characters.";
                return null;
            }

            headers.Add(new(name, value));
        }

        if (headers.Count == 0)
        {
            problem = $"'{ConfigKeys.Inbound.WebSocketHeadersPath}' holds no NAME=VALUE line.";
            return null;
        }

        return headers;
    }

    /// <summary>
    /// The first cross-field conflict in <paramref name="connection"/>, or null when the combination is one remoting
    /// accepts. Only presence is checked for the protected settings: their values are checked once resolved.
    /// </summary>
    internal static string? Conflict(ServiceSettings connection)
    {
        static bool Set(string? value) => !string.IsNullOrWhiteSpace(value);
        var method = ConfigKeys.Inbound.MethodPath;

        if (Set(connection.Inbound.Direct) != Set(connection.Inbound.InstanceIdentity))
        {
            return $"'{ConfigKeys.Inbound.DirectPath}' and '{ConfigKeys.Inbound.InstanceIdentityPath}' go together: " +
                   "set both (a direct connection) or neither.";
        }

        if (Set(connection.Inbound.Direct) && Set(connection.Inbound.JnlpUrl))
        {
            return $"'{ConfigKeys.Inbound.DirectPath}' and '{ConfigKeys.Inbound.JnlpUrlPath}' are two ways to " +
                   "connect: set one of them.";
        }

        var endpoint = EndpointOf(connection);
        var endpointPath = endpoint == AgentEndpoint.Direct ? ConfigKeys.Inbound.DirectPath : ConfigKeys.Inbound.JnlpUrlPath;
        if (endpoint != AgentEndpoint.Url)
        {
            if (connection.Inbound.Method == ConnectionMethod.WebSocket)
            {
                return $"'{endpointPath}' connects over direct TCP and cannot be used with '{method}' = WebSocket. " +
                       "Use Auto or Https.";
            }

            if (Set(connection.Inbound.Tunnel))
            {
                return $"'{endpointPath}' cannot be used with '{ConfigKeys.Inbound.TunnelPath}': remoting refuses " +
                       "-tunnel with it. Clear the tunnel.";
            }
        }

        if (Set(connection.Inbound.WebSocketHeaders) && TransportMethod(connection) == ConnectionMethod.Https)
        {
            return $"'{ConfigKeys.Inbound.WebSocketHeadersPath}' applies to WebSocket only, and this configuration " +
                   $"never uses it ('{method}' = Https, or '{ConfigKeys.Inbound.DirectPath}' / " +
                   $"'{ConfigKeys.Inbound.JnlpUrlPath}' set). Clear the headers, or use Auto or WebSocket.";
        }

        if (Set(connection.HttpAuth.Username) != Set(connection.HttpAuth.Password))
        {
            return $"'{ConfigKeys.HttpAuth.UsernamePath}' and '{ConfigKeys.HttpAuth.PasswordPath}' go " +
                   "together: set both or neither.";
        }

        if (Set(connection.HttpAuth.Username))
        {
            if (connection.Inbound.Method == ConnectionMethod.WebSocket && endpoint == AgentEndpoint.Url)
            {
                return $"'{ConfigKeys.HttpAuth.UsernamePath}' cannot be used with '{method}' = WebSocket: remoting " +
                       "refuses -credentials with -webSocket. Use Auto (direct-TCP attempts only) or Https.";
            }

            if (endpoint == AgentEndpoint.JnlpUrl)
            {
                return $"'{ConfigKeys.HttpAuth.UsernamePath}' cannot be used with '{ConfigKeys.Inbound.JnlpUrlPath}': " +
                       "remoting refuses -credentials together with the agent secret there.";
            }
        }

        if (Set(connection.CaCertificate) && endpoint == AgentEndpoint.JnlpUrl)
        {
            return $"'{ConfigKeys.CaCertificate}' cannot be used with '{ConfigKeys.Inbound.JnlpUrlPath}': " +
                   "remoting re-reads its -cert options there in a form that cannot name a file. Use " +
                   $"'{ConfigKeys.Url}', or '{ConfigKeys.TrustStore.TypePath}'.";
        }

        return null;
    }

    /// <summary>
    /// The remoting argument file for <paramref name="headers"/>: <c>-webSocketHeader</c> and <c>NAME=VALUE</c>
    /// alternating, one token per line (args4j turns each line of an <c>@file</c> into one argument).
    /// </summary>
    internal static string WebSocketHeadersArgumentFile(IEnumerable<KeyValuePair<string, string>> headers) =>
        string.Concat(headers.Select(h => $"{WebSocketHeaderOption}\n{h.Key}={h.Value}\n"));

    /// <summary>The remoting argument file for <c>-credentials USER:PASSWORD</c>.</summary>
    internal static string CredentialsArgumentFile(string user, string password) =>
        $"{CredentialsOption}\n{user}:{password}\n";

    /// <summary>
    /// The remoting argument file for <c>-cert</c>: the one line <c>@&lt;certificate&gt;</c>, which args4j hands on
    /// as the option's value and remoting's <c>-cert</c> handler then reads as a file (see
    /// <see cref="AgentSecretFile.CertificateArgsFileName"/>).
    /// </summary>
    internal static string CertificateArgumentFile(string certificatePath) => $"@{certificatePath}\n";

    [GeneratedRegex(@"^[A-Za-z0-9+/]+={0,2}$", RegexOptions.CultureInvariant)]
    private static partial Regex Base64Pattern();

    // RFC 9110 token.
    [GeneratedRegex(@"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$", RegexOptions.CultureInvariant)]
    private static partial Regex HeaderNamePattern();
}
