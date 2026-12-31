// Copyright (c) 2024 All rights reserved

using System.Globalization;

namespace JenkinsAsService;

/// <summary>One <c>-D</c> system property the service derives for the agent JVM.</summary>
internal readonly record struct JvmSystemProperty(string Name, string Value)
{
    internal string ToArgument() => $"-D{Name}={Value}";
}

/// <summary>
/// Properties derived from one setting, together with every property name that setting <em>owns</em>. A group
/// is added or dropped as a whole: an operator who already sets any owned name in <c>Jvm:Arguments</c> is
/// configuring that concern by hand, and mixing their half with ours (their trust store file with our
/// <c>Windows-ROOT</c> type, their <c>https.proxyHost</c> with our <c>http.proxyHost</c>) would produce a
/// combination neither side asked for.
/// </summary>
internal sealed record JvmPropertyGroup(string Setting, IReadOnlyList<JvmSystemProperty> Properties, IReadOnlySet<string> OwnedNames);

/// <summary>What the service adds to the agent's JVM command line, and what it has to say about it.</summary>
/// <param name="Arguments">The derived <c>-D</c> flags, in order, to place before <c>-jar</c>.</param>
/// <param name="PassProxyCredentials">
/// True when the proxy credentials are to be handed to the agent (through an ACL-restricted java argument
/// file, never on the command line). Only with <c>Proxy:PassCredentials</c> opted in.
/// </param>
/// <param name="Warnings">Conflicts and settings that could not be expressed for the JVM. Never contain a secret.</param>
/// <param name="NoProxyHost">
/// The controller host, as written in <c>Url</c>, to add to the agent's <c>NO_PROXY</c> (#119), or null.
/// Set when the derived http proxy flags reach the agent and the JVM would bypass the proxy for the controller:
/// remoting's WebSocket transport proxies an <c>http://</c> controller from <c>http.proxyHost</c> unless <c>NO_PROXY</c>
/// exempts the host as well as <c>http.nonProxyHosts</c>, so without it a bypassed controller is proxied anyway.
/// </param>
/// <param name="MachineStoreReachesAgent">The flags set <c>Windows-ROOT-LOCALMACHINE</c> as the agent's trust store:
/// <c>Jvm:Arguments</c> did not set the trust-store properties itself. Only then can a trust failure be the machine
/// store's (<see cref="TrustStoreFallback"/>).</param>
/// <param name="TrustStoreFile">The trust-store file the flags name, or null: another type, or <c>Jvm:Arguments</c> sets
/// the trust-store properties itself.</param>
/// <param name="PassTrustStorePassword">True when <c>TrustStore:Password</c> is to be handed to the JVM, in an
/// ACL-restricted java argument file.</param>
internal sealed record AgentJvmPlan(IReadOnlyList<string> Arguments, bool PassProxyCredentials, IReadOnlyList<string> Warnings,
    string? NoProxyHost = null, bool MachineStoreReachesAgent = false,
    string? TrustStoreFile = null, bool PassTrustStorePassword = false);

/// <summary>
/// Turns the native agent settings (<c>TrustStore:Type</c>, <c>Proxy:ForAgent</c> with
/// <c>Proxy:Url</c> / <c>Bypass</c> / <c>Username</c>) into JVM flags emitted before
/// <c>-jar</c>. Pure: no I/O, no logging, no secrets in its output, so every rule is unit-testable.
/// <para>
/// <c>Jvm:Arguments</c> stays the escape hatch and <strong>always wins</strong>: a derived group whose
/// property the operator already sets there is not added, and a warning says so.
/// </para>
/// </summary>
internal static class AgentProxyJvmOptions
{
    internal const string TrustStoreTypeName = "javax.net.ssl.trustStoreType";
    internal const string TrustStoreName = "javax.net.ssl.trustStore";
    internal const string TrustStoreCredentialName = "javax.net.ssl.trustStorePassword";

    /// <summary>
    /// <c>NONE</c> tells JSSE there is no trust store <em>file</em>. Without it JSSE would still look for
    /// <c>jssecacerts</c>/<c>cacerts</c> and try to load that file as a <c>Windows-ROOT</c> store.
    /// </summary>
    internal const string NoTrustStoreFile = "NONE";

    internal const string UseSystemProxiesName = "java.net.useSystemProxies";
    internal const string HttpProxyHostName = "http.proxyHost";
    internal const string HttpProxyPortName = "http.proxyPort";
    internal const string HttpsProxyHostName = "https.proxyHost";
    internal const string HttpsProxyPortName = "https.proxyPort";
    internal const string NonProxyHostsName = "http.nonProxyHosts";
    internal const string SocksProxyHostName = "socksProxyHost";
    internal const string SocksProxyPortName = "socksProxyPort";
    internal const string SocksNonProxyHostsName = "socksNonProxyHosts";
    internal const string SocksProxyVersionName = "socksProxyVersion";

    /// <summary>
    /// The system property remoting's <c>Launcher</c> reads as the default of <c>-proxyCredentials</c>
    /// (<c>public String proxyCredentials = System.getProperty("proxyCredentials")</c>). Setting it is what lets
    /// the credentials travel in a java argument file instead of on the agent's command line.
    /// </summary>
    internal const string ProxyCredentialsName = "proxyCredentials";

    /// <summary>The agent option the same credentials can be given with; an operator's own one wins.</summary>
    internal const string ProxyCredentialsAgentOption = "-proxyCredentials";

    /// <summary>
    /// The JDK's own <c>http.nonProxyHosts</c> default. Setting the property replaces it, so it is appended to keep
    /// loopback direct, matching the jar download's bypass list (<see cref="ProxyResolver.LoopbackBypass"/>).
    /// </summary>
    internal const string LocalNonProxyHosts = "localhost|127.*|[::1]";

    private const int DefaultHttpProxyPort = 80;
    private const int DefaultSocksProxyPort = 1080;
    private const char NonProxySeparator = '|';

    /// <summary>Remoting's <c>NO_PROXY</c> separator; it falls back to <see cref="NonProxySeparator"/> only for a
    /// value with no comma.</summary>
    private const char NoProxySeparator = ',';
    private const char Wildcard = '*';

    private static readonly HashSet<string> TrustStoreOwned = new(StringComparer.Ordinal)
    {
        TrustStoreName, TrustStoreTypeName, "javax.net.ssl.trustStoreProvider", TrustStoreCredentialName,
    };

    private static readonly HashSet<string> ProxyOwned = new(StringComparer.Ordinal)
    {
        UseSystemProxiesName, HttpProxyHostName, HttpProxyPortName, HttpsProxyHostName, HttpsProxyPortName,
        NonProxyHostsName, SocksProxyHostName, SocksProxyPortName, SocksNonProxyHostsName, SocksProxyVersionName,
    };

    private static readonly HashSet<string> SocksSchemes = new(StringComparer.OrdinalIgnoreCase)
    {
        "socks", "socks4", "socks4a", "socks5",
    };

    /// <summary>
    /// The schemes that name a SOCKS4 proxy. The JDK speaks SOCKS5 unless <c>socksProxyVersion</c> says 4, and a
    /// SOCKS4-only proxy refuses a SOCKS5 handshake. (The JDK has no 4a; it resolves the host itself, which a 4a
    /// proxy also accepts.)
    /// </summary>
    private static readonly HashSet<string> Socks4Schemes = new(StringComparer.OrdinalIgnoreCase)
    {
        "socks4", "socks4a",
    };

    /// <summary>What kind of explicit proxy <c>Proxy:Url</c> names, as far as the JVM is concerned.</summary>
    internal enum ExplicitProxyKind
    {
        /// <summary>A plain HTTP proxy: <c>http(s).proxyHost</c>. The only kind remoting authenticates to.</summary>
        Http,

        /// <summary>A SOCKS proxy: <c>socksProxyHost</c>.</summary>
        Socks,

        /// <summary>Anything else (e.g. <c>https://</c>, a TLS connection to the proxy): the JDK has no flag for it.</summary>
        Unsupported,
    }

    // ─── Whole plan ────────────────────────────────────────────────────────────

    /// <summary>
    /// The flags for <paramref name="settings"/>. <paramref name="hasProxyCredentials"/> says whether a proxy user
    /// name and a resolved password exist; the values themselves never enter this class. <paramref name="java"/> is
    /// the agent's Java version (null when undetected), which resolves <c>Windows-ROOT-Auto</c>;
    /// <paramref name="trustStoreFellBack"/> says it has fallen back to the account's store (<see cref="TrustStoreFallback"/>).
    /// <paramref name="hasTrustStorePassword"/> says whether <c>TrustStore:Password</c> resolved to a value.
    /// </summary>
    internal static AgentJvmPlan Build(ServiceSettings settings, bool hasProxyCredentials, string? dataDirectory = null,
        JavaVersion? java = null, bool trustStoreFellBack = false, bool hasTrustStorePassword = false)
    {
        var warnings = new List<string>();
        var groups = new List<JvmPropertyGroup>();
        var userNames = UserPropertyNames(AgentArgumentParser.Parse(settings.Jvm.Arguments));

        var trustGroup = TrustStore(settings.EffectiveTrustStore, dataDirectory, java, trustStoreFellBack);
        if (trustGroup is not null)
        {
            groups.Add(trustGroup);
        }

        // Unset next to a CA certificate reads as Off (TrustStoreSettings.For): the default, but a hand-edited file may
        // not mean it, so it is said once per launch.
        if (string.IsNullOrWhiteSpace(settings.TrustStore.Type) && !string.IsNullOrWhiteSpace(settings.CaCertificate))
        {
            warnings.Add(
                $"{ConfigKeys.TrustStore.TypePath} is not set and {ConfigKeys.CaCertificate} is, so the agent's trust "
                + $"store is {SettingValues.Off} (the JVM's cacerts and the CA certificate), not the Windows store. Set "
                + $"{ConfigKeys.TrustStore.TypePath} to {SettingValues.Off} to keep this without the warning, or clear "
                + $"{ConfigKeys.CaCertificate} and import the CA into Windows.");
        }

        if (settings.EffectiveTrustStore.IsMachineStore && java is { } version
            && !TrustStoreSettings.OpensMachineStore(version))
        {
            // Not refused: an elevated account (LocalSystem, an administrator) opens it on 17.0.5 and later.
            warnings.Add(
                $"{ConfigKeys.TrustStore.TypePath} {settings.EffectiveTrustStore.EffectiveType}: Java {version} opens the "
                + "machine store only in an elevated process; under a service account that is not an administrator the "
                + "agent's TLS connection fails. Use Java 17.0.17, 21.0.9 or 24 or later, or "
                + $"{TrustStoreSettings.Auto} (the default).");
        }

        JvmPropertyGroup? proxyGroup = null;
        var proxyKind = (ExplicitProxyKind?)null;
        if (settings.Proxy.ForAgent)
        {
            proxyGroup = Proxy(settings.Proxy.Url, settings.Proxy.Bypass, warnings, out proxyKind);
            if (proxyGroup is not null)
            {
                groups.Add(proxyGroup);
            }
        }

        var arguments = new List<string>();
        var proxyGroupDropped = false;
        var trustGroupDropped = false;
        foreach (var group in groups)
        {
            var conflicts = Conflicts(group.OwnedNames, userNames);
            if (conflicts.Count > 0)
            {
                warnings.Add(
                    $"{group.Setting}: {ConfigKeys.Jvm.ArgumentsPath} already sets "
                    + string.Join(", ", conflicts.Select(n => "-D" + n))
                    + $"; the flags {group.Setting} derives are not added ({ConfigKeys.Jvm.ArgumentsPath} wins).");
                proxyGroupDropped |= ReferenceEquals(group, proxyGroup);
                trustGroupDropped |= ReferenceEquals(group, trustGroup);
                continue;
            }

            arguments.AddRange(group.Properties.Select(p => p.ToArgument()));
        }

        // The http proxy flags reach the agent, and whether the JVM then goes to the controller directly: both
        // the credentials and NO_PROXY depend on them.
        var httpProxyFlagsReachAgent = proxyKind == ExplicitProxyKind.Http && !proxyGroupDropped;
        var controllerBypassed = ControllerBypassesProxy(settings.Url, settings.Proxy.Bypass);

        var passCredentials = hasProxyCredentials
            && settings.Proxy.ForAgent
            && CredentialsReachAgent(settings, proxyKind, httpProxyFlagsReachAgent, proxyGroupDropped, controllerBypassed,
                userNames, warnings);

        var noProxyHost = httpProxyFlagsReachAgent && controllerBypassed ? HostAsWritten(settings.Url) : null;

        var trustStoreReachesAgent = trustGroup is not null && !trustGroupDropped;
        var machineStoreReachesAgent = trustStoreReachesAgent
            && settings.EffectiveTrustStore.JvmType(java, trustStoreFellBack) == TrustStoreSettings.MachineRoot;
        var trustStoreFile = trustStoreReachesAgent && settings.EffectiveTrustStore.IsFile
            ? trustGroup!.Properties.Single(p => p.Name == TrustStoreName).Value
            : null;
        if (trustStoreFile is not null && !hasTrustStorePassword
            && settings.EffectiveTrustStore.EffectiveType == TrustStoreSettings.Pkcs12)
        {
            // Not refused: a PKCS12 file can be written without a password. The setting is written out, not taken from
            // ConfigKeys: CodeQL reads a constant named PasswordPath as a password, and this text is logged.
            warnings.Add(
                $"{ConfigKeys.TrustStore.TypePath} {TrustStoreSettings.Pkcs12} has no TrustStore:Password. "
                + "Java reads a password-protected PKCS12 file without its password as holding no certificates, and the "
                + "agent's TLS connections then fail. Set TrustStore:Password unless the file has no password.");
        }

        return new AgentJvmPlan(arguments, passCredentials, warnings, noProxyHost, machineStoreReachesAgent,
            trustStoreFile, trustStoreReachesAgent && hasTrustStorePassword);
    }

    // ─── NO_PROXY (#119) ───────────────────────────────────────────────────────

    /// <summary>The agent environment variable remoting's <c>NoProxyEvaluator</c> reads (after <c>no_proxy</c>;
    /// Windows environment names are case-insensitive, so the two are one variable there).</summary>
    internal const string NoProxyVariable = "NO_PROXY";

    /// <summary>The spelling of <see cref="NoProxyVariable"/> remoting reads first.</summary>
    internal const string NoProxyVariableLower = "no_proxy";

    /// <summary>
    /// The host of <paramref name="url"/> as it is written, without IPv6 brackets: remoting compares <c>NO_PROXY</c>
    /// entries with <c>String.endsWith</c> against <c>java.net.URL.getHost()</c>, which keeps the URL's text, while
    /// <see cref="Uri.Host"/> lower-cases a name and expands a short IPv4 form (<c>127.1</c> becomes
    /// <c>127.0.0.1</c>, which remoting's strict IP check does not recognise as the same host). Null when the URL
    /// has no host.
    /// </summary>
    internal static string? HostAsWritten(string? url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
        {
            return null;
        }

        // A full IPv6 literal is compared by address, not text, so the normalized form serves.
        if (uri.HostNameType == UriHostNameType.IPv6)
        {
            return uri.Host.Trim('[', ']');
        }

        // The host as written: the authority without user info and port (ControllerUrl's own slicing, so the
        // scheme is never searched). An IPv4 host is kept as written whatever Uri made of it; a name Uri normalized
        // beyond case (an IDN, say) falls back to Uri.Host.
        var authority = ControllerUrl.Authority(uri.OriginalString.Trim(), out _);
        var written = authority[(authority.LastIndexOf('@') + 1)..];
        var colon = written.IndexOf(':', StringComparison.Ordinal);
        written = colon >= 0 ? written[..colon] : written;
        return uri.HostNameType == UriHostNameType.IPv4 && written.Length > 0
               || written.Equals(uri.Host, StringComparison.OrdinalIgnoreCase)
            ? written
            : uri.Host;
    }

    /// <summary>
    /// <paramref name="existing"/> (an inherited <c>NO_PROXY</c>, if the environment kept one) with
    /// <paramref name="host"/> added in remoting's syntax: entries split on <c>,</c>, else on <c>|</c>, so the
    /// separator the value already uses is kept. Unchanged when it already names the host.
    /// </summary>
    internal static string MergeNoProxy(string? existing, string host)
    {
        if (string.IsNullOrWhiteSpace(existing))
        {
            return host;
        }

        var value = existing.Trim();
        var separator = !value.Contains(NoProxySeparator, StringComparison.Ordinal) && value.Contains(NonProxySeparator, StringComparison.Ordinal)
            ? NonProxySeparator
            : NoProxySeparator;
        return value.Split(separator, StringSplitOptions.TrimEntries).Contains(host, StringComparer.Ordinal)
            ? value
            : value + separator + host;
    }

    /// <summary>
    /// Whether the proxy credentials can go to the agent. Opt-in (<c>Proxy:PassCredentials</c>), because once
    /// in the agent JVM they are a system property any code there can read, the controller shows it on the
    /// node's System Information page, and remoting installs a process-wide <c>java.net.Authenticator</c> that is
    /// not scoped to the proxy - it answers every HTTP authentication challenge with them. Even when opted in they
    /// are withheld - with a warning - wherever passing them would do nothing or send them somewhere other than
    /// <c>Proxy:Url</c>, including a controller the agent reaches without the proxy.
    /// </summary>
    private static bool CredentialsReachAgent(ServiceSettings settings, ExplicitProxyKind? kind,
        bool httpProxyFlagsReachAgent, bool proxyGroupDropped, bool controllerBypassed,
        HashSet<string> userNames, List<string> warnings)
    {
        const string setting = ConfigKeys.Proxy.UsernamePath;
        const string optIn = ConfigKeys.Proxy.PassCredentialsPath;

        if (!settings.Proxy.PassCredentials)
        {
            if (httpProxyFlagsReachAgent)
            {
                warnings.Add($"{setting}: not passed to the agent because {optIn} is off; the agent reaches the proxy "
                             + $"without credentials (the jar download still uses them). Turn {optIn} on to pass them, "
                             + "accepting that they become a system property of the agent JVM.");
            }

            return false;
        }

        if (kind != ExplicitProxyKind.Http)
        {
            // Remoting sends credentials only as an HTTP Proxy-Authorization header. Validation already insists
            // on an explicit proxy, so this is the SOCKS / unsupported-scheme case.
            warnings.Add($"{setting}: proxy credentials are passed to the agent only for an http:// proxy; "
                         + "the agent connects without them (the jar download still uses them).");
            return false;
        }

        if (proxyGroupDropped)
        {
            // The operator routes the agent through a proxy of their own choosing; credentials meant for
            // Proxy:Url must not be presented to it.
            warnings.Add($"{setting}: not passed to the agent, because {ConfigKeys.Jvm.ArgumentsPath} "
                         + $"sets its own proxy flags and the credentials belong to {ConfigKeys.Proxy.UrlPath}.");
            return false;
        }

        var ownCredentials = userNames.Contains(ProxyCredentialsName)
            || AgentArgumentParser.Parse(settings.Remoting.Arguments)
                .Any(a => a.Equals(ProxyCredentialsAgentOption, StringComparison.Ordinal)
                          || a.StartsWith(ProxyCredentialsAgentOption + "=", StringComparison.Ordinal));
        if (ownCredentials)
        {
            warnings.Add($"{setting}: not passed to the agent, because {ConfigKeys.Jvm.ArgumentsPath} "
                         + $"or {ConfigKeys.Remoting.ArgumentsPath} already supplies proxy credentials (yours win).");
            return false;
        }

        if (controllerBypassed)
        {
            // The agent connects to the controller directly, and remoting's authenticator is not scoped to the
            // proxy: the credentials would go to the controller (or whatever challenges it) instead.
            warnings.Add($"{setting}: not passed to the agent, because the controller host is loopback or matched by "
                         + $"{ConfigKeys.Proxy.BypassPath}, so the agent does not use the "
                         + "proxy and the credentials would be offered to the controller instead.");
            return false;
        }

        return true;
    }

    /// <summary>
    /// True when the agent JVM would reach <paramref name="controllerUrl"/>'s host without the proxy: a loopback
    /// host (the JDK's default <c>localhost|127.*|[::1]</c>) or one matched by a <c>Proxy:Bypass</c> entry the JVM
    /// honours, with the JVM's matching rules (case-insensitive; <c>*</c> only at the start and/or end, or alone). An entry
    /// the JVM cannot express is not in its <c>nonProxyHosts</c>, so the agent proxies that host. A URL that does
    /// not parse counts as bypassed: withholding is the safe answer, and validation has already refused it.
    /// </summary>
    internal static bool ControllerBypassesProxy(string? controllerUrl, IEnumerable<string?>? bypass)
    {
        if (!Uri.TryCreate(controllerUrl, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
        {
            return true;
        }

        var host = uri.Host;
        if (uri.IsLoopback || MatchesNonProxyEntry(host, "localhost") || MatchesNonProxyEntry(host, "127.*"))
        {
            return true;
        }

        return ProxyResolver.ParseBypassList(bypass).Select(JvmEntry).Where(IsExpressibleInJvm)
            .Any(entry => MatchesNonProxyEntry(host, entry));
    }

    /// <summary>Whether the JVM's <c>nonProxyHosts</c> value <paramref name="entries"/> sends
    /// <paramref name="host"/> (an IPv6 address without brackets) past the proxy.</summary>
    internal static bool MatchesNonProxyHosts(string host, string entries)
    {
        var written = host.Contains(':', StringComparison.Ordinal) ? $"[{host}]" : host;
        return entries.Split(NonProxySeparator, StringSplitOptions.RemoveEmptyEntries)
            .Any(entry => MatchesNonProxyEntry(written, entry));
    }

    private static bool MatchesNonProxyEntry(string host, string entry)
    {
        var leading = entry.StartsWith(Wildcard);
        var trailing = entry.Length > 1 && entry.EndsWith(Wildcard);
        var core = entry[(leading ? 1 : 0)..(trailing ? entry.Length - 1 : entry.Length)];
        return (leading, trailing) switch
        {
            (true, true) => host.Contains(core, StringComparison.OrdinalIgnoreCase),
            (true, false) => host.EndsWith(core, StringComparison.OrdinalIgnoreCase),
            (false, true) => host.StartsWith(core, StringComparison.OrdinalIgnoreCase),
            _ => host.Equals(core, StringComparison.OrdinalIgnoreCase),
        };
    }

    // ─── Trust store (#129) ────────────────────────────────────────────────────

    /// <summary>
    /// The trust-store flags for <paramref name="trustStore"/> (#189), <see langword="null"/> for <c>Off</c> (the
    /// JDK's <c>cacerts</c>). A Windows or PKCS11 type has no file (<see cref="NoTrustStoreFile"/>); a file type
    /// names its file, a relative path under <paramref name="dataDirectory"/>. <c>Windows-ROOT-Auto</c> is resolved
    /// for <paramref name="java"/> and <paramref name="fellBack"/> (<see cref="TrustStoreSettings.JvmType"/>).
    /// </summary>
    internal static JvmPropertyGroup? TrustStore(TrustStoreSettings trustStore, string? dataDirectory = null,
        JavaVersion? java = null, bool fellBack = false)
    {
        if (trustStore.JvmType(java, fellBack) is not { } type)
        {
            return null;
        }

        var file = trustStore.IsFile
            ? Path.GetFullPath(trustStore.Path.Trim(), dataDirectory ?? Environment.CurrentDirectory)
            : NoTrustStoreFile;
        return new(ConfigKeys.TrustStore.TypePath, [new(TrustStoreTypeName, type), new(TrustStoreName, file)],
            TrustStoreOwned);
    }

    // ─── Proxy (#128) ──────────────────────────────────────────────────────────

    /// <summary>
    /// The proxy group for <paramref name="proxy"/>: system &rarr; <c>java.net.useSystemProxies=true</c>;
    /// direct &rarr; nothing (<c>null</c>: the JVM default is a direct connection); explicit &rarr; host/port flags
    /// plus the translated bypass list. <paramref name="kind"/> is the explicit proxy's kind, else null.
    /// </summary>
    /// <exception cref="InvalidOperationException">An explicit address that does not parse.</exception>
    internal static JvmPropertyGroup? Proxy(string? proxy, IEnumerable<string?>? bypass, List<string> warnings, out ExplicitProxyKind? kind)
    {
        const string setting = ConfigKeys.Proxy.ForAgentPath;
        kind = null;

        switch (ProxyResolver.ClassifyMode(proxy))
        {
            case ProxyMode.Direct:
                return null;
            case ProxyMode.System:
                return new JvmPropertyGroup(setting, [new(UseSystemProxiesName, "true")], ProxyOwned);
        }

        var uri = ProxyResolver.ParseAddress(proxy!);
        kind = KindOf(uri);
        var host = uri.Host;
        var entries = ProxyResolver.ParseBypassList(bypass);

        switch (kind)
        {
            case ExplicitProxyKind.Http:
            {
                var port = Port(uri, DefaultHttpProxyPort);
                var properties = new List<JvmSystemProperty>
                {
                    new(HttpProxyHostName, host), new(HttpProxyPortName, port),
                    new(HttpsProxyHostName, host), new(HttpsProxyPortName, port),
                };
                if (NonProxyHosts(entries, warnings) is { } nonProxy)
                {
                    properties.Add(new(NonProxyHostsName, nonProxy));
                }

                return new JvmPropertyGroup(setting, properties, ProxyOwned);
            }

            case ExplicitProxyKind.Socks:
            {
                var properties = new List<JvmSystemProperty>
                {
                    new(SocksProxyHostName, host), new(SocksProxyPortName, Port(uri, DefaultSocksProxyPort)),
                    new(SocksProxyVersionName, Socks4Schemes.Contains(uri.Scheme) ? "4" : "5"),
                };
                if (NonProxyHosts(entries, warnings) is { } nonProxy)
                {
                    properties.Add(new(SocksNonProxyHostsName, nonProxy));
                }

                return new JvmPropertyGroup(setting, properties, ProxyOwned);
            }

            default:
                // The scheme is not a secret, and naming it is what tells the operator why nothing happened.
                warnings.Add($"{setting}: the JVM has no proxy flag for a '{uri.Scheme}' proxy, so the agent is given "
                             + $"none; set them in {ConfigKeys.Jvm.ArgumentsPath} if needed.");
                return null;
        }
    }

    internal static ExplicitProxyKind KindOf(Uri proxy) =>
        proxy.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ? ExplicitProxyKind.Http
        : SocksSchemes.Contains(proxy.Scheme) ? ExplicitProxyKind.Socks
        : ExplicitProxyKind.Unsupported;

    private static string Port(Uri uri, int fallback) =>
        (uri.Port > 0 ? uri.Port : fallback).ToString(CultureInfo.InvariantCulture);

    /// <summary>
    /// Translates <c>Proxy:Bypass</c> entries into the JVM's <c>|</c>-separated
    /// <c>nonProxyHosts</c> syntax, with <see cref="LocalNonProxyHosts"/> appended. Null when there are no entries,
    /// which leaves the JDK default (loopback only) in place.
    /// <para>
    /// The JDK accepts a <c>*</c> only at the start and/or end of an entry, or alone (every host). An entry it
    /// cannot express (a wildcard in the middle, a <c>|</c>, whitespace, or anything but a host pattern: a
    /// <c>/</c> or an <c>@</c>) is left out with a warning rather than silently matching something else.
    /// The warning shows the entry without any <c>user:password@</c> part.
    /// </para>
    /// <para>
    /// The JVM matches <c>nonProxyHosts</c> against the host alone, so an entry written with a port
    /// (<c>jenkins.corp:8443</c>) never matched and the agent was proxied while the jar download, whose bypass list
    /// matches the whole URI, went direct. The agent gets the host without the port instead (it then bypasses the
    /// proxy for that host on every port), with a warning.
    /// </para>
    /// </summary>
    internal static string? NonProxyHosts(IReadOnlyList<string> entries, List<string> warnings)
    {
        if (entries.Count == 0)
        {
            return null;
        }

        var kept = new List<string>();
        foreach (var written in entries)
        {
            var entry = JvmEntry(written);
            if (IsExpressibleInJvm(entry))
            {
                if (!ReferenceEquals(entry, written))
                {
                    // Expressible, so no user info: the entry is a host pattern and a port, neither a secret.
                    warnings.Add($"{ConfigKeys.Proxy.BypassPath}: entry '{written}' has a port, which the "
                                 + $"JVM's nonProxyHosts cannot match, so the agent bypasses the proxy for '{entry}' on "
                                 + "every port (the jar download still matches the port).");
                }

                kept.Add(entry);
            }
            else
            {
                // A host pattern is not a secret, and without it the operator cannot tell which entry to fix. A
                // user:password@ part is, so it is cut the way Proxy:Url's own messages cut it.
                warnings.Add($"{ConfigKeys.Proxy.BypassPath}: entry "
                             + $"'{ControllerUrl.WithoutUserInfo(written)}' cannot be expressed in the JVM's nonProxyHosts "
                             + "(a host pattern; a '*' is allowed only at the start or end, or alone), so the agent "
                             + "proxies that host.");
            }
        }

        kept.Add(LocalNonProxyHosts);
        return string.Join(NonProxySeparator, kept);
    }

    /// <summary>
    /// <paramref name="entry"/> as the JVM gets it: without a trailing <c>:port</c> (<c>host:8443</c>,
    /// <c>[fe80::1]:8443</c>), else unchanged (the same instance). An unbracketed IPv6 address keeps its last group,
    /// which is not a port.
    /// </summary>
    internal static string JvmEntry(string entry)
    {
        var colon = entry.LastIndexOf(':');
        if (colon <= 0 || colon == entry.Length - 1 || entry.AsSpan(colon + 1).ContainsAnyExceptInRange('0', '9'))
        {
            return entry;
        }

        var host = entry[..colon];
        return host.Contains(':', StringComparison.Ordinal) && !(host.StartsWith('[') && host.EndsWith(']')) ? entry : host;
    }

    private static bool IsExpressibleInJvm(string entry)
    {
        // '/' and '@' mean a URL rather than a host: it never matches in the JVM, and user info in it would
        // otherwise be copied onto the agent's command line.
        if (entry.Any(c => c is NonProxySeparator or '/' or '@' || char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            return false;
        }

        // The JDK maps a lone '*' to ".*": every host bypasses the proxy.
        if (entry.Length == 1 && entry[0] == Wildcard)
        {
            return true;
        }

        // At most one leading and one trailing wildcard around a non-empty, wildcard-free middle.
        var start = entry.StartsWith(Wildcard) ? 1 : 0;
        var end = entry.EndsWith(Wildcard) ? entry.Length - 1 : entry.Length;
        var inner = end > start ? entry[start..end] : "";
        return inner.Length > 0 && !inner.Contains(Wildcard, StringComparison.Ordinal);
    }

    // ─── Conflict detection ────────────────────────────────────────────────────

    /// <summary>The <c>-D</c> property name of a JVM argument (<c>-Dname=value</c> or <c>-Dname</c>), else null.</summary>
    internal static string? PropertyName(string argument) =>
        AgentJvmOptions.OptionKey(argument) is { } key && key.StartsWith(AgentJvmOptions.SystemPropertyPrefix, StringComparison.Ordinal)
            ? key[AgentJvmOptions.SystemPropertyPrefix.Length..]
            : null;

    private static HashSet<string> UserPropertyNames(IEnumerable<string> jvmArguments) =>
        new(jvmArguments.Select(PropertyName).OfType<string>(), StringComparer.Ordinal);

    /// <summary>The names of a group that <c>Jvm:Arguments</c> sets itself; any one of them drops the whole group.</summary>
    private static List<string> Conflicts(IReadOnlySet<string> ownedNames, HashSet<string> userNames) =>
        ownedNames.Where(userNames.Contains).Order(StringComparer.Ordinal).ToList();

    /// <summary>Whether <c>Jvm:Arguments</c> replaces the trust store flags, so that nothing of <c>TrustStore</c>
    /// reaches Java.</summary>
    internal static bool TrustStoreOverridden(ServiceSettings settings) =>
        Conflicts(TrustStoreOwned, UserPropertyNames(AgentArgumentParser.Parse(settings.Jvm.Arguments))).Count > 0;

    // ─── Proxy credentials ─────────────────────────────────────────────────────

    /// <summary>
    /// The content of the java argument file (<c>java @file</c>, JDK 9+) that carries the proxy credentials as
    /// the <see cref="ProxyCredentialsName"/> system property. One double-quoted argument: inside quotes the
    /// launcher treats a backslash as an escape, so <c>\</c> and <c>"</c> are escaped. Control characters are
    /// refused by <see cref="ProxyCredentialRules"/> before this is reached.
    /// </summary>
    internal static string ProxyCredentialsArgumentFile(string username, string password) =>
        PropertyArgumentFile(ProxyCredentialsName, $"{username}:{password}");

    /// <summary>The same file for <c>TrustStore:Password</c>, as <see cref="TrustStoreCredentialName"/>.</summary>
    internal static string TrustStorePasswordArgumentFile(string password) =>
        PropertyArgumentFile(TrustStoreCredentialName, password);

    private static string PropertyArgumentFile(string name, string value)
    {
        var argument = $"-D{name}={value}";
        return "\"" + argument.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal) + "\"";
    }
}
