// Copyright (c) 2024 All rights reserved

using System.Net;

namespace JenkinsAsService;

/// <summary>
/// The install-time checks of an Ssh-mode setup (#113), the counterpart of <c>update-secret</c>'s URL verification for
/// an Inbound one: what the controller needs from this machine, read back from it after <see cref="SshSetup.Apply"/>.
/// <list type="bullet">
/// <item>Always: <c>sshd</c> is running, the keys file holds exactly the keys written, the firewall rule exists when one
/// was asked for, and sshd's effective config for the agent account (<c>sshd -T -C user=...</c>) takes its keys from that
/// file with public-key logon only. These check this setup's own writes and need no network.</item>
/// <item>Unless skipped (<c>--skip-verification</c>, the installer's <c>JENKINS_SKIP_VERIFICATION=true</c>): sshd answers
/// with its <c>SSH-</c> banner on the address and port it listens on, and <c>java.exe</c> is found.</item>
/// </list>
/// A failure fails <c>setup-ssh</c>, and so the install, which rolls the setup back.
/// </summary>
internal static class SshSetupVerifier
{
    /// <summary>How long sshd, just restarted, has to answer on its port.</summary>
    internal static readonly TimeSpan BannerWait = TimeSpan.FromSeconds(15);

    private const string SkipHint = " To install anyway, set JENKINS_SKIP_VERIFICATION=true (setup-ssh --skip-verification true).";

    /// <summary>
    /// Runs every check, logging each failure. True when all passed. <paramref name="effective"/> is <c>sshd -T</c>'s
    /// output for the agent account (null with the reason in <paramref name="effectiveError"/>), and
    /// <paramref name="ports"/> the ports sshd listens on, taken from it or, failing that, from sshd_config.
    /// </summary>
    internal static bool Verify(SshSetupOptions options, ISshHost host, string keysPath, string? effective,
        string? effectiveError, IReadOnlyList<int> ports, Action<string> log)
    {
        var ok = true;
        void Fail(string message)
        {
            log($"Error: {message}");
            ok = false;
        }

        if (host.ServerState() != SshServerState.Running)
        {
            Fail("the sshd service is not running after setup.");
        }

        if (!string.Equals(host.ReadText(keysPath), options.AuthorizedKeys, StringComparison.Ordinal))
        {
            Fail($"{keysPath} does not hold the key(s) just written.");
        }

        if (options.Firewall)
        {
            switch (host.FirewallRuleExists(SshSetup.FirewallRuleName, out var ruleError))
            {
                case false:
                    Fail($"the Windows Firewall rule '{SshSetup.FirewallRuleName}' is missing after it was added.");
                    break;
                case null:
                    Fail($"the Windows Firewall rule '{SshSetup.FirewallRuleName}' could not be checked: {ruleError}");
                    break;
            }
        }

        // --port means that port only: Port lines add up, so one left in an Included file keeps sshd (and the firewall
        // rule) on its port too.
        if (options.Port is { } wanted && ports.Any(p => p != wanted))
        {
            var others = string.Join(", ", ports.Where(p => p != wanted));
            Fail(ports.Contains(wanted)
                ? $"sshd listens on port {others} as well as on --port {wanted}: a Port or ListenAddress line in a file "
                    + "sshd_config Includes sets it, and Port lines add up. Remove that line, or leave --port out."
                : $"sshd listens on port {others}, not on --port {wanted}: a ListenAddress or an Include in sshd_config "
                    + "sets it.");
        }

        if (effective is null && !host.RunsAsSystem && NeedsSystemToResolveGroups(effectiveError))
        {
            // Measured on a GitHub windows-latest runner: an elevated administrator gets "ga_init, unable to resolve
            // user", while the same command run by the MSI as SYSTEM passes. A hand re-run (key rotation) is not a
            // failed setup for that; the block was already checked with sshd -t.
            log($"Warning: sshd -T could not resolve the groups of {options.Account.MatchPattern} for sshd_config's Match Group "
                + "lines, which needs SYSTEM (an S4U logon), so the effective-config check was skipped. The installer runs it "
                + $"as SYSTEM. ({effectiveError})");
        }
        else if (effective is null)
        {
            Fail($"sshd -T could not show the effective config for {options.Account.MatchPattern}: {effectiveError}");
        }
        else
        {
            foreach (var problem in EffectiveConfigProblems(SshEffectiveConfig.Parse(effective), host.ConfigDirectory, keysPath, options.Account.MatchPattern))
            {
                Fail($"sshd's effective config for {options.Account.MatchPattern} {problem}");
            }
        }

        if (options.SkipVerification)
        {
            log("Verification skipped (--skip-verification): the sshd port and java.exe were not checked.");
            return ok;
        }

        var preferred = options.Port ?? ports[0];
        var (address, port) = effective is null
            ? (IPAddress.Loopback.ToString(), preferred)
            : SshEffectiveConfig.Parse(effective).ProbeTarget(preferred);
        if (host.ReadBanner(address, port, BannerWait, out var bannerError) is { } banner)
        {
            log($"sshd answers on {Endpoint(address, port)}: {banner}");
        }
        else
        {
            Fail($"sshd does not answer on {Endpoint(address, port)}: {bannerError}.{SkipHint}");
        }

        if (!VerifyJava(options.JavaPath, host, log))
        {
            Fail($"--java-path '{options.JavaPath}' does not contain java.exe (it must be the folder holding it, a JDK's bin).{SkipHint}");
        }

        return ok;
    }

    /// <summary>OpenSSH for Windows' message when it cannot look up an account's groups (<c>ga_init</c>).</summary>
    internal static bool NeedsSystemToResolveGroups(string? error) =>
        error is not null && error.Contains("ga_init", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Why the effective settings would not give the controller the logon this setup intends, empty when they do. The
    /// keys file may come back as written (<c>__PROGRAMDATA__/ssh/...</c>) or expanded; either must name
    /// <paramref name="keysPath"/>. A non-empty allow list must let <paramref name="matchPattern"/> in, as the agent
    /// block's <c>AllowUsers</c>/<c>AllowGroups *</c> do.
    /// </summary>
    internal static IEnumerable<string> EffectiveConfigProblems(
        SshEffectiveConfig config, string configDirectory, string keysPath, string matchPattern)
    {
        var allowUsers = config.Values("allowusers");
        if (allowUsers.Count > 0 && !allowUsers.Contains(matchPattern, StringComparer.OrdinalIgnoreCase))
        {
            yield return $"allows only the users {string.Join(", ", allowUsers)} (AllowUsers): an earlier line in sshd_config wins for it.";
        }

        var allowGroups = config.Values("allowgroups");
        if (allowGroups.Count > 0 && !allowGroups.Contains("*", StringComparer.Ordinal))
        {
            yield return $"allows only the groups {string.Join(", ", allowGroups)} (AllowGroups): an earlier line in sshd_config wins for it.";
        }

        var keysFile = config.Value("authorizedkeysfile");
        if (keysFile is null || !NamesKeysFile(keysFile, configDirectory, keysPath))
        {
            yield return $"takes its keys from '{keysFile ?? "(nothing)"}', not {keysPath}: an earlier line in sshd_config wins for it.";
        }

        if (!string.Equals(config.Value("pubkeyauthentication"), "yes", StringComparison.OrdinalIgnoreCase))
        {
            yield return "does not allow public-key logon (PubkeyAuthentication).";
        }

        if (!string.Equals(config.Value("passwordauthentication"), "no", StringComparison.OrdinalIgnoreCase))
        {
            yield return "still allows password logon (PasswordAuthentication).";
        }

        if (!string.Equals(config.Value("authenticationmethods"), "publickey", StringComparison.OrdinalIgnoreCase))
        {
            yield return $"has AuthenticationMethods '{config.Value("authenticationmethods") ?? "(none)"}', not publickey.";
        }
    }

    private static bool NamesKeysFile(string value, string configDirectory, string keysPath)
    {
        if (string.Equals(value, SshdConfigEditor.AuthorizedKeysConfigPath, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var programData = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(configDirectory)) ?? string.Empty;
        static string Normal(string path) => path.Replace('\\', '/').TrimEnd('/');
        var expanded = value.Replace("__PROGRAMDATA__", Normal(programData), StringComparison.OrdinalIgnoreCase);
        return string.Equals(Normal(expanded), Normal(keysPath), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// A given Java folder must hold <c>java.exe</c> (false). A blank one is looked for in the machine JAVA_HOME and Path,
    /// which a new SSH session sees; not finding it is a warning only, since the controller's node configuration can
    /// name the Java to launch.
    /// </summary>
    private static bool VerifyJava(string? javaPath, ISshHost host, Action<string> log)
    {
        if (javaPath is not null)
        {
            var java = Path.Join(javaPath, "java.exe");
            if (!host.FileExists(java))
            {
                return false;
            }

            log($"java.exe found: {java}.");
            return true;
        }

        var candidates = new List<string>();
        if (host.MachineVariable("JAVA_HOME") is { Length: > 0 } javaHome)
        {
            candidates.Add(Path.Join(javaHome.Trim().Trim('"'), "bin", "java.exe"));
        }

        candidates.AddRange((host.MachineVariable("Path") ?? string.Empty)
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(folder => Path.Join(folder.Trim('"'), "java.exe")));

        if (candidates.FirstOrDefault(host.FileExists) is { } found)
        {
            log($"java.exe found for SSH sessions: {found}.");
        }
        else
        {
            log("Warning: no java.exe in the machine JAVA_HOME or Path, so the controller's launch command must name the "
                + "Java to run (the node's JavaPath setting), or install a JDK.");
        }

        return true;
    }

    private static string Endpoint(string address, int port) =>
        address.Contains(':', StringComparison.Ordinal) ? $"[{address}]:{port}" : $"{address}:{port}";
}

/// <summary>The output of <c>sshd -T</c>: one lower-case keyword and its value per line; some keywords repeat.</summary>
internal sealed class SshEffectiveConfig
{
    private readonly ILookup<string, string> _values;

    private SshEffectiveConfig(ILookup<string, string> values) => _values = values;

    internal static SshEffectiveConfig Parse(string output) =>
        new(output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(line => line.Split(' ', 2, StringSplitOptions.TrimEntries))
            .Where(parts => parts.Length == 2)
            .ToLookup(parts => parts[0].ToLowerInvariant(), parts => parts[1], StringComparer.Ordinal));

    /// <summary>Every value of a keyword sshd prints once per entry (<c>allowusers</c>, <c>allowgroups</c>).</summary>
    internal IReadOnlyList<string> Values(string keyword) => [.. _values[keyword]];

    /// <summary>The keyword's first value, or null.</summary>
    internal string? Value(string keyword) => _values[keyword].FirstOrDefault();

    /// <summary>
    /// The ports sshd listens on: those of its <c>listenaddress</c> lines (<c>sshd -T</c> prints each with its port),
    /// else its <c>port</c> lines; empty when it prints neither.
    /// </summary>
    internal IReadOnlyList<int> ListenPorts()
    {
        var listen = Values("listenaddress").Select(a => SshListenAddress.Split(a).Port).OfType<int>().Distinct().ToList();
        return listen.Count > 0
            ? listen
            : [.. Values("port").Select(v => int.TryParse(v, out var p) && p is > 0 and <= 65535 ? p : 0).Where(p => p > 0).Distinct()];
    }

    /// <summary>
    /// Where to look for sshd's banner: the first <c>listenaddress</c> on <paramref name="port"/> (else the first one),
    /// with a wildcard (<c>0.0.0.0</c>, <c>[::]</c>) replaced by the matching loopback address; else loopback and its
    /// first <c>port</c>, else <paramref name="port"/>.
    /// </summary>
    internal (string Address, int Port) ProbeTarget(int port)
    {
        var entries = Values("listenaddress").Select(SshListenAddress.Split).ToList();
        if (entries.Count == 0)
        {
            var ports = ListenPorts();
            return (IPAddress.Loopback.ToString(), ports.Count == 0 || ports.Contains(port) ? port : ports[0]);
        }

        var portLine = int.TryParse(Value("port"), out var configured) && configured is > 0 and <= 65535 ? configured : port;
        var (host, own) = entries.FirstOrDefault(e => (e.Port ?? portLine) == port, entries[0]);
        var target = own ?? portLine;
        if (!IPAddress.TryParse(host, out var ip))
        {
            return (host, target);
        }

        if (ip.Equals(IPAddress.Any))
        {
            return (IPAddress.Loopback.ToString(), target);
        }

        return ip.Equals(IPAddress.IPv6Any) ? (IPAddress.IPv6Loopback.ToString(), target) : (ip.ToString(), target);
    }
}

/// <summary>A <c>ListenAddress</c> value: <c>host</c>, <c>host:port</c>, <c>[v6]</c>, <c>[v6]:port</c> or a bare IPv6 address.</summary>
internal static class SshListenAddress
{
    internal static (string Host, int? Port) Split(string value)
    {
        var listen = value.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? value; // drop "rdomain x"
        string host;
        string? portText = null;
        if (listen.StartsWith('['))
        {
            var close = listen.IndexOf(']', StringComparison.Ordinal);
            host = close > 0 ? listen[1..close] : listen.Trim('[', ']');
            if (close > 0 && close + 1 < listen.Length && listen[close + 1] == ':')
            {
                portText = listen[(close + 2)..];
            }
        }
        else if (listen.IndexOf(':') is var colon and > 0 && colon == listen.LastIndexOf(':'))
        {
            host = listen[..colon];
            portText = listen[(colon + 1)..];
        }
        else
        {
            host = listen; // a name, an IPv4 address, or a bare IPv6 address (several colons, no port)
        }

        return (host, int.TryParse(portText, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture,
            out var port) && port is > 0 and <= 65535 ? port : null);
    }
}
