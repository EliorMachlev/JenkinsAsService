// Copyright (c) 2024 All rights reserved

using System.Globalization;
using System.Text.RegularExpressions;

namespace JenkinsAsService;

/// <summary>
/// The rules behind the native remoting settings <c>Agent:InternalDir</c> (<c>-internalDir</c>),
/// <c>Agent:NoReconnectAfter</c> (<c>-noReconnectAfter</c>) and <c>Connection:Tunnel</c> (<c>-tunnel</c>), stated
/// once for the startup validator and <c>update-secret</c>. Pure: no I/O, no logging.
/// <para>
/// Each rule mirrors what <c>agent.jar</c> itself accepts (jenkinsci/remoting <c>WorkDirManager</c>,
/// <c>DurationStyle</c>, <c>HostPort</c>), so a value that passes here is not then refused by the agent, which
/// would only show as a crash loop. Where remoting is looser, the rule is narrower and says why.
/// </para>
/// </summary>
internal static partial class AgentRemotingOptions
{
    internal const string InternalDirOption = "-internalDir";
    internal const string FailIfWorkDirIsMissingOption = "-failIfWorkDirIsMissing";
    internal const string NoReconnectAfterOption = "-noReconnectAfter";
    internal const string JarCacheOption = "-jar-cache";
    internal const string TunnelOption = "-tunnel";
    internal const string WorkDirOption = "-workDir";
    internal const string UrlOption = "-url";
    internal const string SecretOption = "-secret";
    internal const string NameOption = "-name";
    internal const string WebSocketOption = "-webSocket";
    internal const string NoReconnectOption = "-noReconnect";

    /// <summary>Longest accepted <c>Agent:InternalDir</c>: a folder name, not a path.</summary>
    private const int MaxInternalDirLength = 64;

    private const int MaxPort = 65535;

    /// <summary>The internal folder name remoting uses when <c>-internalDir</c> is not given.</summary>
    internal const string DefaultInternalDir = "remoting";

    /// <summary>Remoting's jar cache inside its internal folder when no <c>-jar-cache</c> is given.</summary>
    internal const string DefaultJarCacheFolderName = "jarCache";

    /// <summary>
    /// The folder name remoting will use under the work directory for <paramref name="value"/>: the trimmed
    /// value, or <see cref="DefaultInternalDir"/> when it is empty. Assumes <see cref="IsValidInternalDir"/>.
    /// </summary>
    internal static string EffectiveInternalDir(string? value) =>
        string.IsNullOrWhiteSpace(value) ? DefaultInternalDir : value.Trim();

    /// <summary>What <c>Agent:InternalDir</c> accepts, in words: the validator's message and <c>update-secret</c>'s share it.</summary>
    internal const string InternalDirFormat = "one folder name of letters, digits and . _ - (not . or ..), at most 64 characters";

    /// <summary>
    /// Whether <paramref name="value"/> is a usable <c>Agent:InternalDir</c>: empty (remoting's default,
    /// <c>remoting</c>), or one folder name of letters, digits and <c>. _ -</c> - remoting's own mask
    /// (<c>[a-zA-Z0-9._-]*</c>), so it can only name a subfolder of the work directory and inherits its ACL.
    /// <c>.</c> and <c>..</c> pass that mask but would put remoting's metadata in, or above, the work directory
    /// itself, so they are refused here.
    /// </summary>
    internal static bool IsValidInternalDir(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return true;
        }

        var name = value.Trim();
        return name.Length <= MaxInternalDirLength && InternalDirPattern().IsMatch(name) && name.Trim('.').Length > 0;
    }

    /// <summary>What <c>Agent:NoReconnectAfter</c> accepts, in words: the validator's message and <c>update-secret</c>'s share it.</summary>
    internal const string NoReconnectAfterFormat = "a duration of at least one minute: a whole number with a unit "
        + "(ns, ms, s, m, h or d, e.g. 10m) or ISO-8601 (e.g. PT10M)";

    /// <summary>
    /// Whether <paramref name="value"/> is a usable <c>Agent:NoReconnectAfter</c>: empty (remoting reconnects
    /// for ever), or a positive duration in one of the two forms remoting's <c>DurationStyle</c> parses -
    /// a whole number with a unit (<c>ns</c>, <c>ms</c>, <c>s</c>, <c>m</c>, <c>h</c>, <c>d</c>; e.g.
    /// <c>10m</c>) or ISO-8601 (<c>PT10M</c>, <c>P1DT2H</c>). A bare number is refused although remoting takes
    /// it: it means milliseconds there, so <c>600</c> would bail out after 0.6 s, not ten minutes. There is no
    /// microsecond unit: remoting names it <c>µs</c>, which its own <c>[a-zA-Z]{0,2}</c> suffix pattern never
    /// matches, and it knows no <c>us</c>.
    /// <para>
    /// At least <see cref="MinNoReconnectAfter"/>: the watchdog counts an agent exit within its 60-second
    /// stability window as a crash, so a shorter value would turn every give-up during a controller restart into
    /// one and, with <c>Recovery:MaxRetries</c> set, stop the service.
    /// </para>
    /// </summary>
    internal static bool IsValidNoReconnectAfter(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return true;
        }

        return DurationSeconds(value.Trim()) is { } seconds && seconds >= MinNoReconnectAfter.TotalSeconds;
    }

    /// <summary>The shortest accepted <c>Agent:NoReconnectAfter</c>; matches the watchdog's stability window.</summary>
    internal static readonly TimeSpan MinNoReconnectAfter = TimeSpan.FromMinutes(1);

    // The length of a duration in remoting's syntax, in seconds; null when it is not one. Double, because a
    // valid amount (up to 18 digits of days) overflows every integer type in nanoseconds.
    private static double? DurationSeconds(string text)
    {
        // Remoting reads ASCII only; IgnoreCase would also let U+017F (long s) stand for "s" and fall to days.
        if (!System.Text.Ascii.IsValid(text))
        {
            return null;
        }

        var simple = SimpleDurationPattern().Match(text);
        if (simple.Success)
        {
            var amount = double.Parse(simple.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture);
            return amount * simple.Groups[2].Value.ToLowerInvariant() switch
            {
                "ns" => 1e-9,
                "ms" => 1e-3,
                "s" => 1,
                "m" => 60,
                "h" => 3600,
                _ => 86400, // d
            };
        }

        var iso = IsoDurationPattern().Match(text);
        if (!iso.Success)
        {
            return null;
        }

        double Part(int group, double unit) => iso.Groups[group].Success
            ? double.Parse(iso.Groups[group].Value.Replace(',', '.'), NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture) * unit
            : 0;

        return Part(1, 86400) + Part(2, 3600) + Part(3, 60) + Part(4, 1);
    }

    /// <summary>
    /// What <c>Agent:CustomArguments</c> sets among the work-directory options the service also derives from its
    /// own settings. Remoting's parser takes the last occurrence, and custom arguments go last, so these win over
    /// <c>Agent:InternalDir</c>, <c>Agent:JarCacheDirectory</c> and the data directory's <c>work</c> folder; the
    /// service must check and protect the folders the agent really uses. Values are as written (relative ones
    /// resolve against the agent's working directory, the work folder).
    /// </summary>
    internal sealed record CustomOverrides(string? WorkDir, string? InternalDir, string? JarCache, bool FailIfWorkDirIsMissing);

    internal static CustomOverrides OverridesIn(IReadOnlyList<string> customArguments) => new(
        AgentArgumentParser.LastOptionValue(customArguments, WorkDirOption),
        AgentArgumentParser.LastOptionValue(customArguments, InternalDirOption),
        AgentArgumentParser.LastOptionValue(customArguments, JarCacheOption),
        customArguments.Any(a => string.Equals(a, FailIfWorkDirIsMissingOption, StringComparison.Ordinal)));

    /// <summary>
    /// Why the work-directory options of <c>Agent:CustomArguments</c> cannot be used, naming the setting and the
    /// option, or null when they can. The service resolves them itself (<see cref="OverridesIn"/>) to check and
    /// protect the folders the agent really uses, so a malformed one used to surface as a path error naming no
    /// setting. An <c>-internalDir</c> must pass remoting's own mask, which the agent would otherwise refuse on
    /// every launch (it is looser than <c>Agent:InternalDir</c>, so values remoting accepts are not refused here);
    /// a <c>-workDir</c> or <c>-jar-cache</c> must be a path that can be resolved. The value is not echoed.
    /// </summary>
    internal static string? OverridesProblem(CustomOverrides overrides)
    {
        if (overrides.InternalDir is { } internalDir && !InternalDirPattern().IsMatch(internalDir))
        {
            return $"'{ConfigKeys.Agent.CustomArgumentsPath}' sets {InternalDirOption} to a value remoting refuses: it " +
                   "must be one folder name of letters, digits and . _ - only. Correct or remove it.";
        }

        foreach (var (option, value) in new[] { (WorkDirOption, overrides.WorkDir), (JarCacheOption, overrides.JarCache) })
        {
            if (value is not null && !IsResolvablePath(value))
            {
                return $"'{ConfigKeys.Agent.CustomArgumentsPath}' sets {option} to a path that cannot be resolved (it " +
                       "holds a control character, or is not a path at all). Correct or remove it.";
            }
        }

        return null;
    }

    // Control characters cannot be in a Windows file name; GetFullPath refuses what else no path can hold. Only the
    // string is examined: the base is any fully qualified folder, and nothing is touched on disk.
    private static bool IsResolvablePath(string value)
    {
        if (value.Any(char.IsControl))
        {
            return false;
        }

        try
        {
            Path.GetFullPath(value, AppContext.BaseDirectory);
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    /// <summary>
    /// The one cross-field rule of <c>Connection:Tunnel</c>: remoting refuses <c>-tunnel</c> together with
    /// <c>-webSocket</c>, so a tunnel with a fixed WebSocket method is an error (Auto passes it on direct-TCP
    /// attempts only). Shared by the startup validator and <c>update-secret</c>. Null when the pair is usable.
    /// </summary>
    internal static string? TunnelConflict(string? tunnel, ConnectionMethod method) =>
        !string.IsNullOrWhiteSpace(tunnel) && method == ConnectionMethod.WebSocket
            ? $"'{ConfigKeys.Connection.TunnelPath}' applies to direct TCP only and cannot be used with " +
              $"'{ConfigKeys.Connection.MethodPath}' = WebSocket. Clear it, or use Auto or Https."
            : null;

    /// <summary>What <c>Connection:Tunnel</c> accepts, in words: the validator's message and <c>update-secret</c>'s share it.</summary>
    internal const string TunnelFormat = "HOST:PORT, HOST: or :PORT (or [IPv6]:PORT), with a port of 1-65535";

    /// <summary>
    /// Whether <paramref name="value"/> is a usable <c>Connection:Tunnel</c>: empty (no tunnel), or remoting's
    /// <c>HOST:PORT</c>, <c>HOST:</c> or <c>:PORT</c> (the missing half comes from the controller, as without a
    /// tunnel), or <c>[IPv6]:PORT</c>. HOST is a DNS name or an IP address; PORT is 1-65535.
    /// </summary>
    internal static bool IsValidTunnel(string? value) =>
        string.IsNullOrWhiteSpace(value) || ParseHostPort(value) is not null;

    /// <summary>A host and port as remoting writes them; <see cref="Host"/> is empty and <see cref="Port"/> null when missing.</summary>
    internal readonly record struct HostPort(string Host, int? Port);

    /// <summary>
    /// Remoting's <c>HOST:PORT</c>, <c>HOST:</c>, <c>:PORT</c> or <c>[IPv6]:PORT</c> (surrounding spaces ignored), the
    /// IPv6 host without its brackets; null when it is none of these. HOST is a DNS name or an IP address; PORT is
    /// 1-65535. The one parse behind <c>Connection:Tunnel</c> and <c>Connection:Direct</c>, checked and used.
    /// </summary>
    internal static HostPort? ParseHostPort(string text)
    {
        text = text.Trim();
        if (text.StartsWith('['))
        {
            // Remoting requires the port after a bracketed IPv6 host.
            var end = text.IndexOf(']', StringComparison.Ordinal);
            return end > 1
                   && Uri.CheckHostName(text[1..end]) == UriHostNameType.IPv6
                   && text.Length > end + 1 && text[end + 1] == ':'
                   && ParsePort(text[(end + 2)..]) is { } bracketedPort
                ? new HostPort(text[1..end], bracketedPort)
                : null;
        }

        var separator = text.LastIndexOf(':');
        if (separator < 0)
        {
            return null;
        }

        var host = text[..separator];
        var port = text[(separator + 1)..];
        if (host.Length == 0 && port.Length == 0)
        {
            return null; // ":" alone changes nothing; most likely a value that lost both halves.
        }

        if (host.Length > 0 && Uri.CheckHostName(host) is not (UriHostNameType.Dns or UriHostNameType.IPv4))
        {
            return null;
        }

        if (port.Length == 0)
        {
            return new HostPort(host, null);
        }

        return ParsePort(port) is { } number ? new HostPort(host, number) : null;
    }

    private static int? ParsePort(string text) =>
        text.Length is > 0 and <= 5 && text.All(char.IsAsciiDigit)
        && int.Parse(text, NumberStyles.None, CultureInfo.InvariantCulture) is var port and > 0 and <= MaxPort
            ? port
            : null;

    [GeneratedRegex(@"^[A-Za-z0-9._-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex InternalDirPattern();

    [GeneratedRegex(@"^\+?([0-9]{1,18})(ns|ms|s|m|h|d)$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex SimpleDurationPattern();

    // java.time.Duration.parse: days, hours, minutes and (fractional) seconds; at least one, and no bare "T".
    [GeneratedRegex(@"^\+?P(?:([0-9]{1,9})D)?(?:T(?=[0-9])(?:([0-9]{1,9})H)?(?:([0-9]{1,9})M)?(?:([0-9]{1,9}(?:[.,][0-9]{1,9})?)S)?)?$",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex IsoDurationPattern();
}
