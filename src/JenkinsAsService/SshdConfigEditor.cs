// Copyright (c) 2024 All rights reserved

using System.Globalization;

namespace JenkinsAsService;

/// <summary>
/// The agent-only <c>Match</c> block the installer keeps in <c>%ProgramData%\ssh\sshd_config</c> (#113). Pure text in
/// and out, so it is tested off Windows; <see cref="SshSetup"/> validates the result with <c>sshd -t</c> before it
/// replaces the file.
/// <para>
/// The block sits between two marker lines and is replaced whole on every run, so re-running the setup (a new key,
/// another account) never stacks blocks. It goes <em>before</em> the first existing <c>Match</c>: sshd takes the first
/// value it obtains for each keyword, and the stock Windows config ends with <c>Match Group administrators</c>, whose
/// <c>AuthorizedKeysFile</c> would otherwise win for an agent account in Administrators. Nothing outside the markers is
/// changed, and nothing global is set: other users keep the logon rules they had.
/// </para>
/// </summary>
internal static class SshdConfigEditor
{
    internal const string BeginMarker = "# BEGIN JenkinsAsService agent (managed by the installer; do not edit)";
    internal const string EndMarker = "# END JenkinsAsService agent";

    /// <summary>
    /// The keys file the block names, as sshd_config spells it. OpenSSH for Windows expands <c>__PROGRAMDATA__</c>;
    /// its shipped sshd_config names <c>__PROGRAMDATA__/ssh/administrators_authorized_keys</c> the same way.
    /// </summary>
    internal const string AuthorizedKeysConfigPath = "__PROGRAMDATA__/ssh/jenkinsasservice_authorized_keys";

    /// <summary>The same file's name in <c>%ProgramData%\ssh</c>.</summary>
    internal const string AuthorizedKeysFileName = "jenkinsasservice_authorized_keys";

    internal const int DefaultPort = 22;

    /// <summary>
    /// The prefix a global <c>Port</c> line gets while the block sets the port, so sshd listens on that port only;
    /// <see cref="Remove"/> takes it off again.
    /// </summary>
    internal const string ReplacedPrefix = "#JenkinsAsService replaced: ";

    /// <summary>
    /// The block for <paramref name="matchPattern"/> (see <see cref="SshAgentAccount.MatchPattern"/>): public-key
    /// logon only, from the installer's keys file, with every forwarding off. The controller needs a command channel
    /// and nothing else. Each keyword exists in OpenSSH 7.7, the oldest OpenSSH for Windows capability.
    /// <c>AllowUsers</c>/<c>AllowGroups</c> replace a global allow list for this account only, so a machine that limits
    /// SSH to some groups (GitHub's Windows runners allow <c>administrators</c> and <c>openssh users</c>) does not
    /// refuse the agent after a successful install; <c>DenyUsers</c>/<c>DenyGroups</c> still apply.
    /// A <paramref name="port"/> goes first, before the block's <c>Match</c>: <c>Port</c> is global-only, and the block
    /// sits before every other <c>Match</c>, so the line is in the global section.
    /// </summary>
    internal static string BuildBlock(string matchPattern, string newline = "\n", int? port = null) => string.Join(newline,
    [
        BeginMarker,
        .. port is { } p ? [$"Port {p.ToString(CultureInfo.InvariantCulture)}"] : Array.Empty<string>(),
        $"Match User {matchPattern}",
        $"    AllowUsers {matchPattern}",
        "    AllowGroups *",
        $"    AuthorizedKeysFile {AuthorizedKeysConfigPath}",
        "    AuthenticationMethods publickey",
        "    PubkeyAuthentication yes",
        "    PasswordAuthentication no",
        "    AllowTcpForwarding no",
        "    AllowStreamLocalForwarding no",
        "    AllowAgentForwarding no",
        "    X11Forwarding no",
        "    PermitTunnel no",
        "    GatewayPorts no",
        EndMarker,
    ]);

    /// <summary>
    /// <paramref name="config"/> with the managed block for <paramref name="matchPattern"/> in place of any earlier
    /// one, inserted before the first <c>Match</c> line, or appended when there is none. The file's own line ending
    /// is kept. A <paramref name="port"/> makes sshd listen on that port only: the block carries <c>Port</c>, and the
    /// file's own global <c>Port</c> lines are commented out with <see cref="ReplacedPrefix"/>. Null keeps the port an
    /// earlier run set, or none.
    /// </summary>
    internal static string Apply(string config, string matchPattern, int? port = null)
    {
        var newline = config.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        port ??= ManagedPort(config);
        var lines = SplitLines(Remove(config, out _));
        if (port is not null)
        {
            var matchAt = lines.FindIndex(IsMatchLine);
            for (var i = 0; i < (matchAt < 0 ? lines.Count : matchAt); i++)
            {
                if (Keyword(lines[i]).Equals("Port", StringComparison.OrdinalIgnoreCase))
                {
                    lines[i] = ReplacedPrefix + lines[i];
                }
            }
        }

        var block = BuildBlock(matchPattern, newline, port);

        var matchIndex = lines.FindIndex(IsMatchLine);
        if (matchIndex < 0)
        {
            // Drop trailing blank lines so repeated runs do not grow the file, then append after one blank line.
            while (lines.Count > 0 && lines[^1].Trim().Length == 0)
            {
                lines.RemoveAt(lines.Count - 1);
            }

            var head = lines.Count == 0 ? string.Empty : string.Join(newline, lines) + newline + newline;
            return head + block + newline;
        }

        var before = lines.Take(matchIndex).ToList();
        while (before.Count > 0 && before[^1].Trim().Length == 0)
        {
            before.RemoveAt(before.Count - 1);
        }

        var prefix = before.Count == 0 ? string.Empty : string.Join(newline, before) + newline + newline;
        return prefix + block + newline + newline + string.Join(newline, lines.Skip(matchIndex)) + TrailingNewline(config, newline);
    }

    /// <summary>
    /// <paramref name="config"/> without the managed block (and the blank line it was given). <paramref name="removed"/>
    /// says whether there was one; when not, the text is returned unchanged. An unterminated block (a hand edit that
    /// deleted the end marker) is removed to the next <c>Match</c> or the end of the file, never further.
    /// </summary>
    internal static string Remove(string config, out bool removed)
    {
        removed = false;
        var lines = SplitLines(config);
        for (var i = 0; i < lines.Count; i++)
        {
            if (lines[i].StartsWith(ReplacedPrefix, StringComparison.Ordinal))
            {
                lines[i] = lines[i][ReplacedPrefix.Length..];
                removed = true;
            }
        }

        var begin = lines.FindIndex(l => l.Trim() == BeginMarker);
        if (begin < 0 && !removed)
        {
            return config;
        }

        if (begin >= 0)
        {
            var end = lines.FindIndex(begin + 1, l => l.Trim() == EndMarker);
            if (end < 0)
            {
                // Skip the block's own Match line (after the marker and its Port line, if any).
                var own = lines.FindIndex(begin + 1, IsMatchLine);
                var next = own >= 0 && own + 1 < lines.Count ? lines.FindIndex(own + 1, IsMatchLine) : -1;
                end = (next < 0 ? lines.Count : next) - 1;
            }

            var count = end - begin + 1;
            // The blank line Apply put after the block.
            if (begin + count < lines.Count && lines[begin + count].Trim().Length == 0)
            {
                count++;
            }

            lines.RemoveRange(begin, count);
            removed = true;
        }

        var newline = config.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        return lines.Count == 0 ? string.Empty : string.Join(newline, lines) + TrailingNewline(config, newline);
    }

    /// <summary>The port the managed block sets (an earlier run's <c>--port</c>), or null.</summary>
    internal static int? ManagedPort(string config)
    {
        var inBlock = false;
        foreach (var line in SplitLines(config))
        {
            var trimmed = line.Trim();
            if (trimmed == BeginMarker)
            {
                inBlock = true;
            }
            else if (trimmed == EndMarker || (inBlock && IsMatchLine(line)))
            {
                return null;
            }
            else if (inBlock && ParsePort(line) is { } port)
            {
                return port;
            }
        }

        return null;
    }

    /// <summary>
    /// The ports sshd listens on by <paramref name="config"/>'s global section: each <c>ListenAddress</c>'s own port,
    /// else every <c>Port</c> (22 when there is none). The fallback when <c>sshd -T</c> cannot say; it does not follow
    /// <c>Include</c>.
    /// </summary>
    internal static IReadOnlyList<int> ConfiguredPorts(string config)
    {
        var ports = new List<int>();
        var listen = new List<string>();
        foreach (var line in GlobalLines(config))
        {
            if (ParsePort(line) is { } port)
            {
                ports.Add(port);
            }
            else if (Keyword(line).Equals("ListenAddress", StringComparison.OrdinalIgnoreCase) && Value(line) is { } address)
            {
                listen.Add(address);
            }
        }

        if (ports.Count == 0)
        {
            ports.Add(DefaultPort);
        }

        return listen.Count == 0
            ? [.. ports.Distinct()]
            : [.. listen.SelectMany(a => SshListenAddress.Split(a).Port is { } own ? [own] : ports).Distinct()];
    }

    /// <summary>
    /// The global <c>ListenAddress</c> lines that name a port other than <paramref name="port"/>: sshd listens there
    /// whatever <c>Port</c> says, so <c>--port</c> cannot move them. The managed block is not read.
    /// </summary>
    internal static IReadOnlyList<string> ListenAddressesOffPort(string config, int port) =>
        [.. GlobalLines(Remove(config, out _))
            .Where(l => Keyword(l).Equals("ListenAddress", StringComparison.OrdinalIgnoreCase)
                && Value(l) is { } a && SshListenAddress.Split(a).Port is { } own && own != port)
            .Select(l => l.Trim())];

    /// <summary>
    /// The global access-list lines of <paramref name="config"/> (before the first <c>Match</c>, outside the managed
    /// block), trimmed: <c>AllowUsers</c>/<c>AllowGroups</c>, which the block overrides for the agent, and
    /// <c>DenyUsers</c>/<c>DenyGroups</c>, which it cannot.
    /// </summary>
    internal static (IReadOnlyList<string> Allow, IReadOnlyList<string> Deny) GlobalAccessLists(string config)
    {
        List<string> allow = [], deny = [];
        foreach (var line in GlobalLines(Remove(config, out _)))
        {
            var trimmed = line.Trim();
            var keyword = Keyword(line);
            if (keyword.Equals("AllowUsers", StringComparison.OrdinalIgnoreCase)
                || keyword.Equals("AllowGroups", StringComparison.OrdinalIgnoreCase))
            {
                allow.Add(trimmed);
            }
            else if (keyword.Equals("DenyUsers", StringComparison.OrdinalIgnoreCase)
                || keyword.Equals("DenyGroups", StringComparison.OrdinalIgnoreCase))
            {
                deny.Add(trimmed);
            }
        }

        return (allow, deny);
    }

    /// <summary>The lines before the first <c>Match</c>: sshd_config's global section.</summary>
    private static IEnumerable<string> GlobalLines(string config) => SplitLines(config).TakeWhile(l => !IsMatchLine(l));

    private static string Keyword(string line) => SplitKeyword(line).Keyword;

    private static string? Value(string line) => SplitKeyword(line).Value;

    /// <summary>
    /// A line's keyword and value as sshd reads them: the keyword ends at whitespace or <c>=</c>, and one <c>=</c>
    /// with optional whitespace around it may separate the two (<c>Port=22</c>, <c>Match = all</c>), as in
    /// OpenSSH's <c>strdelim</c>.
    /// </summary>
    private static (string Keyword, string? Value) SplitKeyword(string line)
    {
        var trimmed = line.Trim();
        var end = 0;
        while (end < trimmed.Length && !char.IsWhiteSpace(trimmed[end]) && trimmed[end] != '=')
        {
            end++;
        }

        var rest = trimmed[end..].TrimStart();
        if (rest.StartsWith('='))
        {
            rest = rest[1..].TrimStart();
        }

        return (trimmed[..end], rest.Length == 0 ? null : rest);
    }

    /// <summary>The port of a <c>Port</c> line, or null for any other line or an invalid port.</summary>
    private static int? ParsePort(string line) =>
        Keyword(line).Equals("Port", StringComparison.OrdinalIgnoreCase)
        && int.TryParse(Value(line), NumberStyles.None, CultureInfo.InvariantCulture, out var port)
        && port is > 0 and <= 65535 ? port : null;

    private static bool IsMatchLine(string line) => Keyword(line).Equals("Match", StringComparison.OrdinalIgnoreCase);

    private static List<string> SplitLines(string text)
    {
        var lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n').ToList();
        if (lines.Count > 0 && lines[^1].Length == 0)
        {
            lines.RemoveAt(lines.Count - 1); // the final newline is not a line
        }

        return lines;
    }

    private static string TrailingNewline(string original, string newline) =>
        original.EndsWith('\n') ? newline : string.Empty;
}
