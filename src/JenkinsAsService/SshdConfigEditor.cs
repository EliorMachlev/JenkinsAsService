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
    /// The block for <paramref name="matchPattern"/> (see <see cref="SshAgentAccount.MatchPattern"/>): public-key
    /// logon only, from the installer's keys file, with every forwarding off. The controller needs a command channel
    /// and nothing else. Each keyword exists in OpenSSH 7.7, the oldest OpenSSH for Windows capability.
    /// <c>AllowUsers</c>/<c>AllowGroups</c> replace a global allow list for this account only, so a machine that limits
    /// SSH to some groups (GitHub's Windows runners allow <c>administrators</c> and <c>openssh users</c>) does not
    /// refuse the agent after a successful install; <c>DenyUsers</c>/<c>DenyGroups</c> still apply.
    /// </summary>
    internal static string BuildBlock(string matchPattern, string newline = "\n") => string.Join(newline,
    [
        BeginMarker,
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
    /// is kept.
    /// </summary>
    internal static string Apply(string config, string matchPattern)
    {
        var newline = config.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var lines = SplitLines(Remove(config, out _));
        var block = BuildBlock(matchPattern, newline);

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
        var begin = lines.FindIndex(l => l.Trim() == BeginMarker);
        if (begin < 0)
        {
            return config;
        }

        var end = lines.FindIndex(begin + 1, l => l.Trim() == EndMarker);
        if (end < 0)
        {
            // Skip the block's own Match line, right after the marker.
            var next = begin + 2 <= lines.Count ? lines.FindIndex(begin + 2, IsMatchLine) : -1;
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
        var newline = config.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        return lines.Count == 0 ? string.Empty : string.Join(newline, lines) + TrailingNewline(config, newline);
    }

    /// <summary>The first global <c>Port</c> in <paramref name="config"/>, or 22.</summary>
    internal static int ConfiguredPort(string config)
    {
        foreach (var line in SplitLines(config))
        {
            if (IsMatchLine(line))
            {
                break; // Port is global-only; anything after a Match belongs to the block
            }

            var parts = line.Trim().Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 2 && parts[0].Equals("Port", StringComparison.OrdinalIgnoreCase)
                && int.TryParse(parts[1].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port)
                && port is > 0 and <= 65535)
            {
                return port;
            }
        }

        return DefaultPort;
    }

    /// <summary>
    /// The global access-list lines of <paramref name="config"/> (before the first <c>Match</c>, outside the managed
    /// block), trimmed: <c>AllowUsers</c>/<c>AllowGroups</c>, which the block overrides for the agent, and
    /// <c>DenyUsers</c>/<c>DenyGroups</c>, which it cannot.
    /// </summary>
    internal static (IReadOnlyList<string> Allow, IReadOnlyList<string> Deny) GlobalAccessLists(string config)
    {
        List<string> allow = [], deny = [];
        foreach (var line in SplitLines(Remove(config, out _)))
        {
            if (IsMatchLine(line))
            {
                break;
            }

            var trimmed = line.Trim();
            var keyword = trimmed.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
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

    private static bool IsMatchLine(string line)
    {
        var trimmed = line.TrimStart();
        return trimmed.StartsWith("Match", StringComparison.OrdinalIgnoreCase)
            && (trimmed.Length == 5 || char.IsWhiteSpace(trimmed[5]));
    }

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
