// Copyright (c) 2024 All rights reserved

using System.Globalization;

namespace JenkinsAsService;

/// <summary>
/// What <c>setup-ssh</c> set in Windows Firewall (#113), kept in <c>%ProgramData%\ssh\jenkinsasservice_firewall.txt</c>:
/// its own rule's ports and addresses, so a rollback can put an earlier rule back as it was, and whether it disabled
/// OpenSSH's stock rule, so <c>remove-ssh</c> enables exactly that again. Apart from <see cref="SshSetupRecord"/>, whose
/// presence makes the MSI offer its uninstall choices; this is undone on every removal, asked or not.
/// </summary>
/// <param name="Ports">The ports of the rule <see cref="SshSetup.FirewallRuleName"/>; empty when setup-ssh has none.</param>
/// <param name="Remote">The addresses that rule admits (on every profile), or null for any (Domain and Private).</param>
/// <param name="DisabledStockRule">setup-ssh disabled <see cref="StockRuleId"/>.</param>
internal sealed record SshFirewallState(IReadOnlyList<int> Ports, string? Remote, bool DisabledStockRule)
{
    internal const string FileName = "jenkinsasservice_firewall.txt";

    /// <summary>
    /// The rule the OpenSSH Server capability adds and enables: TCP 22 from any address on every profile, which would
    /// make <c>--firewall &lt;addresses&gt;</c> restrict nothing on the default port.
    /// </summary>
    internal const string StockRuleId = "OpenSSH-Server-In-TCP";

    internal static readonly SshFirewallState Empty = new([], null, false);

    internal bool HasRule => Ports.Count > 0;

    internal bool IsEmpty => !HasRule && !DisabledStockRule;

    internal static string PathIn(string configDirectory) => System.IO.Path.Join(configDirectory, FileName);

    internal static SshFirewallState Read(ISshHost host) => Parse(host.ReadText(PathIn(host.ConfigDirectory)));

    /// <summary>Writes the state, or deletes the file once there is nothing left to undo.</summary>
    internal static void Write(ISshHost host, SshFirewallState state)
    {
        var path = PathIn(host.ConfigDirectory);
        if (state.IsEmpty)
        {
            _ = host.DeleteFile(path);
        }
        else if (host.ReadText(path) != state.Format())
        {
            host.WriteText(path, state.Format());
        }
    }

    /// <summary>
    /// Reads <paramref name="text"/>; unreadable lines are ignored, and the addresses only as
    /// <see cref="SshFirewallRemote.Normalize"/> gives them, since they go on netsh's command line again.
    /// </summary>
    internal static SshFirewallState Parse(string? text)
    {
        var state = Empty;
        foreach (var raw in (text ?? string.Empty).Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            var equals = line.IndexOf('=', StringComparison.Ordinal);
            if (line.StartsWith('#') || equals <= 0)
            {
                continue;
            }

            var value = line[(equals + 1)..].Trim();
            state = line[..equals].Trim() switch
            {
                "Ports" => state with { Ports = ParsePorts(value) },
                "Remote" => state with { Remote = value.Length == 0 ? null : SshFirewallRemote.Normalize(value, out _) },
                "DisabledStockRule" => state with { DisabledStockRule = value == "1" },
                _ => state,
            };
        }

        return state;
    }

    internal string Format()
    {
        var lines = new List<string>
        {
            "# Written by JenkinsAsService setup-ssh: its Windows Firewall changes, undone by remove-ssh.",
            $"Ports={string.Join(",", Ports)}",
        };
        if (Remote is not null)
        {
            lines.Add($"Remote={Remote}");
        }

        if (DisabledStockRule)
        {
            lines.Add("DisabledStockRule=1");
        }

        return string.Join("\n", lines) + "\n";
    }

    private static List<int> ParsePorts(string value)
    {
        var ports = new List<int>();
        foreach (var part in value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (int.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and <= 65535)
            {
                ports.Add(port);
            }
        }

        return ports;
    }
}
