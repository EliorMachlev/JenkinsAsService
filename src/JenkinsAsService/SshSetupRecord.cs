// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// What <c>setup-ssh</c> changed beyond sshd's own files (#113), kept in
/// <c>%ProgramData%\ssh\jenkinsasservice_setup.txt</c> so that <c>remove-ssh</c>'s opt-in switches undo exactly that
/// and nothing that was there before: the OpenSSH Server capability it added, the local accounts it created, and the
/// default shell it replaced. The MSI also looks for the file to offer those switches on its Remove page.
/// </summary>
/// <param name="InstalledServer">setup-ssh added the OpenSSH Server capability.</param>
/// <param name="CreatedAccounts">The local accounts setup-ssh created, each with the SID it was created with.</param>
/// <param name="SetShell">The default shell setup-ssh wrote, or null when it never wrote one.</param>
/// <param name="PreviousShell">The default shell before setup-ssh first wrote one (null: unset, i.e. cmd).</param>
internal sealed record SshSetupRecord(bool InstalledServer, IReadOnlyList<SshCreatedAccount> CreatedAccounts, string? SetShell,
    string? PreviousShell)
{
    internal const string FileName = "jenkinsasservice_setup.txt";

    internal static readonly SshSetupRecord Empty = new(false, [], null, null);

    /// <summary>Nothing left for remove-ssh to undo: the file can go.</summary>
    internal bool IsEmpty => !InstalledServer && CreatedAccounts.Count == 0 && SetShell is null;

    /// <summary>Reads <paramref name="text"/>; null or unreadable lines give an empty record (nothing to undo).</summary>
    internal static SshSetupRecord Parse(string? text)
    {
        var record = Empty;
        foreach (var raw in (text ?? string.Empty).Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            var equals = line.IndexOf('=', StringComparison.Ordinal);
            if (line.StartsWith('#') || equals <= 0)
            {
                continue;
            }

            var value = line[(equals + 1)..].Trim();
            record = line[..equals].Trim() switch
            {
                "InstalledServer" => record with { InstalledServer = value == "1" },
                "CreatedAccount" when SshCreatedAccount.Parse(value) is { } created
                    && !record.CreatedAccounts.Any(a => string.Equals(a.User, created.User, StringComparison.OrdinalIgnoreCase))
                    => record with { CreatedAccounts = [.. record.CreatedAccounts, created] },
                "SetShell" => record with { SetShell = value.Length > 0 ? value : null },
                "PreviousShell" => record with { PreviousShell = value.Length > 0 ? value : null },
                _ => record,
            };
        }

        return record;
    }

    internal string Format()
    {
        var lines = new List<string>
        {
            "# Written by JenkinsAsService setup-ssh: what remove-ssh may undo. Delete it to keep these on uninstall.",
            $"InstalledServer={(InstalledServer ? "1" : "0")}",
        };
        lines.AddRange(CreatedAccounts.Select(a => $"CreatedAccount={a.Format()}"));
        if (SetShell is not null)
        {
            lines.Add($"SetShell={SetShell}");
            lines.Add($"PreviousShell={PreviousShell}");
        }

        return string.Join("\n", lines) + "\n";
    }
}

/// <summary>
/// A local account setup-ssh created: <c>user|S-1-5-...</c> in the record. <paramref name="Sid"/> is null for a line
/// with the name only, which remove-ssh never deletes (it cannot tell that account from a later one of that name).
/// </summary>
internal sealed record SshCreatedAccount(string User, string? Sid)
{
    internal static SshCreatedAccount? Parse(string value)
    {
        var bar = value.IndexOf('|', StringComparison.Ordinal);
        var user = (bar < 0 ? value : value[..bar]).Trim();
        var sid = bar < 0 ? null : value[(bar + 1)..].Trim();
        return user.Length == 0 ? null : new SshCreatedAccount(user, string.IsNullOrEmpty(sid) ? null : sid);
    }

    internal string Format() => Sid is null ? User : $"{User}|{Sid}";
}

/// <summary>What <c>remove-ssh</c> undoes beyond sshd's files, each only as far as <see cref="SshSetupRecord"/> allows.</summary>
/// <param name="RemoveServer">Remove the OpenSSH Server capability, if setup-ssh added it.</param>
/// <param name="RestoreShell">Put back the default shell, if setup-ssh replaced it and nobody changed it since.</param>
/// <param name="DeleteAccount">Delete the local accounts setup-ssh created, with their profiles.</param>
/// <param name="Snapshot">Installer use: only save the state a rollback restores (<see cref="SshSetup.Snapshot"/>).</param>
/// <param name="Rollback">Installer use: only restore that state (<see cref="SshSetup.Rollback"/>).</param>
/// <param name="DiscardSnapshot">Installer use: only delete that state (<see cref="SshSetup.DiscardSnapshot"/>).</param>
internal sealed record SshRemoveOptions(bool RemoveServer = false, bool RestoreShell = false, bool DeleteAccount = false,
    bool Snapshot = false, bool Rollback = false, bool DiscardSnapshot = false)
{
    internal static readonly SshRemoveOptions None = new();
}
