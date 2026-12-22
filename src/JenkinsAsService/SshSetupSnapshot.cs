// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// A copy of what <c>setup-ssh</c> replaces (#113): <c>sshd_config</c>, the keys file and
/// <see cref="SshFirewallState"/>, kept beside them under <see cref="Kind"/>'s suffix, so a failed run can put them
/// back instead of deleting a setup that worked. <see cref="SshSetup.Apply"/> takes one for itself and restores it when
/// a step after the first write fails; the MSI takes one before its SetupSsh (<c>remove-ssh --snapshot</c>) and
/// restores it on rollback (<c>remove-ssh --rollback</c>), so a failed fresh install leaves a setup made earlier by hand
/// as it was. The account, the OpenSSH capability and the default shell are not in it: <see cref="SshSetupRecord"/>
/// keeps what setup-ssh added there.
/// </summary>
internal static class SshSetupSnapshot
{
    /// <summary>Which snapshot: each has its own files, so setup-ssh's own does not replace the installer's.</summary>
    internal enum Kind
    {
        /// <summary>setup-ssh's own, for the length of one run.</summary>
        Run,

        /// <summary>The installer's, from before SetupSsh to its rollback.</summary>
        Install,
    }

    /// <summary>The <c>%ProgramData%\ssh</c> files a snapshot copies.</summary>
    internal static readonly string[] Files =
        [SshSetup.SshdConfigFileName, SshdConfigEditor.AuthorizedKeysFileName, SshFirewallState.FileName];

    /// <summary>The file naming which of <see cref="Files"/> existed; without it there is no snapshot.</summary>
    internal static string MarkerName(Kind kind) => $"jenkinsasservice_{Suffix(kind)}.txt";

    /// <summary>
    /// Copies <see cref="Files"/> that exist, after discarding an older snapshot of the same kind. False when there is
    /// nothing to keep (no <c>%ProgramData%\ssh</c> file of setup-ssh's yet): restoring then means removing.
    /// </summary>
    internal static bool Take(ISshHost host, Kind kind)
    {
        Discard(host, kind);
        var present = Files.Where(f => host.FileExists(PathOf(host, f))).ToList();
        if (present.Count == 0)
        {
            return false;
        }

        foreach (var file in present)
        {
            host.CopyFile(PathOf(host, file), CopyPath(host, file, kind));
        }

        // Last, so a snapshot cut short is not taken for a whole one.
        host.WriteText(PathOf(host, MarkerName(kind)), string.Join("\n", present) + "\n");
        return true;
    }

    /// <summary>True when a snapshot of <paramref name="kind"/> is there to restore.</summary>
    internal static bool Exists(ISshHost host, Kind kind) => host.ReadText(PathOf(host, MarkerName(kind))) is not null;

    /// <summary>
    /// Puts back the files of the snapshot: <c>sshd_config</c> (checked with <c>sshd -t</c>, then sshd restarted; one
    /// that did not exist loses only the agent block), the keys file with its DACL (deleted when it did not exist), and the firewall
    /// rule and stock rule as <see cref="SshFirewallState"/> had them. The snapshot is then discarded, unless a step
    /// failed. False (each failure logged) when something could not be put back.
    /// </summary>
    internal static bool Restore(ISshHost host, Kind kind, Action<string> log)
    {
        var present = (host.ReadText(PathOf(host, MarkerName(kind))) ?? string.Empty)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.Ordinal);
        bool Had(string file) => present.Contains(file);

        var ok = true;
        var configPath = PathOf(host, SshSetup.SshdConfigFileName);
        var current = host.ReadText(configPath);
        var previous = Had(SshSetup.SshdConfigFileName)
            ? host.ReadText(CopyPath(host, SshSetup.SshdConfigFileName, kind))
            : current is null ? null : SshdConfigEditor.Remove(current, out _);
        if (current is not null && previous is not null && previous != current)
        {
            ok = SshSetup.ReplaceConfig(host, configPath, previous, log);
            if (ok)
            {
                log($"Put back {configPath} as it was before setup-ssh.");
            }
        }

        var keysPath = PathOf(host, SshdConfigEditor.AuthorizedKeysFileName);
        var keysCopy = CopyPath(host, SshdConfigEditor.AuthorizedKeysFileName, kind);
        if (Had(SshdConfigEditor.AuthorizedKeysFileName))
        {
            // Even when the text is the same: the copy carries the DACL too, and a run for another account with the
            // same key gave that account the read access sshd checks, taking it from the account the copy names.
            host.CopyFile(keysCopy, keysPath);
            log($"Put back the public key(s) {keysPath} held before setup-ssh, with its access list.");
        }
        else if (host.DeleteFile(keysPath))
        {
            log($"Deleted {keysPath}, which setup-ssh wrote.");
        }

        var firewallCopy = Had(SshFirewallState.FileName)
            ? SshFirewallState.Parse(host.ReadText(CopyPath(host, SshFirewallState.FileName, kind)))
            : SshFirewallState.Empty;
        ok &= SshSetup.RestoreFirewall(host, firewallCopy, log);

        if (ok)
        {
            Discard(host, kind);
        }

        return ok;
    }

    /// <summary>Deletes the snapshot of <paramref name="kind"/>, if any.</summary>
    internal static void Discard(ISshHost host, Kind kind)
    {
        // The marker first: without it, copies left by a failure part-way are never restored.
        _ = host.DeleteFile(PathOf(host, MarkerName(kind)));
        foreach (var file in Files)
        {
            _ = host.DeleteFile(CopyPath(host, file, kind));
        }
    }

    private static string Suffix(Kind kind) => kind == Kind.Run ? "undo" : "rollback";

    private static string PathOf(ISshHost host, string file) => Path.Join(host.ConfigDirectory, file);

    private static string CopyPath(ISshHost host, string file, Kind kind) =>
        Path.Join(host.ConfigDirectory, $"{file}.jenkinsasservice.{Suffix(kind)}");
}
