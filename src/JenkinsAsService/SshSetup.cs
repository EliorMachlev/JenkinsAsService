// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>What <see cref="SshSetup.Apply"/> sets up (#113, Mode = Ssh).</summary>
/// <param name="Account">The account the controller logs on as.</param>
/// <param name="AuthorizedKeys">The controller's public key(s), normalized by <see cref="SshPublicKey.Normalize"/>.</param>
/// <param name="Shell">The OpenSSH default shell to set, or null to leave it as it is.</param>
/// <param name="Firewall">Whether to open the sshd port in Windows Firewall.</param>
/// <param name="JavaPath">The folder holding <c>java.exe</c>, or null to look in the machine JAVA_HOME and Path.</param>
/// <param name="SkipVerification">Skip <see cref="SshSetupVerifier"/>'s port and <c>java.exe</c> checks.</param>
/// <param name="Port">The port sshd is to listen on, or null to leave it (or the one an earlier run set).</param>
/// <param name="FirewallRemote">
/// The addresses the firewall rule admits (<see cref="SshFirewallRemote.Normalize"/>), or null for any address on the
/// Domain and Private profiles only.
/// </param>
internal sealed record SshSetupOptions(SshAgentAccount Account, string AuthorizedKeys, SshShell? Shell, bool Firewall,
    string? JavaPath = null, bool SkipVerification = false, int? Port = null, string? FirewallRemote = null);

/// <summary>
/// Sets up this machine as an SSH agent (#113): the OpenSSH Server capability and its <c>sshd</c> service, the agent
/// account, the controller's key, the agent-only <c>Match</c> block in <c>sshd_config</c>, the firewall and the default
/// shell. Every step is idempotent, so the installer and an operator can re-run it to change the key, the account or
/// the shell. The machine-facing work goes through <see cref="ISshHost"/>, so the order and the failure handling are
/// tested off Windows.
/// </summary>
internal static class SshSetup
{
    /// <summary>The Windows Firewall rule this setup owns (created, replaced and removed by name).</summary>
    internal const string FirewallRuleName = "JenkinsAsService SSH agent";

    /// <summary>The proposed <c>sshd_config</c>, next to it, validated with <c>sshd -t</c> before it replaces it.</summary>
    internal const string CandidateSuffix = ".jenkinsasservice.new";

    /// <summary>The <c>sshd_config</c> as it was before the last change.</summary>
    internal const string BackupSuffix = ".jenkinsasservice.bak";

    internal const string SshdConfigFileName = "sshd_config";

    /// <summary>
    /// Runs every step. False (with the reason logged) at the first that fails; later steps do not run. The new
    /// sshd_config is checked before anything is written, and a failure after the first write puts the keys file,
    /// sshd_config and the firewall rules back as they were (<see cref="SshSetupSnapshot"/>), so a failed re-run leaves a
    /// working setup working. The default shell is set last, once the checks passed.
    /// </summary>
    internal static bool Apply(SshSetupOptions options, ISshHost host, Action<string> log)
    {
        if (!EnsureServer(host, log) || EnsureAccount(options.Account, host, log) is not { } account)
        {
            return false;
        }

        options = options with { Account = account };

        var configPath = Path.Join(host.ConfigDirectory, SshdConfigFileName);
        var config = host.ReadText(configPath);
        if (config is null)
        {
            log($"Error: {configPath} does not exist, although sshd has started; sshd creates it on its first start. "
                + "Start the sshd service once by hand and run setup-ssh again.");
            return false;
        }

        if (options.Port is { } port && SshdConfigEditor.ListenAddressesOffPort(config, port) is { Count: > 0 } fixedPorts)
        {
            log($"Error: {configPath} has {string.Join("; ", fixedPorts)}, where sshd listens whatever its Port says, so "
                + $"--port {port} cannot take effect. Remove the port from that line, or leave --port out.");
            return false;
        }

        var updated = SshdConfigEditor.Apply(config, options.Account.MatchPattern, options.Port);
        if (updated != config && !StageConfig(host, configPath, updated, log))
        {
            return false;
        }

        _ = SshSetupSnapshot.Take(host, SshSetupSnapshot.Kind.Run);
        bool ok;
        try
        {
            ok = ApplyChanges(options, host, log, configPath, config, updated);
        }
        catch (SystemException ex) // IO, access, service manager and Win32 failures; the log names the step
        {
            log($"Error: {ex.Message}");
            ok = false;
        }

        if (ok)
        {
            SshSetupSnapshot.Discard(host, SshSetupSnapshot.Kind.Run);
            return true;
        }

        log("Putting back the keys file, sshd_config and the firewall rules as they were before this run...");
        log(SshSetupSnapshot.Restore(host, SshSetupSnapshot.Kind.Run, log)
            ? "Put back: the setup is as it was before this run."
            : $"Warning: not everything could be put back; the copies stay in {host.ConfigDirectory} "
                + $"(*.jenkinsasservice.undo, listed in {SshSetupSnapshot.MarkerName(SshSetupSnapshot.Kind.Run)}).");
        return false;
    }

    /// <summary><see cref="Apply"/>'s writes and checks, once the new sshd_config (<paramref name="updated"/>) is staged.</summary>
    private static bool ApplyChanges(SshSetupOptions options, ISshHost host, Action<string> log, string configPath,
        string config, string updated)
    {
        var keysPath = Path.Join(host.ConfigDirectory, SshdConfigEditor.AuthorizedKeysFileName);
        host.WriteAuthorizedKeys(keysPath, options.AuthorizedKeys, options.Account);
        var keyCount = options.AuthorizedKeys.Count(c => c == '\n');
        log($"Wrote {keyCount} public key(s) to {keysPath} (readable by {options.Account.QualifiedName}, "
            + "writable by SYSTEM and Administrators only).");

        if (updated != config)
        {
            if (!SwapConfig(host, configPath, log))
            {
                return false;
            }

            log($"Updated {configPath}: public-key-only logon for {options.Account.MatchPattern}, forwarding off"
                + (SshdConfigEditor.ManagedPort(updated) is { } managed
                    ? $"; sshd listens on port {managed} (for every SSH user of this machine)."
                    : "."));
        }
        else
        {
            log($"{configPath} already has the agent block for {options.Account.MatchPattern}.");
        }

        var (allowLists, denyLists) = SshdConfigEditor.GlobalAccessLists(updated);
        if (allowLists.Count > 0)
        {
            log($"sshd_config limits SSH logons ({string.Join("; ", allowLists)}); the agent block lets "
                + $"{options.Account.MatchPattern} in regardless, with its key only.");
        }

        if (denyLists.Count > 0)
        {
            log($"Warning: sshd_config has {string.Join("; ", denyLists)}, which the agent block cannot override; make "
                + $"sure it does not name {options.Account.MatchPattern} or one of its groups.");
        }

        // The ports from sshd itself where it can say (it follows ListenAddress host:port and Include), so the rule
        // opens what sshd listens on; sshd_config's global section otherwise.
        var effective = host.EffectiveConfig(configPath, options.Account.MatchPattern, out var effectiveError);
        if (effective is null && !host.RunsAsSystem && SshSetupVerifier.NeedsSystemToResolveGroups(effectiveError))
        {
            // An elevated administrator gets "ga_init, unable to resolve user" where SYSTEM (the installer) does not.
            log("sshd -T needs SYSTEM to look up the account's groups; running it through a one-time scheduled task.");
            effective = host.EffectiveConfigAsSystem(options.Account.MatchPattern, out effectiveError);
            effectiveError = effective is null ? $"as SYSTEM: {effectiveError}" : null;
        }

        var ports = effective is not null && SshEffectiveConfig.Parse(effective).ListenPorts() is { Count: > 0 } listening
            ? listening
            : SshdConfigEditor.ConfiguredPorts(updated);
        if (!ApplyFirewall(options, ports, host, log)
            || !SshSetupVerifier.Verify(options, host, keysPath, effective, effectiveError, ports, log))
        {
            return false;
        }

        ApplyShell(options.Shell, host, log);
        log($"SSH agent ready: the controller logs on as {options.Account.QualifiedName} on port "
            + $"{options.Port?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? string.Join(",", ports)} with its private key.");
        return true;
    }

    /// <summary>
    /// The rule <see cref="FirewallRuleName"/> for <paramref name="ports"/>, or none with <c>--firewall false</c>; and
    /// with <c>--firewall &lt;addresses&gt;</c>, OpenSSH's own rule disabled, since it admits every address to port 22.
    /// Each change is written to <see cref="SshFirewallState"/> as it is made.
    /// </summary>
    private static bool ApplyFirewall(SshSetupOptions options, IReadOnlyList<int> ports, ISshHost host, Action<string> log)
    {
        var state = SshFirewallState.Read(host);
        if (!options.Firewall)
        {
            if (host.RemoveFirewallRule(FirewallRuleName, out var removeError))
            {
                log($"Windows Firewall: removed the rule '{FirewallRuleName}' an earlier run added (--firewall false).");
            }
            else if (removeError is not null)
            {
                log($"Error: {removeError}");
                return false;
            }

            state = state with { Ports = [], Remote = null };
            SshFirewallState.Write(host, state);
            return !state.DisabledStockRule || SetStockRule(host, state, disable: false, log);
        }

        var portList = string.Join(",", ports);
        host.SetFirewallRule(FirewallRuleName, ports, options.FirewallRemote);
        state = state with { Ports = ports, Remote = options.FirewallRemote };
        SshFirewallState.Write(host, state);
        log(options.FirewallRemote is { } remote
            ? $"Windows Firewall: inbound TCP {portList} allowed from {remote} only (rule '{FirewallRuleName}')."
            : $"Windows Firewall: inbound TCP {portList} allowed on the Domain and Private network profiles (rule "
                + $"'{FirewallRuleName}'); on a Public network, give the controller's address (--firewall <address>).");
        if (options.FirewallRemote is not null)
        {
            return SetStockRule(host, state, disable: true, log) && NoOtherAllowRule(options.FirewallRemote, ports, host, log);
        }

        return !state.DisabledStockRule || SetStockRule(host, state, disable: false, log);
    }

    /// <summary>
    /// With <c>--firewall &lt;addresses&gt;</c>: true when no other enabled allow rule admits TCP to sshd's ports, so
    /// the addresses given are the only ones that reach it. Rules setup-ssh did not make are not changed; one found
    /// fails the run, naming it, and the way on.
    /// </summary>
    private static bool NoOtherAllowRule(string remote, IReadOnlyList<int> ports, ISshHost host, Action<string> log)
    {
        var others = host.OtherAllowRules(ports, out var error);
        if (others is null)
        {
            log($"Error: --firewall {remote} is to limit sshd to those addresses, but whether other rules admit more could "
                + $"not be checked: {error}");
            return false;
        }

        if (others.Count == 0)
        {
            return true;
        }

        log($"Error: --firewall {remote} is to limit sshd to those addresses, but other enabled Windows Firewall rules "
            + $"also admit TCP {string.Join(",", ports)}: '{string.Join("', '", others)}'. setup-ssh does not change rules "
            + "it did not make: disable or narrow them (Disable-NetFirewallRule -DisplayName '<name>') and run it again, or "
            + "run it with --firewall true to let every address on the Domain and Private networks in.");
        return false;
    }

    /// <summary>
    /// Disables <see cref="SshFirewallState.StockRuleId"/> when it is enabled (recorded first, so a failure part-way is
    /// still undone), or enables it again when setup-ssh disabled it. False, logged, when that could not be done.
    /// </summary>
    private static bool SetStockRule(ISshHost host, SshFirewallState state, bool disable, Action<string> log)
    {
        const string Stock = SshFirewallState.StockRuleId;
        var enabled = host.FirewallRuleEnabled(Stock, out var readError);
        if (readError is not null)
        {
            log($"Error: {readError}");
            return false;
        }

        if (disable)
        {
            if (enabled != true)
            {
                return true; // none, or disabled by someone else, who then also enables it
            }

            SshFirewallState.Write(host, state with { DisabledStockRule = true });
            if (host.EnableFirewallRule(Stock, enabled: false) is { } disableError)
            {
                log($"Error: OpenSSH's own firewall rule '{Stock}' admits every address to port 22, and it could not be "
                    + $"disabled, so --firewall could not limit sshd to the addresses given: {disableError}");
                return false;
            }

            log($"Windows Firewall: disabled OpenSSH's own rule '{Stock}', which admits every address to port 22, so only "
                + "the addresses given reach sshd; this applies to every SSH user of this machine. remove-ssh, or a run "
                + "without --firewall addresses, enables it again.");
            return true;
        }

        if (enabled == false && host.EnableFirewallRule(Stock, enabled: true) is { } enableError)
        {
            log($"Error: OpenSSH's own firewall rule '{Stock}', which setup-ssh disabled, could not be enabled again: {enableError}");
            return false;
        }

        if (enabled == false)
        {
            log($"Windows Firewall: enabled OpenSSH's own rule '{Stock}' again, which setup-ssh had disabled.");
        }

        // A rule that is gone (with the capability) has nothing left to enable.
        SshFirewallState.Write(host, state with { DisabledStockRule = false });
        return true;
    }

    /// <summary>
    /// Makes Windows Firewall what <paramref name="target"/> says setup-ssh had set: its rule as recorded there, or none,
    /// and OpenSSH's stock rule disabled only if setup-ssh had disabled it. <see cref="SshFirewallState"/> is updated to
    /// match. False, logged, when a step failed.
    /// </summary>
    internal static bool RestoreFirewall(ISshHost host, SshFirewallState target, Action<string> log)
    {
        var current = SshFirewallState.Read(host);
        var rule = current;
        var ok = true;
        if (target.HasRule)
        {
            // Always set again: the state file records what setup-ssh meant, not what the rule is now, and a rule
            // that exists may still be the unrestricted one a failed run left. Setting it replaces it either way.
            host.SetFirewallRule(FirewallRuleName, target.Ports, target.Remote);
            log($"Put back the Windows Firewall rule '{FirewallRuleName}' as it was: inbound TCP "
                + $"{string.Join(",", target.Ports)} from {target.Remote ?? "any address (Domain and Private profiles)"}.");

            rule = target;
        }
        else if (host.RemoveFirewallRule(FirewallRuleName, out var removeError))
        {
            log($"Removed the Windows Firewall rule '{FirewallRuleName}'.");
            rule = target;
        }
        else if (removeError is not null)
        {
            log($"Error: {removeError}");
            ok = false;
        }
        else
        {
            rule = target;
        }

        var state = rule with { DisabledStockRule = current.DisabledStockRule };
        SshFirewallState.Write(host, state);
        if (current.DisabledStockRule != target.DisabledStockRule)
        {
            ok &= SetStockRule(host, state, disable: target.DisabledStockRule, log);
        }

        return ok;
    }

    /// <summary>
    /// The installer's rollback snapshot (<c>remove-ssh --snapshot</c>, before SetupSsh): <see cref="SshSetupSnapshot"/>
    /// of <see cref="SshSetupSnapshot.Kind.Install"/>.
    /// </summary>
    internal static bool Snapshot(ISshHost host, Action<string> log)
    {
        log(SshSetupSnapshot.Take(host, SshSetupSnapshot.Kind.Install)
            ? $"Saved sshd_config, the keys file and the firewall state in {host.ConfigDirectory} for a rollback."
            : "No sshd_config, keys file or firewall state of setup-ssh's yet: a rollback removes what setup-ssh adds.");
        return true;
    }

    /// <summary>
    /// The installer's rollback of SetupSsh (<c>remove-ssh --rollback</c>): the snapshot taken before it put back, so a
    /// setup made earlier stays; without one, <see cref="Remove"/>. The account, the capability and the shell stay,
    /// as on a default uninstall, and <see cref="SshSetupRecord"/> keeps what setup-ssh added there.
    /// </summary>
    internal static bool Rollback(ISshHost host, Action<string> log) =>
        SshSetupSnapshot.Exists(host, SshSetupSnapshot.Kind.Install)
            ? SshSetupSnapshot.Restore(host, SshSetupSnapshot.Kind.Install, log)
            : Remove(host, log);

    /// <summary>
    /// The end of a successful install (<c>remove-ssh --discard-snapshot</c>, a commit action): the snapshot
    /// <see cref="Snapshot"/> took is no longer needed, so the copies of the old keys file and sshd_config go.
    /// </summary>
    internal static bool DiscardSnapshot(ISshHost host, Action<string> log)
    {
        if (SshSetupSnapshot.Exists(host, SshSetupSnapshot.Kind.Install))
        {
            SshSetupSnapshot.Discard(host, SshSetupSnapshot.Kind.Install);
            log($"Deleted the rollback copies in {host.ConfigDirectory}: the install succeeded.");
        }

        return true;
    }

    /// <summary>
    /// Undoes <see cref="Apply"/>'s changes to sshd: the <c>Match</c> block, the keys file and the firewall rule. The
    /// account, the OpenSSH capability and the default shell stay unless <paramref name="options"/> asks, and then
    /// only what <see cref="SshSetupRecord"/> says setup-ssh itself added or changed: an account can own files and
    /// other users may rely on the other two. False when a step could not be done (the record is then kept, so a
    /// re-run can finish it).
    /// </summary>
    internal static bool Remove(ISshHost host, Action<string> log, SshRemoveOptions? options = null)
    {
        options ??= SshRemoveOptions.None;
        var ok = true;
        var configPath = Path.Join(host.ConfigDirectory, SshdConfigFileName);
        if (host.ReadText(configPath) is { } config)
        {
            var updated = SshdConfigEditor.Remove(config, out var removed);
            if (removed)
            {
                ok = ReplaceConfig(host, configPath, updated, log);
                if (ok)
                {
                    log($"Removed the JenkinsAsService agent block from {configPath}.");
                }
            }
        }

        var keysPath = Path.Join(host.ConfigDirectory, SshdConfigEditor.AuthorizedKeysFileName);
        if (host.DeleteFile(keysPath))
        {
            log($"Deleted {keysPath}.");
        }

        ok &= RestoreFirewall(host, SshFirewallState.Empty, log);
        SshSetupSnapshot.Discard(host, SshSetupSnapshot.Kind.Install);
        SshSetupSnapshot.Discard(host, SshSetupSnapshot.Kind.Run);

        // The record keeps what setup-ssh added and is still in place, whether or not this run was asked to undo it:
        // a rollback or a plain uninstall must not forget it, or a later install would find the capability or the
        // account already there, count it as the machine's own, and never offer to remove it.
        var recordPath = Path.Join(host.ConfigDirectory, SshSetupRecord.FileName);
        var recordText = host.ReadText(recordPath);
        var record = SshSetupRecord.Parse(recordText);
        var extrasOk = true;
        if (options.RestoreShell)
        {
            record = RestoreShell(record, host, log);
        }

        if (options.DeleteAccount)
        {
            (record, var deleted) = DeleteAccounts(record, host, log);
            extrasOk &= deleted;
        }

        // Last: removing the capability stops sshd, after the block is out of its config.
        if (options.RemoveServer)
        {
            (record, var removedServer) = RemoveServer(record, host, log);
            extrasOk &= removedServer;
        }

        if (record.IsEmpty)
        {
            _ = host.DeleteFile(recordPath);
        }
        else if (record.Format() != recordText)
        {
            host.WriteText(recordPath, record.Format());
        }

        if (!extrasOk)
        {
            log($"{recordPath} still lists what could not be removed, so remove-ssh can be run again to finish.");
        }

        return ok && extrasOk;
    }

    private static SshSetupRecord RestoreShell(SshSetupRecord record, ISshHost host, Action<string> log)
    {
        if (record.SetShell is null)
        {
            log("OpenSSH default shell left as it is: setup-ssh did not change it.");
            return record;
        }

        var current = host.DefaultShell;
        if (!string.Equals(current, record.SetShell, StringComparison.OrdinalIgnoreCase))
        {
            log($"OpenSSH default shell left as it is ({current ?? "cmd.exe, OpenSSH's default"}): it was changed after "
                + $"setup-ssh set it to {record.SetShell}.");
        }
        else
        {
            host.DefaultShell = record.PreviousShell;
            log($"OpenSSH default shell restored to {record.PreviousShell ?? "cmd.exe (OpenSSH's default; the value is removed)"}.");
        }

        // Either way it is no longer setup-ssh's to undo.
        return record with { SetShell = null, PreviousShell = null };
    }

    private static (SshSetupRecord Record, bool Ok) DeleteAccounts(SshSetupRecord record, ISshHost host, Action<string> log)
    {
        if (record.CreatedAccounts.Count == 0)
        {
            log("No agent account deleted: setup-ssh created none (an existing account is never deleted).");
            return (record, true);
        }

        var left = new List<SshCreatedAccount>();
        foreach (var created in record.CreatedAccounts)
        {
            var user = created.User;
            if (created.Sid is null)
            {
                log($"Local user {user} not deleted: it was recorded without its SID, so it cannot be told from "
                    + "another account given the same name since. Delete it by hand if it is the agent's.");
                continue;
            }

            var current = host.LocalUserSid(user);
            if (current is null)
            {
                log($"Local user {user} is already deleted.");
                continue;
            }

            if (!string.Equals(current, created.Sid, StringComparison.OrdinalIgnoreCase))
            {
                log($"Local user {user} not deleted: it is another account ({current}) than the one setup-ssh created "
                    + $"({created.Sid}).");
                continue;
            }

            if (host.DeleteLocalUser(user, out var warning) is { } error)
            {
                log($"Error: the local user {user} could not be deleted: {error}");
                left.Add(created);
                continue;
            }

            log(warning is null
                ? $"Deleted the local user {user} that setup-ssh created, and its profile."
                : $"Deleted the local user {user} that setup-ssh created. Warning: {warning}");
        }

        return (record with { CreatedAccounts = left }, left.Count == 0);
    }

    private static (SshSetupRecord Record, bool Ok) RemoveServer(SshSetupRecord record, ISshHost host, Action<string> log)
    {
        if (!record.InstalledServer)
        {
            log("OpenSSH Server left installed: it was there before setup-ssh.");
            return (record, true);
        }

        if (host.ServerState() == SshServerState.NotInstalled)
        {
            log("OpenSSH Server is already uninstalled.");
            return (record with { InstalledServer = false }, true);
        }

        log("Removing the OpenSSH Server Windows capability that setup-ssh added (this can take several minutes)...");
        if (host.RemoveServer() is { } error)
        {
            log($"Error: the OpenSSH Server capability could not be removed: {error}");
            return (record, false);
        }

        log("OpenSSH Server removed.");
        return (record with { InstalledServer = false }, true);
    }

    /// <summary>Updates <see cref="SshSetupRecord"/> on disk as soon as a change is made, so a failed run still records it.</summary>
    private static void Record(ISshHost host, Func<SshSetupRecord, SshSetupRecord> change)
    {
        var path = Path.Join(host.ConfigDirectory, SshSetupRecord.FileName);
        var before = host.ReadText(path);
        var record = change(SshSetupRecord.Parse(before));
        if (record.IsEmpty)
        {
            return; // nothing to undo, so no file: the MSI offers its uninstall choices only where there is one
        }

        var after = record.Format();
        if (after != before)
        {
            host.WriteText(path, after);
        }
    }

    private static bool EnsureServer(ISshHost host, Action<string> log)
    {
        var installed = false;
        var recorded = false;
        if (!TrustedConfigDirectory(host, log, installed))
        {
            return false;
        }

        if (host.ServerState() == SshServerState.NotInstalled)
        {
            log("Installing the OpenSSH Server Windows capability (this can take several minutes)...");
            if (host.InstallServer() is { } installError)
            {
                log($"Error: the OpenSSH Server capability could not be installed: {installError} Install it by hand "
                    + "(Settings > System > Optional features, or Add-WindowsCapability -Online -Name "
                    + "OpenSSH.Server~~~~0.0.1.0) and run setup-ssh again.");
                return false;
            }

            log("OpenSSH Server installed.");
            installed = true;

            // Recorded at once, so a start that fails next still leaves it to remove-ssh (a later run finds the
            // capability installed and cannot tell). sshd creates %ProgramData%\ssh on its first start; it is made
            // here first, with exactly the owner and DACL sshd gives it (and checks when it finds it there).
            if (host.CreateConfigDirectory() is { } directoryError)
            {
                log($"Warning: {host.ConfigDirectory} could not be created ahead of sshd ({directoryError}); the "
                    + "install is recorded once sshd has started.");
            }

            // Checked again: it may have been made by someone else between the first check and the creation.
            if (!TrustedConfigDirectory(host, log, installed))
            {
                return false;
            }

            recorded = TryRecordInstalledServer(host);
        }

        // Started now so that a first start creates sshd_config and the host keys before the block is written.
        if (host.StartServer() is { } startError)
        {
            log($"Error: the sshd service could not be set to start automatically and started: {startError}");
            if (installed && !recorded && !TryRecordInstalledServer(host))
            {
                log($"Warning: this run added the OpenSSH Server capability, but {host.ConfigDirectory} does not exist "
                    + "to record it in, so remove-ssh will not remove it. Remove it by hand if it is not wanted.");
            }

            return false;
        }

        log("sshd service: automatic start, running.");
        if (!TrustedConfigDirectory(host, log, installed && !recorded))
        {
            return false;
        }

        // Written once sshd has started, which creates %ProgramData%\ssh; every run writes it, so the MSI can tell.
        Record(host, r => installed ? r with { InstalledServer = true } : r);
        return true;
    }

    /// <summary>False (with the error logged) when %ProgramData%\ssh exists but is not safe to write into.</summary>
    private static bool TrustedConfigDirectory(ISshHost host, Action<string> log, bool unrecordedInstall)
    {
        if (host.ConfigDirectoryProblem() is not { } problem)
        {
            return true;
        }

        log($"Error: {host.ConfigDirectory} is not safe to write into: {problem} sshd would read its configuration and "
            + "keys from there too. Delete the folder (or give it to Administrators with SYSTEM and Administrators as "
            + "its only writers) and run setup-ssh again.");
        if (unrecordedInstall)
        {
            log("Warning: this run added the OpenSSH Server capability but did not record it, so remove-ssh will not "
                + "remove it. Remove it by hand if it is not wanted.");
        }

        return false;
    }

    private static bool TryRecordInstalledServer(ISshHost host)
    {
        try
        {
            Record(host, r => r with { InstalledServer = true });
            return true;
        }
        catch (Exception ex) when (ex is DirectoryNotFoundException)
        {
            return false;
        }
    }

    /// <summary>The account to set up, under the name sshd matches; null (with the reason logged) when it cannot be.</summary>
    private static SshAgentAccount? EnsureAccount(SshAgentAccount account, ISshHost host, Action<string> log)
    {
        if (host.AccountExists(account))
        {
            log($"Agent account {account.QualifiedName} exists.");
            var named = account.WithWindowsName(host.AccountWindowsName(account));
            if (!string.Equals(named.QualifiedName, account.QualifiedName, StringComparison.OrdinalIgnoreCase))
            {
                log($"Using {named.QualifiedName}, the name Windows gives {account.QualifiedName}: sshd matches the "
                    + "logon name, which carries the domain's NetBIOS name.");
            }

            return named;
        }

        if (!account.IsLocal)
        {
            log($"Error: the account {account.QualifiedName} was not found. A domain account must exist already; "
                + "only a local account is created.");
            return null;
        }

        var error = host.CreateLocalUser(account.User, out var sid);

        // Only an account this call created is recorded (by its SID, so remove-ssh never deletes a namesake), and
        // it is recorded even when a later step of the creation failed and it could not be deleted again.
        if (sid is not null)
        {
            Record(host, r => r with
            {
                CreatedAccounts =
                [
                    .. r.CreatedAccounts.Where(a => !string.Equals(a.User, account.User, StringComparison.OrdinalIgnoreCase)),
                    new SshCreatedAccount(account.User, sid),
                ],
            });
        }

        if (error is not null)
        {
            log($"Error: the local user {account.User} could not be created: {error}");
            return null;
        }

        // The password is random and never shown: sshd logs a key-authenticated user on without one (S4U).
        log($"Created the local user {account.User} (member of Users, random password that is not stored; "
            + "it logs on with the controller's key only).");
        return account;
    }

    /// <summary>Validates <paramref name="text"/> with <c>sshd -t</c> next to the live file, swaps it in and restarts sshd.</summary>
    internal static bool ReplaceConfig(ISshHost host, string configPath, string text, Action<string> log) =>
        StageConfig(host, configPath, text, log) && SwapConfig(host, configPath, log);

    /// <summary>Writes <paramref name="text"/> beside the live file and checks it with <c>sshd -t</c>; deleted when rejected.</summary>
    private static bool StageConfig(ISshHost host, string configPath, string text, Action<string> log)
    {
        var candidate = configPath + CandidateSuffix;
        host.WriteText(candidate, text);
        if (host.ValidateConfig(candidate) is { } problem)
        {
            host.DeleteFile(candidate);
            log($"Error: sshd -t rejected the updated {configPath}, so it was left unchanged: {problem}");
            return false;
        }

        return true;
    }

    /// <summary>Swaps the staged file in (the old one kept as the backup) and restarts sshd.</summary>
    private static bool SwapConfig(ISshHost host, string configPath, Action<string> log)
    {
        host.ReplaceFile(configPath + CandidateSuffix, configPath, configPath + BackupSuffix);
        if (host.RestartServer() is { } restartError)
        {
            log($"Error: {configPath} was updated (the previous one is {configPath}{BackupSuffix}), but sshd could not "
                + $"be restarted to load it: {restartError}");
            return false;
        }

        return true;
    }

    private static void ApplyShell(SshShell? shell, ISshHost host, Action<string> log)
    {
        var current = host.DefaultShell;
        if (shell is null)
        {
            log($"OpenSSH default shell left as it is: {current ?? "cmd.exe (OpenSSH's default)"}.");
            return;
        }

        // cmd is OpenSSH's own default, so an unset value already means cmd: nothing is written for it.
        if (current is null && shell.IsCmd)
        {
            log("OpenSSH default shell: cmd.exe (OpenSSH's default; nothing written).");
            return;
        }

        if (string.Equals(current, shell.Path, StringComparison.OrdinalIgnoreCase))
        {
            log($"OpenSSH default shell already {shell.Path}.");
            return;
        }

        host.DefaultShell = shell.Path;
        // The first value replaced is the one to put back; a later run only updates what setup-ssh last wrote.
        Record(host, r => r.SetShell is null ? r with { SetShell = shell.Path, PreviousShell = current } : r with { SetShell = shell.Path });
        log(current is null
            ? $"OpenSSH default shell set to {shell.Path} (applies to every SSH user of this machine)."
            : $"OpenSSH default shell changed from {current} to {shell.Path} (applies to every SSH user of this machine).");
    }
}

/// <summary>
/// The OpenSSH default shell (<c>HKLM\SOFTWARE\OpenSSH\DefaultShell</c>): <c>cmd</c>, <c>powershell</c> (Windows
/// PowerShell), <c>pwsh</c> (PowerShell 7) or a full path to an .exe. cmd is the installer's default: the SSH Build
/// Agents plugin's launch command (<c>cd "dir" &amp;&amp; java ...</c>) is written for it, and Windows PowerShell 5.1 has no
/// <c>&amp;&amp;</c>.
/// </summary>
internal sealed record SshShell(string Path, bool IsCmd)
{
    internal const string Names = "cmd, powershell, pwsh, or the full path to an .exe";

    /// <summary>
    /// The shell <paramref name="value"/> names, or null with the reason in <paramref name="error"/>. Paths are built
    /// from <paramref name="systemRoot"/> and <paramref name="programFiles"/> as sshd (a 64-bit process) sees them.
    /// </summary>
    internal static SshShell? Resolve(string value, string systemRoot, string programFiles, Func<string, bool> fileExists,
        out string? error)
    {
        error = null;
        var name = value.Trim().Trim('"').Trim();
        var path = name.ToLowerInvariant() switch
        {
            "cmd" or "cmd.exe" => System.IO.Path.Join(systemRoot, "System32", "cmd.exe"),
            "powershell" or "powershell.exe" => System.IO.Path.Join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
            "pwsh" or "pwsh.exe" => System.IO.Path.Join(programFiles, "PowerShell", "7", "pwsh.exe"),
            _ => name,
        };

        if (!System.IO.Path.IsPathFullyQualified(path) || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            error = $"--shell '{name}': expected {Names}.";
            return null;
        }

        if (!fileExists(path))
        {
            error = $"--shell '{name}': {path} does not exist.";
            return null;
        }

        var isCmd = string.Equals(path, System.IO.Path.Join(systemRoot, "System32", "cmd.exe"), StringComparison.OrdinalIgnoreCase);
        return new SshShell(path, isCmd);
    }
}

/// <summary>
/// The addresses <c>setup-ssh --firewall &lt;addresses&gt;</c> limits the firewall rule to: netsh's <c>remoteip</c>, as a
/// comma-separated list of IP addresses, subnets (<c>10.0.0.0/24</c>), ranges (<c>10.0.0.5-10.0.0.9</c>) and the
/// keyword <c>LocalSubnet</c>. Each entry is parsed, since the list goes onto netsh's command line.
/// </summary>
internal static class SshFirewallRemote
{
    /// <summary>The list, normalized (no spaces), null for a blank one, or null with the reason in <paramref name="error"/>.</summary>
    internal static string? Normalize(string? text, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        var entries = text.Split(',', StringSplitOptions.TrimEntries);
        foreach (var entry in entries)
        {
            if (!IsEntry(entry))
            {
                error = $"'{entry}' is not an IP address, a subnet (10.0.0.0/24), a range "
                    + "(10.0.0.5-10.0.0.9) or LocalSubnet.";
                return null;
            }
        }

        return string.Join(",", entries.Select(e => e.Equals("LocalSubnet", StringComparison.OrdinalIgnoreCase) ? "LocalSubnet" : e));
    }

    private static bool IsEntry(string entry)
    {
        if (entry.Equals("LocalSubnet", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (entry.Split('/') is [var network, var prefix])
        {
            return System.Net.IPAddress.TryParse(network, out var ip) && IsLiteral(network)
                && int.TryParse(prefix, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var bits)
                && bits <= (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128);
        }

        if (entry.Split('-') is [var first, var last])
        {
            return System.Net.IPAddress.TryParse(first, out var a) && System.Net.IPAddress.TryParse(last, out var b)
                && IsLiteral(first) && IsLiteral(last) && a.AddressFamily == b.AddressFamily;
        }

        return System.Net.IPAddress.TryParse(entry, out _) && IsLiteral(entry);
    }

    // IPAddress.TryParse also takes "10", "0x0a.1" and a scope id ("fe80::1%eth0"); netsh wants the plain forms.
    private static bool IsLiteral(string text) =>
        text.Length > 0 && text.All(c => char.IsAsciiHexDigit(c) || c is '.' or ':')
        && (text.Contains(':', StringComparison.Ordinal) || text.Count(c => c == '.') == 3)
        && (text.Contains(':', StringComparison.Ordinal) || text.All(c => char.IsAsciiDigit(c) || c == '.'));
}

/// <summary>The machine-facing half of <see cref="SshSetup"/>; a seam so it is testable off Windows.</summary>
internal interface ISshHost
{
    /// <summary><c>%ProgramData%\ssh</c>: sshd_config, host keys, and the installer's keys file.</summary>
    string ConfigDirectory { get; }

    SshServerState ServerState();

    /// <summary>Adds the OpenSSH Server capability. Null on success, else the reason.</summary>
    string? InstallServer();

    /// <summary>Sets <c>sshd</c> to start automatically and starts it. Null on success, else the reason.</summary>
    string? StartServer();

    /// <summary>Restarts <c>sshd</c> so it reads its config again. Null on success, else the reason.</summary>
    string? RestartServer();

    bool AccountExists(SshAgentAccount account);

    /// <summary>
    /// The existing account's name as Windows gives it from its SID (<c>DOMAIN\user</c>, NetBIOS domain), or null
    /// when it cannot be looked up.
    /// </summary>
    string? AccountWindowsName(SshAgentAccount account);

    /// <summary>
    /// Deletes a local user and its profile. Null on success (also when it no longer exists), else the reason; a
    /// profile that could not be deleted is a <paramref name="warning"/>.
    /// </summary>
    string? DeleteLocalUser(string user, out string? warning);

    /// <summary>Stops <c>sshd</c> and removes the OpenSSH Server capability. Null on success, else the reason.</summary>
    string? RemoveServer();

    /// <summary>
    /// Creates <see cref="ConfigDirectory"/> as sshd's first start would (owner Administrators; SYSTEM and Administrators
    /// full, Authenticated Users read), when it is missing. Null on success or when it exists, else the reason.
    /// </summary>
    string? CreateConfigDirectory();

    /// <summary>
    /// Null when <see cref="ConfigDirectory"/> is missing or safe to write into as SYSTEM: not a link, owned by SYSTEM,
    /// Administrators or TrustedInstaller, and writable by no one else. Otherwise the reason (a local user can create
    /// folders in %ProgramData%, so one may have made it before OpenSSH was installed).
    /// </summary>
    string? ConfigDirectoryProblem();

    /// <summary>
    /// Creates a local user with a random password that never expires, in Users. Null on success, else the reason.
    /// <paramref name="sid"/> is the new account's SID whenever this call created it and left it in place (also with
    /// an error, when a later step failed and it could not be deleted again); null when it created none.
    /// </summary>
    string? CreateLocalUser(string user, out string? sid);

    /// <summary>The local user's SID (<c>S-1-5-...</c>), or null when there is no such user.</summary>
    string? LocalUserSid(string user);

    /// <summary>The file's text, or null when it does not exist.</summary>
    string? ReadText(string path);

    /// <summary>Writes UTF-8 without a byte-order mark (sshd reads it as plain ASCII).</summary>
    void WriteText(string path, string text);

    /// <summary>Writes the keys file with a DACL sshd accepts: SYSTEM and Administrators full, <paramref name="reader"/> read.</summary>
    void WriteAuthorizedKeys(string path, string text, SshAgentAccount reader);

    /// <summary>True when the file existed and was deleted.</summary>
    bool DeleteFile(string path);

    /// <summary>Replaces <paramref name="destination"/> with <paramref name="source"/>, keeping its DACL and a backup.</summary>
    void ReplaceFile(string source, string destination, string backup);

    /// <summary><c>sshd -t -f <paramref name="configPath"/></c>: null when valid, else sshd's message.</summary>
    string? ValidateConfig(string configPath);

    /// <summary>
    /// Creates or replaces the inbound TCP allow rule <paramref name="name"/> for <paramref name="ports"/>: from
    /// <paramref name="remote"/> on every profile, or from anywhere on the Domain and Private profiles when it is null.
    /// </summary>
    void SetFirewallRule(string name, IReadOnlyList<int> ports, string? remote);

    /// <summary>
    /// True when the rule existed and was removed; false when there was none, or (with the reason in
    /// <paramref name="error"/>) when it is still there.
    /// </summary>
    bool RemoveFirewallRule(string name, out string? error);

    /// <summary>
    /// Whether the firewall rule whose name (ID, not display name) is <paramref name="id"/> is enabled: null when there
    /// is no such rule, or (with the reason in <paramref name="error"/>) when it could not be read.
    /// </summary>
    bool? FirewallRuleEnabled(string id, out string? error);

    /// <summary>Enables or disables the firewall rule <paramref name="id"/>. Null on success, else the reason.</summary>
    string? EnableFirewallRule(string id, bool enabled);

    /// <summary>Copies a file over <paramref name="destination"/> with its DACL and owner.</summary>
    void CopyFile(string source, string destination);

    /// <summary><c>HKLM\SOFTWARE\OpenSSH\DefaultShell</c>, null when unset.</summary>
    string? DefaultShell { get; set; }

    /// <summary>
    /// Whether the firewall rule whose display name is <paramref name="name"/> exists: null, with the reason in
    /// <paramref name="error"/>, when that could not be found out (a lookup that failed is not an absent rule).
    /// </summary>
    bool? FirewallRuleExists(string name, out string? error);

    /// <summary>
    /// The display names of the enabled inbound allow rules other than <see cref="SshSetup.FirewallRuleName"/> that
    /// admit TCP to one of <paramref name="ports"/> (or to every port) for sshd: no program or sshd.exe, no service or
    /// sshd. Null, with the reason in <paramref name="error"/>, when the rules could not be read.
    /// </summary>
    IReadOnlyList<string>? OtherAllowRules(IReadOnlyList<int> ports, out string? error);

    /// <summary>
    /// <c>sshd -T -f <paramref name="configPath"/> -C user=<paramref name="user"/>,...</c>: the settings that apply to a
    /// logon as that user, or null with sshd's message in <paramref name="error"/>.
    /// </summary>
    string? EffectiveConfig(string configPath, string user, out string? error);

    /// <summary>
    /// <see cref="EffectiveConfig"/> of <see cref="ConfigDirectory"/>'s sshd_config, run as SYSTEM for an elevated
    /// administrator (<see cref="SshdSystemCheck"/>).
    /// </summary>
    string? EffectiveConfigAsSystem(string user, out string? error);

    /// <summary>
    /// True when this process runs as LocalSystem. <c>sshd -T</c> resolves an account's groups (for sshd_config's
    /// <c>Match Group</c> lines; Windows ships one) with an S4U logon only SYSTEM may make.
    /// </summary>
    bool RunsAsSystem { get; }

    /// <summary>
    /// Connects to <paramref name="address"/>:<paramref name="port"/>, retrying for up to <paramref name="wait"/>, and
    /// returns the server's <c>SSH-</c> identification line, or null with the reason in <paramref name="error"/>.
    /// </summary>
    string? ReadBanner(string address, int port, TimeSpan wait, out string? error);

    bool FileExists(string path);

    /// <summary>A machine-level environment variable, as a new logon session gets it; null when unset.</summary>
    string? MachineVariable(string name);
}
