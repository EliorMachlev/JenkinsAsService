// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>What <see cref="SshSetup.Apply"/> sets up (#113, Connection:Mode = Ssh).</summary>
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

    /// <summary>Runs every step. False (with the reason logged) at the first that fails; later steps do not run.</summary>
    internal static bool Apply(SshSetupOptions options, ISshHost host, Action<string> log)
    {
        if (!EnsureServer(host, log) || EnsureAccount(options.Account, host, log) is not { } account)
        {
            return false;
        }

        options = options with { Account = account };

        var keysPath = Path.Join(host.ConfigDirectory, SshdConfigEditor.AuthorizedKeysFileName);
        host.WriteAuthorizedKeys(keysPath, options.AuthorizedKeys, options.Account);
        var keyCount = options.AuthorizedKeys.Count(c => c == '\n');
        log($"Wrote {keyCount} public key(s) to {keysPath} (readable by {options.Account.QualifiedName}, "
            + "writable by SYSTEM and Administrators only).");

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
        if (updated != config)
        {
            if (!ReplaceConfig(host, configPath, updated, log))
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
        // opens what sshd listens on; sshd_config's global section otherwise (a group lookup only SYSTEM may make).
        var effective = host.EffectiveConfig(configPath, options.Account.MatchPattern, out var effectiveError);
        var ports = effective is not null && SshEffectiveConfig.Parse(effective).ListenPorts() is { Count: > 0 } listening
            ? listening
            : SshdConfigEditor.ConfiguredPorts(updated);
        var portList = string.Join(",", ports);
        if (options.Firewall)
        {
            host.SetFirewallRule(FirewallRuleName, ports, options.FirewallRemote);
            log(options.FirewallRemote is { } remote
                ? $"Windows Firewall: inbound TCP {portList} allowed from {remote} only (rule '{FirewallRuleName}')."
                : $"Windows Firewall: inbound TCP {portList} allowed on the Domain and Private network profiles (rule "
                    + $"'{FirewallRuleName}'); on a Public network, give the controller's address (--firewall <address>).");
        }
        else if (host.RemoveFirewallRule(FirewallRuleName))
        {
            log($"Windows Firewall: removed the rule '{FirewallRuleName}' an earlier run added (--firewall false).");
        }

        ApplyShell(options.Shell, host, log);
        if (!SshSetupVerifier.Verify(options, host, keysPath, effective, effectiveError, ports, log))
        {
            return false;
        }

        log($"SSH agent ready: the controller logs on as {options.Account.QualifiedName} on port "
            + $"{options.Port?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? portList} with its private key.");
        return true;
    }

    /// <summary>
    /// Undoes <see cref="Apply"/>'s changes to sshd: the <c>Match</c> block, the keys file and the firewall rule. The
    /// account, the OpenSSH capability and the default shell stay: an account can own files and other users may rely
    /// on the other two. False only when <c>sshd_config</c> could not be put back.
    /// </summary>
    internal static bool Remove(ISshHost host, Action<string> log)
    {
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

        if (host.RemoveFirewallRule(FirewallRuleName))
        {
            log($"Removed the Windows Firewall rule '{FirewallRuleName}'.");
        }

        return ok;
    }

    private static bool EnsureServer(ISshHost host, Action<string> log)
    {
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
        }

        // Started now so that a first start creates sshd_config and the host keys before the block is written.
        if (host.StartServer() is { } startError)
        {
            log($"Error: the sshd service could not be set to start automatically and started: {startError}");
            return false;
        }

        log("sshd service: automatic start, running.");
        return true;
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

        if (host.CreateLocalUser(account.User) is { } error)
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
    private static bool ReplaceConfig(ISshHost host, string configPath, string text, Action<string> log)
    {
        var candidate = configPath + CandidateSuffix;
        host.WriteText(candidate, text);
        if (host.ValidateConfig(candidate) is { } problem)
        {
            host.DeleteFile(candidate);
            log($"Error: sshd -t rejected the updated {configPath}, so it was left unchanged: {problem}");
            return false;
        }

        host.ReplaceFile(candidate, configPath, configPath + BackupSuffix);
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

    /// <summary>Creates a local user with a random password that never expires. Null on success, else the reason.</summary>
    string? CreateLocalUser(string user);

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

    /// <summary>True when the rule existed and was removed.</summary>
    bool RemoveFirewallRule(string name);

    /// <summary><c>HKLM\SOFTWARE\OpenSSH\DefaultShell</c>, null when unset.</summary>
    string? DefaultShell { get; set; }

    /// <summary>True when the firewall rule <paramref name="name"/> exists.</summary>
    bool FirewallRuleExists(string name);

    /// <summary>
    /// <c>sshd -T -f <paramref name="configPath"/> -C user=<paramref name="user"/>,...</c>: the settings that apply to a
    /// logon as that user, or null with sshd's message in <paramref name="error"/>.
    /// </summary>
    string? EffectiveConfig(string configPath, string user, out string? error);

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
