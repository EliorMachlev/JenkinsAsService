// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The <c>setup-ssh</c> CLI command (#113): prepares this machine for an agent the controller starts over SSH
/// (<c>Mode = Ssh</c>). The MSI runs it as an EXE custom action on an Ssh-mode install; an operator re-runs it
/// to change the key, the account or the shell. It does not touch appsettings.json: <c>update-secret --merge --cm Ssh</c>
/// does that.
/// </summary>
internal static class SetupSshCommand
{
    internal const string Name = "setup-ssh";

    private const string UsageText = """
        Usage: JenkinsAsService setup-ssh (--key <public key> | --key-file <path>) [--account <account>]
                                          [--shell <shell>] [--port <port>]
                                          [--firewall true|false|<addresses>] [--java-path <folder>]
                                          [--skip-verification true|false]

        Sets this machine up for a Jenkins agent the controller starts over SSH (Mode = Ssh):

          1. Installs the OpenSSH Server Windows capability if it is missing, sets the sshd service to
             start automatically and starts it.
          2. Uses <account>, or creates it when it is a local account that does not exist (random
             password, never shown; the account logs on with the controller's key only).
          3. Writes the controller's public key(s) to %ProgramData%\ssh\jenkinsasservice_authorized_keys,
             readable by the account, writable by SYSTEM and Administrators only.
          4. Adds an agent-only block to %ProgramData%\ssh\sshd_config: for <account>, public-key logon
             from that file only, no password, no forwarding. Nothing else in the file changes. The
             result is checked with sshd -t before it replaces the file, and sshd is restarted.
             With --port, sshd listens on that port only (sshd_config's own Port lines are
             commented out, and remove-ssh puts them back); this applies to every SSH user.
          5. Opens the ports sshd listens on (from sshd -T) in Windows Firewall: on the Domain and
             Private network profiles, or from the --firewall addresses only, on every profile. With
             --firewall false, removes the rule an earlier run added.
          6. Sets the OpenSSH default shell (HKLM\SOFTWARE\OpenSSH\DefaultShell; every SSH user).

        Then it checks the result: sshd is running, the keys file holds the keys, the firewall rule
        exists, sshd's effective config for <account> (sshd -T) uses that file with public-key logon
        only, sshd listens on --port, sshd answers on its port, and java.exe is found. A failure
        exits 1.

        Re-running is safe: the block, the keys file and the firewall rule are replaced, not added to.
        remove-ssh undoes steps 3 to 5.

        Options:
          --key <public key>      The controller's public key: one line of its .pub file
          --key-file, --kf <path> A file of public keys, one per line (# comments allowed)
          --account <account>     user, .\user or DOMAIN\user (default: jenkins, a local user).
                                  A domain account must exist; only a local one is created.
          --shell <shell>         cmd, powershell, pwsh, or the full path to an .exe. cmd is OpenSSH's
                                  default and what the SSH Build Agents plugin's launch command expects.
                                  Blank or keep: leave the current default shell.
          --port <port>           The port sshd listens on, 1 to 65535. Blank: leave it as it is
                                  (sshd_config's Port, default 22, or the one an earlier run set).
          --firewall true|false|<addresses>
                                  Open the sshd port in Windows Firewall (default: true; blank: false;
                                  1/yes/on and 0/no/off are accepted too). true admits any address on
                                  the Domain and Private network profiles. Addresses (the controller's)
                                  open it on every profile, to them only: IP addresses, subnets
                                  (10.0.0.0/24), ranges (10.0.0.5-10.0.0.9) or LocalSubnet,
                                  comma-separated.
          --java-path <folder>    The folder holding java.exe (a JDK's bin), which must contain it.
                                  Blank: look in the machine JAVA_HOME and Path; not found is a warning,
                                  since the controller's node configuration can name the Java.
          --skip-verification true|false
                                  Skip the sshd port and java.exe checks: 1/true/yes/on skips, any other
                                  value (blank included) does not. The checks of setup-ssh's own
                                  changes always run.
          --help                  Show this help
        """;

    /// <summary>Short aliases for this command's options.</summary>
    /// <remarks>Appended to, never reordered: the MSI's SetupSsh uses the short forms to fit its 255 characters.</remarks>
    internal static readonly CliAliases Aliases = new(["--key", "--key-file", "--account", "--shell", "--firewall", "--java-path",
            "--skip-verification", "--port"],
        explicitAliases: new Dictionary<string, string>(StringComparer.Ordinal) { ["--key-file"] = "--kf" });

    /// <summary>Runs the command against the real machine. Returns a process exit code.</summary>
    internal static int Run(string[] args) => Run(args, new WindowsSshHost(), File.ReadAllText, File.Exists);

    internal static int Run(string[] args, ISshHost host, Func<string, string> readFile, Func<string, bool> fileExists) =>
        CliOptionParser.RunParsed(args, UsageText, a => ParseAndRecord(a, readFile, fileExists),
            parsed => parsed.Error, parsed => Execute(parsed.Options!, host),
            arg => Aliases.Resolve(arg) is "--key" or "--key-file" or "--account" or "--shell" or "--firewall" or "--java-path"
                or "--skip-verification" or "--port");

    // A refused option fails the custom action too, and its stderr never reaches the MSI log either.
    private static (SshSetupOptions? Options, string? Error) ParseAndRecord(string[] args, Func<string, string> readFile,
        Func<string, bool> fileExists)
    {
        var parsed = Parse(args, readFile, fileExists, Environment.MachineName);
        if (parsed.Error is { } error)
        {
            EventLogSourceInstaller.TryWriteError($"{Name}: {error}");
        }

        return parsed;
    }

    private static int Execute(SshSetupOptions options, ISshHost host)
    {
        var transcript = new List<string>();
        void Log(string line)
        {
            Console.WriteLine(line);
            transcript.Add(line);
        }

        bool ok;
        try
        {
            ok = SshSetup.Apply(options, host, Log);
        }
        catch (SystemException ex) // IO, access, service manager and Win32 failures; the transcript names the step
        {
            Log($"Error: {ex.Message}");
            ok = false;
        }

        if (!ok)
        {
            // An EXE custom action's console output never reaches the MSI log.
            EventLogSourceInstaller.TryWriteError($"{Name} failed.{Environment.NewLine}{string.Join(Environment.NewLine, transcript)}");
        }

        return ok ? 0 : 1;
    }

    /// <summary>
    /// The options, or an error naming the option. The key is never echoed. <paramref name="systemRoot"/> and
    /// <paramref name="programFiles"/> default to this machine's (64-bit) folders.
    /// </summary>
    internal static (SshSetupOptions? Options, string? Error) Parse(string[] args, Func<string, string> readFile,
        Func<string, bool> fileExists, string machineName, string? systemRoot = null, string? programFiles = null)
    {
        var (values, error) = CliOptionParser.ParseValues(args, Name, Aliases,
            "--key", "--key-file", "--account", "--shell", "--firewall", "--java-path", "--skip-verification", "--port");
        if (values is null)
        {
            return (null, error);
        }

        string? Value(string option) =>
            values.TryGetValue(option, out var given) && CliCommands.TrimQuoted(given) is { Length: > 0 } v ? v : null;

        var account = SshAgentAccount.Parse(Value("--account"), machineName, out var accountError);
        if (account is null)
        {
            return (null, $"Error: {accountError}");
        }

        var key = Value("--key");
        var keyFile = UpdateSecretOptions.SanitizePathArgument(Value("--key-file"));
        if ((key is null) == (keyFile is null))
        {
            return (null, "Error: give the controller's public key with exactly one of --key and --key-file.");
        }

        string keyText;
        if (keyFile is not null)
        {
            try
            {
                keyText = readFile(keyFile);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                return (null, $"Error: --key-file '{keyFile}' could not be read: {ex.Message}");
            }
        }
        else
        {
            keyText = key!;
        }

        var keys = SshPublicKey.Normalize(keyText, out var keyError);
        if (keys is null)
        {
            return (null, $"Error: {(keyFile is null ? "--key" : $"--key-file '{keyFile}'")}: {keyError}");
        }

        SshShell? shell = null;
        // "keep" is the installer's way to leave the default shell alone: its JENKINS_SSH_SHELL defaults to cmd, and an
        // empty one is restored to that default.
        if (Value("--shell") is { } shellName && !shellName.Equals("keep", StringComparison.OrdinalIgnoreCase))
        {
            shell = SshShell.Resolve(shellName,
                systemRoot ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                programFiles ?? Environment.GetEnvironmentVariable("ProgramW6432")
                    ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                fileExists, out var shellError);
            if (shell is null)
            {
                return (null, $"Error: {shellError}");
            }
        }

        var firewall = true;
        string? remote = null;
        if (values.TryGetValue("--firewall", out var firewallText))
        {
            if (Switch(firewallText) is { } firewallOn)
            {
                firewall = firewallOn;
            }
            else
            {
                // Not a switch: the addresses the rule admits (the controller's), one value so the MSI's command fits.
                remote = SshFirewallRemote.Normalize(firewallText, out var remoteError);
                if (remote is null)
                {
                    return (null, $"Error: --firewall must be true, false, or the addresses to admit: {remoteError}");
                }
            }
        }

        // Never an error: the MSI passes JENKINS_SKIP_VERIFICATION as it is, and skips its own checks for exactly true, so
        // a stray value there must not fail the install here; an unrecognized value runs the checks (fails closed).
        var skip = values.TryGetValue("--skip-verification", out var skipText) && Switch(skipText) == true;

        int? port = null;
        if (Value("--port") is { } portText)
        {
            if (!int.TryParse(portText, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture,
                    out var portNumber) || portNumber is < 1 or > 65535)
            {
                return (null, $"Error: --port '{portText}' must be a number from 1 to 65535.");
            }

            port = portNumber;
        }

        var javaPath = UpdateSecretOptions.SanitizePathArgument(Value("--java-path"));
        return (new SshSetupOptions(account, keys, shell, firewall, javaPath, skip, port, remote), null);
    }

    /// <summary>
    /// true, or blank/false (blank is off: an empty installer property); null otherwise. Only true / false (#190):
    /// 1 / 0, yes / no and on / off are not switches.
    /// </summary>
    internal static bool? Switch(string text) => CliCommands.TrimQuoted(text).ToLowerInvariant() switch
    {
        "true" => true,
        "" or "false" => false,
        _ => null,
    };
}

/// <summary>
/// The <c>remove-ssh</c> CLI command (#113): undoes <c>setup-ssh</c>'s changes to sshd (the agent block, the keys file,
/// the firewall rule), and on request what it added beyond them (<see cref="SshRemoveOptions"/>). The MSI runs it on
/// uninstall; it is a no-op on a machine <c>setup-ssh</c> never touched.
/// </summary>
internal static class RemoveSshCommand
{
    internal const string Name = "remove-ssh";

    private const string UsageText = """
        Usage: JenkinsAsService remove-ssh [--remove-server true|false] [--restore-shell true|false]
                                           [--delete-account true|false]
               JenkinsAsService remove-ssh --snapshot true | --rollback true | --discard-snapshot true

        Removes what setup-ssh added for the SSH agent: the JenkinsAsService block in
        %ProgramData%\ssh\sshd_config (checked with sshd -t, then sshd is restarted), the
        keys file %ProgramData%\ssh\jenkinsasservice_authorized_keys and the Windows Firewall rule
        "JenkinsAsService SSH agent". Nothing happens where setup-ssh never ran.

        The agent account, the OpenSSH Server capability and the default shell are left as they
        are unless asked for below, and then only what setup-ssh itself added or changed, as it
        recorded in %ProgramData%\ssh\jenkinsasservice_setup.txt: an account or a capability that
        was there before is never removed. The record keeps what is still in place, asked for or
        not, so a later run (or a later uninstall) can still remove it; it is deleted once nothing
        is left.

        Options (1/true/yes/on asks for it; any other value, blank included, does not):
          --remove-server true|false   Remove the OpenSSH Server Windows capability, if setup-ssh
                                       installed it. This stops sshd for every SSH user.
          --restore-shell true|false   Put back the OpenSSH default shell setup-ssh replaced,
                                       unless it was changed again since.
          --delete-account true|false  Delete the local agent account(s) setup-ssh created, with
                                       their profiles (C:\Users\<account>) and the files in them.
          --snapshot true|false        Installer use, alone: remove nothing; save sshd_config, the
                                       keys file and the firewall state as *.jenkinsasservice.rollback
                                       beside them, before the installer runs setup-ssh.
          --rollback true|false        Installer use, alone: put back what --snapshot saved, so a failed
                                       install leaves an earlier setup as it was (without a snapshot,
                                       remove as above). The account, capability and shell stay.
          --discard-snapshot true|false Installer use, alone: delete what --snapshot saved, once the
                                       install has succeeded.
          --help                       Show this help
        """;

    private static readonly string[] Options = ["--remove-server", "--restore-shell", "--delete-account", "--snapshot", "--rollback",
        "--discard-snapshot"];

    /// <summary>Short aliases for this command's options.</summary>
    /// <remarks>Appended to, never reordered: each alias is the shortest prefix unused by the options before it.</remarks>
    internal static readonly CliAliases Aliases = new(Options);

    internal static int Run(string[] args) => Run(args, new WindowsSshHost());

    internal static int Run(string[] args, ISshHost host) =>
        CliOptionParser.RunParsed(args, UsageText, Parse, parsed => parsed.Error, parsed => Execute(parsed.Options!, host),
            arg => Aliases.Resolve(arg) is "--remove-server" or "--restore-shell" or "--delete-account" or "--snapshot"
                or "--rollback" or "--discard-snapshot");

    private static int Execute(SshRemoveOptions options, ISshHost host)
    {
        var transcript = new List<string>();
        void Log(string line)
        {
            Console.WriteLine(line);
            transcript.Add(line);
        }

        bool ok;
        try
        {
            ok = options.Snapshot ? SshSetup.Snapshot(host, Log)
                : options.Rollback ? SshSetup.Rollback(host, Log)
                : options.DiscardSnapshot ? SshSetup.DiscardSnapshot(host, Log)
                : SshSetup.Remove(host, Log, options);
        }
        catch (SystemException ex)
        {
            Log($"Error: {ex.Message}");
            ok = false;
        }

        if (!ok)
        {
            // The MSI ignores this action's exit code and never sees its console: the event log is the only trace.
            EventLogSourceInstaller.TryWriteError($"{Name} failed.{Environment.NewLine}{string.Join(Environment.NewLine, transcript)}");
        }

        return ok ? 0 : 1;
    }

    /// <summary>
    /// The switches. Never an error for a value: the MSI passes its checkbox properties as they are, and an uninstall
    /// must still remove the block, so a stray value only means "no" (fails closed).
    /// </summary>
    internal static (SshRemoveOptions? Options, string? Error) Parse(string[] args)
    {
        var (values, error) = CliOptionParser.ParseValues(args, Name, Aliases, Options);
        if (values is null)
        {
            return (null, error);
        }

        bool On(string option) => values.TryGetValue(option, out var text) && SetupSshCommand.Switch(text) == true;
        var options = new SshRemoveOptions(On("--remove-server"), On("--restore-shell"), On("--delete-account"),
            On("--snapshot"), On("--rollback"), On("--discard-snapshot"));
        var installerSwitches = new[] { options.Snapshot, options.Rollback, options.DiscardSnapshot }.Count(on => on);
        if (installerSwitches > 1
            || (installerSwitches == 1 && (options.RemoveServer || options.RestoreShell || options.DeleteAccount)))
        {
            return (null, "Error: --snapshot, --rollback and --discard-snapshot each go alone.");
        }

        return (options, null);
    }
}
