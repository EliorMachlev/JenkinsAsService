// Copyright (c) 2024 All rights reserved
using System.Buffers.Binary;
using System.Text;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary><c>Connection:Mode = Ssh</c> (issue #113), phase 2: the pieces of <c>setup-ssh</c> that run off Windows.</summary>
[Collection(ConsoleCollection.Name)]
public sealed class SshSetupTests
{
    private const string Machine = "BUILD01";

    // A blob shaped like an OpenSSH key: uint32 length + type name, then key material.
    private static string Blob(string type, int materialLength = 32, string? embeddedType = null)
    {
        var name = Encoding.ASCII.GetBytes(embeddedType ?? type);
        var blob = new byte[4 + name.Length + materialLength];
        BinaryPrimitives.WriteUInt32BigEndian(blob, (uint)name.Length);
        name.CopyTo(blob, 4);
        for (var i = 4 + name.Length; i < blob.Length; i++)
        {
            blob[i] = (byte)i;
        }

        return Convert.ToBase64String(blob);
    }

    private static readonly string Ed25519 = $"ssh-ed25519 {Blob("ssh-ed25519")} jenkins@controller";

    // ─── SshPublicKey ────────────────────────────────────────────────────────

    [Fact]
    public void A_pub_file_line_is_kept_with_its_comment()
    {
        SshPublicKey.Normalize(Ed25519 + "\r\n", out var error).Should().Be(Ed25519 + "\n");
        error.Should().BeNull();
    }

    [Fact]
    public void Blank_lines_and_comments_are_dropped_and_keys_joined_with_LF()
    {
        var rsa = $"ssh-rsa {Blob("ssh-rsa", 270)}";
        var text = $"# controller keys\r\n\r\n  {Ed25519}  \r\n{rsa}\r\n";

        SshPublicKey.Normalize(text, out _).Should().Be($"{Ed25519}\n{rsa}\n");
    }

    [Theory]
    [InlineData("")]
    [InlineData("   \n# only a comment\n")]
    public void No_key_is_an_error(string text)
    {
        SshPublicKey.Normalize(text, out var error).Should().BeNull();
        error.Should().Be("no public key was given.");
    }

    public static TheoryData<string> BadLines => new()
    {
        "ssh-dss AAAAB3NzaC1kc3MAAACBAP==",                                  // unsupported type
        "ssh-ed25519",                                                        // no blob
        "ssh-ed25519 not*base64",                                             // not base64
        $"ssh-rsa {Blob("ssh-ed25519")}",                                     // labelled as another type
        $"ssh-ed25519 {Blob("ssh-ed25519", 0)}",                              // the name and no key material
        $"ssh-ed25519 {Blob("ssh-ed25519")[..20]}",                           // truncated paste
        $"command=\"whoami\" ssh-ed25519 {Blob("ssh-ed25519")}",              // options before the type
        "-----BEGIN OPENSSH " + "PRIVATE KEY-----",                           // a private key (header only; split for secret scanners)
        "AAAA",                                                               // shorter than a length
    };

    [Theory]
    [MemberData(nameof(BadLines))]
    public void A_line_that_is_not_a_public_key_is_refused_by_line_number_without_echoing_it(string line)
    {
        SshPublicKey.Normalize($"# keys\n{line}\n", out var error).Should().BeNull();

        error.Should().StartWith("line 2 is not an OpenSSH public key");
        if (line.Length > 12)
        {
            error.Should().NotContain(line);
        }
    }

    [Fact]
    public void A_length_prefix_beyond_the_blob_is_refused()
    {
        var blob = Convert.FromBase64String(Blob("ssh-ed25519"));
        BinaryPrimitives.WriteUInt32BigEndian(blob, uint.MaxValue);

        SshPublicKey.Normalize($"ssh-ed25519 {Convert.ToBase64String(blob)}", out _).Should().BeNull();
    }

    // ─── SshdConfigEditor ────────────────────────────────────────────────────

    // LF whatever the checkout's line endings (a CRLF checkout on Windows would make the editor keep CRLF).
    private static readonly string StockConfig = """
        # This is the sshd server system-wide configuration file.
        #Port 22
        AuthorizedKeysFile	.ssh/authorized_keys
        Subsystem	sftp	sftp-server.exe

        Match Group administrators
               AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys

        """.ReplaceLineEndings("\n");

    [Fact]
    public void The_block_goes_before_the_first_Match_so_its_keys_file_wins()
    {
        var updated = SshdConfigEditor.Apply(StockConfig, "jenkins");

        var lines = updated.Split('\n');
        var begin = Array.IndexOf(lines, SshdConfigEditor.BeginMarker);
        var admins = Array.FindIndex(lines, l => l.StartsWith("Match Group", StringComparison.Ordinal));
        begin.Should().BePositive().And.BeLessThan(admins);
        lines[begin + 1].Should().Be("Match User jenkins");
        lines[begin + 2].Should().Be("    AllowUsers jenkins");
        lines[begin + 3].Should().Be("    AllowGroups *");
        updated.Should().Contain($"    AuthorizedKeysFile {SshdConfigEditor.AuthorizedKeysConfigPath}\n")
            .And.Contain("    PasswordAuthentication no\n")
            .And.Contain("    AllowTcpForwarding no\n")
            .And.StartWith("# This is the sshd server")
            .And.EndWith("administrators_authorized_keys\n");
    }

    [Fact]
    public void Applying_again_replaces_the_block_instead_of_stacking_it()
    {
        var once = SshdConfigEditor.Apply(StockConfig, "jenkins");
        var twice = SshdConfigEditor.Apply(once, "jenkins");
        var other = SshdConfigEditor.Apply(once, "corp\\builder");

        twice.Should().Be(once);
        other.Split(SshdConfigEditor.BeginMarker).Should().HaveCount(2);
        other.Should().Contain("Match User corp\\builder").And.NotContain("Match User jenkins");
    }

    [Fact]
    public void Removing_restores_the_original_text()
    {
        var applied = SshdConfigEditor.Apply(StockConfig, "jenkins");

        SshdConfigEditor.Remove(applied, out var removed).Should().Be(StockConfig);
        removed.Should().BeTrue();
    }

    [Fact]
    public void Removing_without_a_block_changes_nothing()
    {
        SshdConfigEditor.Remove(StockConfig, out var removed).Should().BeSameAs(StockConfig);
        removed.Should().BeFalse();
    }

    [Fact]
    public void Without_a_Match_the_block_is_appended_once()
    {
        const string config = "Port 2222\n\n\n";

        var once = SshdConfigEditor.Apply(config, "jenkins");

        once.Should().StartWith("Port 2222\n\n" + SshdConfigEditor.BeginMarker).And.EndWith(SshdConfigEditor.EndMarker + "\n");
        SshdConfigEditor.Apply(once, "jenkins").Should().Be(once);
    }

    [Fact]
    public void CRLF_files_keep_CRLF()
    {
        var crlf = StockConfig.ReplaceLineEndings("\r\n");

        var updated = SshdConfigEditor.Apply(crlf, "jenkins");

        updated.Replace("\r\n", "", StringComparison.Ordinal).Should().NotContain("\n");
        SshdConfigEditor.Remove(updated, out _).Should().Be(crlf);
    }

    [Fact]
    public void An_unterminated_block_is_removed_up_to_the_next_Match_only()
    {
        var damaged = $"Port 22\n{SshdConfigEditor.BeginMarker}\nMatch User jenkins\n    PasswordAuthentication no\nMatch Group administrators\n    X11Forwarding no\n";

        var result = SshdConfigEditor.Remove(damaged, out var removed);

        removed.Should().BeTrue();
        result.Should().Be("Port 22\nMatch Group administrators\n    X11Forwarding no\n");
    }

    [Fact]
    public void A_begin_marker_on_the_last_line_is_removed_without_throwing()
    {
        SshdConfigEditor.Remove($"Port 22\n{SshdConfigEditor.BeginMarker}", out var removed).Should().Be("Port 22");
        removed.Should().BeTrue();
    }

    [Theory]
    [InlineData("", 22)]
    [InlineData("#Port 2200\n", 22)]
    [InlineData("Port 2222\n", 2222)]
    [InlineData("  port\t2022\nPort 2023\n", 2022)]
    [InlineData("Port 0\nPort 70000\nPort 2024\n", 2024)]
    [InlineData("Match User x\nPort 2222\n", 22)]
    public void The_port_is_the_first_valid_global_Port(string config, int expected)
    {
        SshdConfigEditor.ConfiguredPort(config).Should().Be(expected);
    }

    // ─── SshAgentAccount ─────────────────────────────────────────────────────

    [Theory]
    [InlineData(null, null, "jenkins", true, "jenkins", ".\\jenkins")]
    [InlineData("  ", null, "jenkins", true, "jenkins", ".\\jenkins")]
    [InlineData("Builder", null, "Builder", true, "builder", ".\\Builder")]
    [InlineData(".\\builder", null, "builder", true, "builder", ".\\builder")]
    [InlineData("build01\\builder", null, "builder", true, "builder", ".\\builder")]
    [InlineData("CORP\\Builder", "CORP", "Builder", false, "corp\\builder", "CORP\\Builder")]
    public void Account_names_parse(string? name, string? domain, string user, bool local, string pattern, string lookup)
    {
        var account = SshAgentAccount.Parse(name, Machine, out var error);

        error.Should().BeNull();
        account!.Domain.Should().Be(domain);
        account.User.Should().Be(user);
        account.IsLocal.Should().Be(local);
        account.MatchPattern.Should().Be(pattern);
        account.LookupName.Should().Be(lookup);
    }

    [Theory]
    [InlineData("builder@corp.example", "not user@domain")]
    [InlineData("\\builder", "expected user")]
    [InlineData("CORP\\a\\b", "expected user")]
    [InlineData("CORP\\...", "empty")]
    [InlineData("build er", "spaces")]
    [InlineData("build*", "spaces")]
    [InlineData("!jenkins", "spaces")]
    [InlineData("a,b", "spaces")]
    [InlineData("averyveryverylongusername", "at most 20")]
    [InlineData("bad/name", "at most 20")]
    public void Unusable_account_names_are_refused(string name, string reason)
    {
        SshAgentAccount.Parse(name, Machine, out var error).Should().BeNull();
        error.Should().Contain(reason);
    }

    [Fact]
    public void A_long_domain_user_name_is_left_to_the_domain()
    {
        SshAgentAccount.Parse("CORP\\averyveryverylongusername", Machine, out _).Should().NotBeNull();
    }

    // ─── SshShell ────────────────────────────────────────────────────────────

    private static readonly string Windows = Path.Join(Path.GetTempPath(), "Windows");
    private static readonly string ProgramFiles = Path.Join(Path.GetTempPath(), "Program Files");

    [Theory]
    [InlineData("cmd", true)]
    [InlineData("CMD.exe", true)]
    [InlineData("powershell", false)]
    [InlineData("pwsh", false)]
    public void Shell_names_resolve_to_their_exe(string name, bool isCmd)
    {
        var shell = SshShell.Resolve(name, Windows, ProgramFiles, _ => true, out var error);

        error.Should().BeNull();
        shell!.IsCmd.Should().Be(isCmd);
        shell.Path.Should().EndWith(".exe");
        Path.IsPathFullyQualified(shell.Path).Should().BeTrue();
    }

    [Fact]
    public void A_full_path_is_taken_as_given()
    {
        var path = Path.Join(ProgramFiles, "Git", "bin", "bash.exe");

        SshShell.Resolve($"\"{path}\"", Windows, ProgramFiles, _ => true, out _)!.Path.Should().Be(path);
    }

    [Theory]
    [InlineData("bash", "expected cmd")]
    [InlineData("pwsh", "does not exist")]
    public void Unknown_or_missing_shells_are_refused(string name, string reason)
    {
        SshShell.Resolve(name, Windows, ProgramFiles, _ => false, out var error).Should().BeNull();
        error.Should().Contain(reason);
    }

    // ─── SshSetup ────────────────────────────────────────────────────────────

    private static SshSetupOptions Options(SshShell? shell = null, bool firewall = true, string account = "jenkins") =>
        new(SshAgentAccount.Parse(account, Machine, out _)!, Ed25519 + "\n", shell, firewall);

    [Fact]
    public void A_fresh_machine_is_set_up_in_order()
    {
        var host = new FakeSshHost { State = SshServerState.NotInstalled };

        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();

        host.Calls.Should().Equal(
            "InstallServer", "StartServer", "AccountExists jenkins", "CreateLocalUser jenkins",
            $"WriteAuthorizedKeys {host.Path(SshdConfigEditor.AuthorizedKeysFileName)} jenkins",
            $"ValidateConfig {host.Path("sshd_config" + SshSetup.CandidateSuffix)}",
            "ReplaceFile", "RestartServer", $"SetFirewallRule {SshSetup.FirewallRuleName} 22");
        host.Files[host.Path("sshd_config")].Should().Contain("Match User jenkins");
        host.Files[host.Path(SshdConfigEditor.AuthorizedKeysFileName)].Should().Be(Ed25519 + "\n");
        host.Files.Should().NotContainKey(host.Path("sshd_config" + SshSetup.CandidateSuffix));
    }

    [Fact]
    public void A_second_run_neither_rewrites_sshd_config_nor_restarts_sshd()
    {
        var host = new FakeSshHost();
        SshSetup.Apply(Options(), host, _ => { });
        host.Calls.Clear();

        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();

        host.Calls.Should().NotContain(c => c.StartsWith("ValidateConfig", StringComparison.Ordinal) || c == "RestartServer")
            .And.NotContain(c => c.StartsWith("CreateLocalUser", StringComparison.Ordinal));
    }

    [Fact]
    public void A_config_sshd_rejects_is_never_swapped_in()
    {
        var host = new FakeSshHost { ValidationError = "line 3: Bad configuration option" };
        var original = host.Files[host.Path("sshd_config")];
        var log = new List<string>();

        SshSetup.Apply(Options(), host, log.Add).Should().BeFalse();

        host.Files[host.Path("sshd_config")].Should().Be(original);
        host.Files.Should().NotContainKey(host.Path("sshd_config" + SshSetup.CandidateSuffix));
        host.Calls.Should().NotContain("RestartServer").And.NotContain(c => c.StartsWith("SetFirewallRule", StringComparison.Ordinal));
        log[^1].Should().Contain("sshd -t rejected").And.Contain("Bad configuration option");
    }

    [Fact]
    public void A_missing_domain_account_is_not_created()
    {
        var host = new FakeSshHost();
        var log = new List<string>();

        SshSetup.Apply(Options(account: "CORP\\builder"), host, log.Add).Should().BeFalse();

        host.Calls.Should().NotContain(c => c.StartsWith("CreateLocalUser", StringComparison.Ordinal));
        log[^1].Should().Contain("must exist");
    }

    [Fact]
    public void A_failed_capability_install_stops_before_anything_else()
    {
        var host = new FakeSshHost { State = SshServerState.NotInstalled, InstallError = "0x800f0954" };
        var log = new List<string>();

        SshSetup.Apply(Options(), host, log.Add).Should().BeFalse();

        host.Calls.Should().Equal("InstallServer");
        log[^1].Should().Contain("0x800f0954").And.Contain("Add-WindowsCapability");
    }

    [Fact]
    public void The_firewall_rule_is_optional_and_follows_the_configured_port()
    {
        var host = new FakeSshHost();
        host.Files[host.Path("sshd_config")] = "Port 2222\n" + StockConfig;

        SshSetup.Apply(Options(), host, _ => { });
        host.Calls.Should().Contain($"SetFirewallRule {SshSetup.FirewallRuleName} 2222");

        var noFirewall = new FakeSshHost();
        SshSetup.Apply(Options(firewall: false), noFirewall, _ => { });
        noFirewall.Calls.Should().NotContain(c => c.StartsWith("SetFirewallRule", StringComparison.Ordinal));
    }

    [Fact]
    public void Cmd_is_not_written_when_no_default_shell_is_set()
    {
        var host = new FakeSshHost();

        SshSetup.Apply(Options(new SshShell(@"C:\Windows\System32\cmd.exe", IsCmd: true)), host, _ => { });

        host.DefaultShell.Should().BeNull();
    }

    [Fact]
    public void A_chosen_shell_replaces_a_different_one_and_says_so()
    {
        var host = new FakeSshHost { DefaultShell = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" };
        var log = new List<string>();

        SshSetup.Apply(Options(new SshShell(@"C:\Windows\System32\cmd.exe", IsCmd: true)), host, log.Add);

        host.DefaultShell.Should().Be(@"C:\Windows\System32\cmd.exe");
        log.Should().Contain(l => l.Contains("changed from", StringComparison.Ordinal) && l.Contains("every SSH user", StringComparison.Ordinal));
    }

    [Fact]
    public void No_shell_leaves_the_default_shell_alone()
    {
        var host = new FakeSshHost { DefaultShell = @"C:\tools\bash.exe" };

        SshSetup.Apply(Options(), host, _ => { });

        host.DefaultShell.Should().Be(@"C:\tools\bash.exe");
    }

    [Fact]
    public void Remove_undoes_the_block_the_keys_file_and_the_rule()
    {
        var host = new FakeSshHost();
        var original = host.Files[host.Path("sshd_config")];
        SshSetup.Apply(Options(), host, _ => { });

        SshSetup.Remove(host, _ => { }).Should().BeTrue();

        host.Files[host.Path("sshd_config")].Should().Be(original);
        host.Files.Should().NotContainKey(host.Path(SshdConfigEditor.AuthorizedKeysFileName));
        host.FirewallRules.Should().BeEmpty();
    }

    [Fact]
    public void Remove_on_an_untouched_machine_changes_nothing()
    {
        var host = new FakeSshHost();

        SshSetup.Remove(host, _ => { }).Should().BeTrue();

        host.Calls.Should().NotContain("ReplaceFile").And.NotContain("RestartServer");
    }

    // ─── setup-ssh options ───────────────────────────────────────────────────

    private static (SshSetupOptions? Options, string? Error) Parse(params string[] args) =>
        SetupSshCommand.Parse(["setup-ssh", .. args], path => path == "keys.pub" ? Ed25519 : throw new FileNotFoundException("missing"),
            _ => true, Machine, Windows, ProgramFiles);

    [Fact]
    public void The_installer_command_line_parses_with_blank_optional_values()
    {
        var (options, error) = Parse("--account", "\"\"", "--key", Ed25519, "--key-file", "", "--shell", "", "--firewall", "1");

        error.Should().BeNull();
        options!.Account.User.Should().Be("jenkins");
        options.AuthorizedKeys.Should().Be(Ed25519 + "\n");
        options.Shell.Should().BeNull();
        options.Firewall.Should().BeTrue();
    }

    [Fact]
    public void A_key_file_is_read_and_the_firewall_defaults_on()
    {
        var (options, error) = Parse("--kf", "keys.pub", "--shell", "cmd");

        error.Should().BeNull();
        options!.AuthorizedKeys.Should().Be(Ed25519 + "\n");
        options.Shell!.IsCmd.Should().BeTrue();
        options.Firewall.Should().BeTrue();
    }

    [Theory]
    [InlineData(new[] { "--account", "x" }, "exactly one of --key and --key-file")]
    [InlineData(new[] { "--key", "a", "--key-file", "keys.pub" }, "exactly one of --key and --key-file")]
    [InlineData(new[] { "--key-file", "other.pub" }, "could not be read")]
    [InlineData(new[] { "--key", "ssh-ed25519 AAAA" }, "--key: line 1 is not")]
    [InlineData(new[] { "--key", "k", "--account", "a@b" }, "user@domain")]
    [InlineData(new[] { "--firewall", "maybe", "--key-file", "keys.pub" }, "--firewall must be")]
    [InlineData(new[] { "--shell", "bash", "--key-file", "keys.pub" }, "--shell 'bash'")]
    [InlineData(new[] { "--remove" }, "not a recognised option")]
    public void Bad_options_are_refused(string[] args, string reason)
    {
        var (options, error) = Parse(args);

        options.Should().BeNull();
        error.Should().Contain(reason);
    }

    [Fact]
    public void A_blank_firewall_value_is_an_unticked_box()
    {
        Parse("--key-file", "keys.pub", "--firewall", "").Options!.Firewall.Should().BeFalse();
    }

    [Fact]
    public void Remove_ssh_takes_no_options()
    {
        RemoveSshCommand.Run(["remove-ssh", "--force"], new FakeSshHost()).Should().Be(1);
        RemoveSshCommand.Run(["remove-ssh"], new FakeSshHost()).Should().Be(0);
    }

    [Fact]
    public void Setup_ssh_runs_against_the_host_and_fails_with_exit_code_1()
    {
        SetupSshCommand.Run(["setup-ssh", "--key", Ed25519], new FakeSshHost(), _ => "", _ => true).Should().Be(0);
        SetupSshCommand.Run(["setup-ssh", "--key", Ed25519], new FakeSshHost { ValidationError = "bad" }, _ => "", _ => true)
            .Should().Be(1);
    }

    /// <summary>An in-memory machine: files, accounts, firewall rules and a call log.</summary>
    // ─── SshSetupVerifier ────────────────────────────────────────────────────

    private static SshSetupOptions Verified(string? javaPath = null, bool skip = false, bool firewall = true) =>
        Options(firewall: firewall) with { JavaPath = javaPath, SkipVerification = skip };

    [Fact]
    public void A_setup_is_checked_read_back_and_probed_on_loopback()
    {
        var host = new FakeSshHost();
        var log = new List<string>();

        SshSetup.Apply(Verified(), host, log.Add).Should().BeTrue(string.Join("\n", log));

        host.Probes.Should().Equal(("::1", 22));
        log.Should().Contain(l => l.StartsWith("sshd answers on [::1]:22: SSH-2.0-", StringComparison.Ordinal));
        log.Should().Contain(l => l.StartsWith("Warning: no java.exe", StringComparison.Ordinal));
    }

    [Fact]
    public void Sshd_not_answering_fails_the_setup_and_names_the_escape()
    {
        var host = new FakeSshHost { BannerError = "connection refused" };
        var log = new List<string>();

        SshSetup.Apply(Verified(), host, log.Add).Should().BeFalse();

        log.Should().Contain(l => l.Contains("does not answer on [::1]:22: connection refused", StringComparison.Ordinal)
            && l.Contains("JENKINS_SKIP_VERIFICATION=1", StringComparison.Ordinal));
        log.Should().NotContain(l => l.StartsWith("SSH agent ready", StringComparison.Ordinal));
    }

    [Fact]
    public void Skipping_verification_skips_only_the_port_and_java_checks()
    {
        var host = new FakeSshHost { BannerError = "refused", Effective = "authorizedkeysfile .ssh/authorized_keys\n" };
        var log = new List<string>();

        SshSetup.Apply(Verified(javaPath: @"C:\nowhere", skip: true), host, log.Add).Should().BeFalse();

        host.Probes.Should().BeEmpty();
        log.Should().Contain(l => l.Contains("takes its keys from '.ssh/authorized_keys'", StringComparison.Ordinal));
        log.Should().Contain(l => l.StartsWith("Verification skipped", StringComparison.Ordinal));
        log.Should().NotContain(l => l.Contains("java.exe'", StringComparison.Ordinal) || l.Contains("--java-path", StringComparison.Ordinal));
    }

    [Fact]
    public void A_java_path_without_java_exe_fails_and_one_with_it_passes()
    {
        var log = new List<string>();
        SshSetup.Apply(Verified(javaPath: @"C:\jdk\bin"), new FakeSshHost(), log.Add).Should().BeFalse();
        log.Should().Contain(l => l.Contains(@"--java-path 'C:\jdk\bin' does not contain java.exe", StringComparison.Ordinal));

        var host = new FakeSshHost();
        host.ExistingFiles.Add(Path.Join(@"C:\jdk\bin", "java.exe"));
        SshSetup.Apply(Verified(javaPath: @"C:\jdk\bin"), host, _ => { }).Should().BeTrue();
    }

    [Fact]
    public void A_blank_java_path_finds_the_machine_java_home()
    {
        var host = new FakeSshHost();
        host.MachineVariables["JAVA_HOME"] = @"C:\jdk";
        var java = Path.Join(@"C:\jdk", "bin", "java.exe");
        host.ExistingFiles.Add(java);
        var log = new List<string>();

        SshSetup.Apply(Verified(), host, log.Add).Should().BeTrue();

        log.Should().Contain($"java.exe found for SSH sessions: {java}.");
    }

    [Fact]
    public void A_missing_firewall_rule_or_changed_keys_file_fails_the_setup()
    {
        var host = new FakeSshHost();
        var log = new List<string>();
        var keysPath = host.Path(SshdConfigEditor.AuthorizedKeysFileName);
        var options = Verified();
        SshSetup.Apply(options, host, _ => { }).Should().BeTrue();
        host.FirewallRules.Clear();
        host.Files[keysPath] = "tampered\n";

        SshSetupVerifier.Verify(options, host, host.Path("sshd_config"), keysPath, 22, log.Add).Should().BeFalse();

        log.Should().Contain(l => l.Contains("does not hold the key(s) just written", StringComparison.Ordinal));
        log.Should().Contain(l => l.Contains($"'{SshSetup.FirewallRuleName}' is missing", StringComparison.Ordinal));
    }

    [Fact]
    public void An_unreadable_effective_config_fails_the_setup_and_probes_the_configured_port()
    {
        var host = new FakeSshHost { EffectiveError = "exit code 255. bad" };
        var log = new List<string>();

        SshSetup.Apply(Verified(), host, log.Add).Should().BeFalse();

        log.Should().Contain(l => l.Contains("sshd -T could not show the effective config for jenkins: exit code 255. bad", StringComparison.Ordinal));
        host.Probes.Should().Equal(("127.0.0.1", 22));
    }

    private const string GroupLookupError = "exit code 255. ga_init, unable to resolve user jenkins";

    [Fact]
    public void A_group_lookup_failure_outside_SYSTEM_is_a_warning_and_the_other_checks_still_run()
    {
        var host = new FakeSshHost { EffectiveError = GroupLookupError, RunsAsSystem = false };
        var log = new List<string>();

        SshSetup.Apply(Verified(), host, log.Add).Should().BeTrue();

        log.Should().Contain(l => l.StartsWith("Warning: sshd -T could not resolve the groups of jenkins", StringComparison.Ordinal)
            && l.Contains("ga_init", StringComparison.Ordinal));
        log.Should().NotContain(l => l.StartsWith("Error:", StringComparison.Ordinal));
        host.Probes.Should().Equal(("127.0.0.1", 22));
    }

    [Fact]
    public void A_group_lookup_failure_as_SYSTEM_still_fails_the_setup()
    {
        var host = new FakeSshHost { EffectiveError = GroupLookupError, RunsAsSystem = true };
        var log = new List<string>();

        SshSetup.Apply(Verified(), host, log.Add).Should().BeFalse();

        log.Should().Contain(l => l.Contains("sshd -T could not show the effective config for jenkins: " + GroupLookupError, StringComparison.Ordinal));
    }

    [Fact]
    public void Another_sshd_T_failure_outside_SYSTEM_still_fails_the_setup()
    {
        var host = new FakeSshHost { EffectiveError = "exit code 255. bad", RunsAsSystem = false };

        SshSetup.Apply(Verified(), host, _ => { }).Should().BeFalse();
    }

    [Theory]
    [InlineData("exit code 255. ga_init, unable to resolve user jenkins", true)]
    [InlineData("GA_INIT failed", true)]
    [InlineData("exit code 255. bad", false)]
    [InlineData(null, false)]
    public void The_group_lookup_failure_is_recognised(string? error, bool expected) =>
        SshSetupVerifier.NeedsSystemToResolveGroups(error).Should().Be(expected);

    [Theory]
    [InlineData("authorizedkeysfile __PROGRAMDATA__/ssh/jenkinsasservice_authorized_keys", true)]
    [InlineData("authorizedkeysfile __programdata__/SSH/JenkinsAsService_authorized_keys", true)]
    [InlineData("authorizedkeysfile {ProgramData}/ssh/jenkinsasservice_authorized_keys", true)]
    [InlineData("authorizedkeysfile .ssh/authorized_keys", false)]
    [InlineData("authorizedkeysfile __PROGRAMDATA__/ssh/administrators_authorized_keys", false)]
    public void The_keys_file_may_come_back_as_written_or_expanded(string line, bool ours)
    {
        var host = new FakeSshHost();
        var programData = Path.GetDirectoryName(host.ConfigDirectory)!.Replace('\\', '/');
        var config = SshEffectiveConfig.Parse(line.Replace("{ProgramData}", programData, StringComparison.Ordinal)
            + "\npubkeyauthentication yes\npasswordauthentication no\nauthenticationmethods publickey\n");

        SshSetupVerifier.EffectiveConfigProblems(config, host.ConfigDirectory, host.Path(SshdConfigEditor.AuthorizedKeysFileName), "jenkins")
            .Should().HaveCount(ours ? 0 : 1);
    }

    [Theory]
    [InlineData("allowusers jenkins\nallowgroups *", 0)]
    [InlineData("", 0)]
    [InlineData("allowgroups administrators\nallowgroups openssh users", 1)]
    [InlineData("allowusers runneradmin", 1)]
    [InlineData("allowusers runneradmin\nallowgroups administrators", 2)]
    public void A_global_allow_list_the_agent_is_not_on_is_reported(string lists, int problems)
    {
        var host = new FakeSshHost();
        var config = SshEffectiveConfig.Parse(
            "authorizedkeysfile __PROGRAMDATA__/ssh/jenkinsasservice_authorized_keys\npubkeyauthentication yes\n"
            + "passwordauthentication no\nauthenticationmethods publickey\n" + lists);

        SshSetupVerifier.EffectiveConfigProblems(config, host.ConfigDirectory, host.Path(SshdConfigEditor.AuthorizedKeysFileName), "jenkins")
            .Should().HaveCount(problems);
    }

    [Fact]
    public void A_global_allow_list_is_overridden_for_the_agent_and_a_deny_list_is_a_warning()
    {
        var host = new FakeSshHost();
        host.Files[host.Path("sshd_config")] = "AllowGroups administrators \"openssh users\"\nDenyUsers guest\n" + StockConfig;
        var log = new List<string>();

        SshSetup.Apply(Options(), host, log.Add).Should().BeTrue();

        log.Should().Contain(l => l.StartsWith("sshd_config limits SSH logons (AllowGroups administrators \"openssh users\")", StringComparison.Ordinal)
            && l.Contains("lets jenkins in regardless", StringComparison.Ordinal));
        log.Should().Contain(l => l.StartsWith("Warning: sshd_config has DenyUsers guest", StringComparison.Ordinal));
    }

    [Fact]
    public void The_access_lists_are_read_from_the_global_section_only()
    {
        var config = SshdConfigEditor.Apply("AllowUsers admin\n" + StockConfig + "Match User other\n    DenyUsers x\n", "jenkins");

        var (allow, deny) = SshdConfigEditor.GlobalAccessLists(config);

        allow.Should().Equal("AllowUsers admin");
        deny.Should().BeEmpty();
    }

    [Fact]
    public void A_password_or_extra_method_in_the_effective_config_is_reported()
    {
        var host = new FakeSshHost();
        var config = SshEffectiveConfig.Parse(
            "authorizedkeysfile __PROGRAMDATA__/ssh/jenkinsasservice_authorized_keys\npubkeyauthentication no\n"
            + "passwordauthentication yes\nauthenticationmethods publickey,password\n");

        SshSetupVerifier.EffectiveConfigProblems(config, host.ConfigDirectory, host.Path(SshdConfigEditor.AuthorizedKeysFileName), "jenkins")
            .Should().HaveCount(3);
    }

    [Theory]
    [InlineData("", 2222, "127.0.0.1", 2222)]
    [InlineData("port 2200", 22, "127.0.0.1", 2200)]
    [InlineData("port 22\nlistenaddress 0.0.0.0:22\nlistenaddress [::]:22", 22, "127.0.0.1", 22)]
    [InlineData("port 22\nlistenaddress [::]:2022", 22, "::1", 2022)]
    [InlineData("listenaddress 10.0.0.5:22", 22, "10.0.0.5", 22)]
    [InlineData("listenaddress [fe80::1]:23", 22, "fe80::1", 23)]
    [InlineData("port 24\nlistenaddress 10.0.0.5", 22, "10.0.0.5", 24)]
    public void The_probe_target_follows_the_first_listen_address(string output, int fallback, string address, int port)
    {
        SshEffectiveConfig.Parse(output).ProbeTarget(fallback).Should().Be((address, port));
    }

    private sealed class FakeSshHost : ISshHost
    {
        public FakeSshHost()
        {
            Files[Path("sshd_config")] = StockConfig;
        }

        public string ConfigDirectory => System.IO.Path.Join(System.IO.Path.GetTempPath(), "ProgramData", "ssh");

        public List<string> Calls { get; } = [];

        public Dictionary<string, string> Files { get; } = [];

        public HashSet<string> Accounts { get; } = new(StringComparer.OrdinalIgnoreCase);

        public Dictionary<string, int> FirewallRules { get; } = [];

        public SshServerState State { get; set; } = SshServerState.Running;

        public string? InstallError { get; set; }

        public string? ValidationError { get; set; }

        public string? DefaultShell { get; set; }

        public string Path(string name) => System.IO.Path.Join(ConfigDirectory, name);

        public SshServerState ServerState() => State;

        public string? InstallServer()
        {
            Calls.Add("InstallServer");
            if (InstallError is null)
            {
                State = SshServerState.NotRunning;
            }

            return InstallError;
        }

        public string? StartServer()
        {
            Calls.Add("StartServer");
            State = SshServerState.Running;
            return null;
        }

        public string? RestartServer()
        {
            Calls.Add("RestartServer");
            return null;
        }

        public bool AccountExists(SshAgentAccount account)
        {
            Calls.Add($"AccountExists {account.QualifiedName}");
            return Accounts.Contains(account.QualifiedName);
        }

        public string? CreateLocalUser(string user)
        {
            Calls.Add($"CreateLocalUser {user}");
            Accounts.Add(user);
            return null;
        }

        public string? ReadText(string path) => Files.GetValueOrDefault(path);

        public void WriteText(string path, string text) => Files[path] = text;

        public void WriteAuthorizedKeys(string path, string text, SshAgentAccount reader)
        {
            Calls.Add($"WriteAuthorizedKeys {path} {reader.QualifiedName}");
            Files[path] = text;
        }

        public bool DeleteFile(string path) => Files.Remove(path);

        public void ReplaceFile(string source, string destination, string backup)
        {
            Calls.Add("ReplaceFile");
            Files[backup] = Files[destination];
            Files[destination] = Files[source];
            Files.Remove(source);
        }

        public string? ValidateConfig(string configPath)
        {
            Calls.Add($"ValidateConfig {configPath}");
            return ValidationError;
        }

        public void SetFirewallRule(string name, int port)
        {
            Calls.Add($"SetFirewallRule {name} {port}");
            FirewallRules[name] = port;
        }

        public bool RemoveFirewallRule(string name) => FirewallRules.Remove(name);

        /// <summary>What sshd -T prints; null derives it from sshd_config (the agent block applies, or not).</summary>
        public string? Effective { get; set; }

        public string? EffectiveError { get; set; }

        public bool RunsAsSystem { get; set; } = true;

        public string? BannerError { get; set; }

        public List<(string Address, int Port)> Probes { get; } = [];

        public HashSet<string> ExistingFiles { get; } = new(StringComparer.OrdinalIgnoreCase);

        public Dictionary<string, string> MachineVariables { get; } = new(StringComparer.OrdinalIgnoreCase);

        public bool FirewallRuleExists(string name) => FirewallRules.ContainsKey(name);

        public string? EffectiveConfig(string configPath, string user, out string? error)
        {
            error = EffectiveError;
            if (EffectiveError is not null)
            {
                return null;
            }

            if (Effective is not null)
            {
                return Effective;
            }

            var config = Files[configPath];
            var port = SshdConfigEditor.ConfiguredPort(config);
            return config.Contains(SshdConfigEditor.BeginMarker, StringComparison.Ordinal)
                ? $"port {port}\nlistenaddress [::]:{port}\nlistenaddress 0.0.0.0:{port}\npubkeyauthentication yes\n"
                    + $"passwordauthentication no\nauthenticationmethods publickey\nauthorizedkeysfile {SshdConfigEditor.AuthorizedKeysConfigPath}\n"
                : $"port {port}\npubkeyauthentication yes\npasswordauthentication yes\nauthenticationmethods any\n"
                    + "authorizedkeysfile .ssh/authorized_keys\n";
        }

        public string? ReadBanner(string address, int port, TimeSpan wait, out string? error)
        {
            Probes.Add((address, port));
            error = BannerError;
            return BannerError is null ? "SSH-2.0-OpenSSH_for_Windows_9.5" : null;
        }

        public bool FileExists(string path) => ExistingFiles.Contains(path);

        public string? MachineVariable(string name) => MachineVariables.GetValueOrDefault(name);
    }
}
