// Copyright (c) 2024 All rights reserved
using System.Buffers.Binary;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary><c>Mode = Ssh</c> (issue #113), phase 2: the pieces of <c>setup-ssh</c> that run off Windows.</summary>
[Collection(ConsoleCapture.Name)]
public sealed class SshSetupTests
{
    private const string Machine = "BUILD01";

    private static string Blob(string type) => TestSshKeys.Blob(type);

    private static readonly string Ed25519 = $"ssh-ed25519 {Blob("ssh-ed25519")} jenkins@controller";

    // ─── SshPublicKey ────────────────────────────────────────────────────────

    [Fact]
    public void APubFileLineIsKeptWithItsComment()
    {
        SshPublicKey.Normalize(Ed25519 + "\r\n", out var error).Should().Be(Ed25519 + "\n");
        error.Should().BeNull();
    }

    [Fact]
    public void BlankLinesAndCommentsAreDroppedAndKeysJoinedWithLF()
    {
        var rsa = $"ssh-rsa {Blob("ssh-rsa")}";
        var text = $"# controller keys\r\n\r\n  {Ed25519}  \r\n{rsa}\r\n";

        SshPublicKey.Normalize(text, out _).Should().Be($"{Ed25519}\n{rsa}\n");
    }

    [Theory]
    [InlineData("")]
    [InlineData("   \n# only a comment\n")]
    public void NoKeyIsAnError(string text)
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
        $"ssh-ed25519 {TestSshKeys.BlobOf(TestSshKeys.Ascii("ssh-ed25519"))}", // the name and no key material
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AA==",                               // the name and one stray byte
        $"ssh-ed25519 {TestSshKeys.BlobOf(TestSshKeys.Ascii("ssh-ed25519"), TestSshKeys.Filler(31))}", // a short key
        $"ssh-ed25519 {Blob("ssh-ed25519")}AA==",                             // data after the key
        $"ssh-rsa {TestSshKeys.BlobOf(TestSshKeys.Ascii("ssh-rsa"), [1, 0, 1])}", // an exponent and no modulus
        $"ecdsa-sha2-nistp384 {Blob("ecdsa-sha2-nistp256")}",                 // labelled as another curve
        $"ecdsa-sha2-nistp256 {TestSshKeys.BlobOf(TestSshKeys.Ascii("ecdsa-sha2-nistp256"), TestSshKeys.Ascii("nistp384"), TestSshKeys.Point("nistp384"))}", // curve mismatch
        $"sk-ssh-ed25519@openssh.com {TestSshKeys.BlobOf(TestSshKeys.Ascii("sk-ssh-ed25519@openssh.com"), TestSshKeys.Filler(32))}", // no application
        $"ecdsa-sha2-nistp256 {TestSshKeys.BlobOf(TestSshKeys.Ascii("ecdsa-sha2-nistp256"), TestSshKeys.Ascii("nistp256"), [4])}", // a one-byte point
        $"ecdsa-sha2-nistp256 {TestSshKeys.BlobOf(TestSshKeys.Ascii("ecdsa-sha2-nistp256"), TestSshKeys.Ascii("nistp256"), TestSshKeys.Point("nistp384"))}", // a P-384 point
        $"ecdsa-sha2-nistp256 {TestSshKeys.BlobOf(TestSshKeys.Ascii("ecdsa-sha2-nistp256"), TestSshKeys.Ascii("nistp256"), [4, .. TestSshKeys.Filler(64)])}", // off the curve
        $"ecdsa-sha2-nistp256 {TestSshKeys.BlobOf(TestSshKeys.Ascii("ecdsa-sha2-nistp256"), TestSshKeys.Ascii("nistp256"), TestSshKeys.Point("nistp256")[..33])}", // X only, no Y
        $"sk-ecdsa-sha2-nistp256@openssh.com {TestSshKeys.BlobOf(TestSshKeys.Ascii("sk-ecdsa-sha2-nistp256@openssh.com"), TestSshKeys.Ascii("nistp256"), [4, .. TestSshKeys.Filler(64)], TestSshKeys.Ascii("ssh:"))}", // off the curve
        $"ssh-ed25519 {Blob("ssh-ed25519")[..20]}",                           // truncated paste
        $"command=\"whoami\" ssh-ed25519 {Blob("ssh-ed25519")}",              // options before the type
        "-----BEGIN OPENSSH " + "PRIVATE KEY-----",                           // a private key (header only; split for secret scanners)
        "AAAA",                                                               // shorter than a length
    };

    [Theory]
    [MemberData(nameof(BadLines))]
    public void ALineThatIsNotAPublicKeyIsRefusedByLineNumberWithoutEchoingIt(string line)
    {
        SshPublicKey.Normalize($"# keys\n{line}\n", out var error).Should().BeNull();

        error.Should().StartWith("line 2 is not an OpenSSH public key");
        if (line.Length > 12)
        {
            error.Should().NotContain(line);
        }
    }

    // Throwaway keys from OpenSSH's ssh-keygen: the validator must take what OpenSSH writes.
    [Theory]
    [InlineData("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPbDwwJFIIIVsM+7NjBW1qCpY40pSE+Taderi5QPzzl1")]
    [InlineData("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDiJGpKZA/nWGNADuAyHm/FEC/x9peqcoew4bgJGwB2IZlJWXJnwSuh40J7aRoTUG4cbl+tEQPhvy7dEWAxp2OnbfpwYXGn8FgsT9uZSuDKhfquY9KVp2u3IPaUkGmlyBZq6HreKZTMvRIBgPXUogfNzsQbvCmLRO0H2Tc+Ny0KoQ==")]
    [InlineData("ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJdhcFTTdUTHTDqnBMDPyYLVMX7QXIwal082Zt9a4bTZ4flkQsYa/hjikUy3Qwemkgrwzi4BVdPpVszraoKW8Js=")]
    [InlineData("ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBPqGNwzRXZVMtk0Xe6jCuMkAibHxn0KFKWdqjBKDTdiPt2VKxMXjdetX/yx7vT36g9OuVCQZ2gdWAj7IdSfkffgj6CVnmoCSQh2fXm2TkO79c1ECNW2mql7qzWaer0ekPA==")]
    [InlineData("ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAHp+XWPR/sUO2hsZrfZ5D90VH4F6Hv9jKyRZZIz5bvOTP4MdebHq5BelCib/dClOSfduiJI2pPh0Sx1Dc3c7b6+7QAUbIdzyENVzxQkagvOBs/VWetelF1s3hC3KxfcBmLV20NW7EFkpMp+B9GfukTLAK/4+d8r1D6oSfnI6xmMfZJxUQ==")]
    public void AKeySshKeygenWroteIsAccepted(string line)
    {
        SshPublicKey.Normalize(line + " jenkins@controller", out var error).Should().Be(line + " jenkins@controller\n");
        error.Should().BeNull();
    }

    [Fact]
    public void EverySupportedTypeIsAcceptedInItsOwnEncoding()
    {
        foreach (var type in SshPublicKey.KeyTypes)
        {
            SshPublicKey.Normalize($"{type} {Blob(type)}", out var error).Should().NotBeNull(type);
            error.Should().BeNull();
        }
    }

    [Fact]
    public void ALengthPrefixBeyondTheBlobIsRefused()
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
    public void TheBlockGoesBeforeTheFirstMatchSoItsKeysFileWins()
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
    public void ApplyingAgainReplacesTheBlockInsteadOfStackingIt()
    {
        var once = SshdConfigEditor.Apply(StockConfig, "jenkins");
        var twice = SshdConfigEditor.Apply(once, "jenkins");
        var other = SshdConfigEditor.Apply(once, "corp\\builder");

        twice.Should().Be(once);
        other.Split(SshdConfigEditor.BeginMarker).Should().HaveCount(2);
        other.Should().Contain("Match User corp\\builder").And.NotContain("Match User jenkins");
    }

    [Fact]
    public void RemovingRestoresTheOriginalText()
    {
        var applied = SshdConfigEditor.Apply(StockConfig, "jenkins");

        SshdConfigEditor.Remove(applied, out var removed).Should().Be(StockConfig);
        removed.Should().BeTrue();
    }

    [Fact]
    public void RemovingWithoutABlockChangesNothing()
    {
        SshdConfigEditor.Remove(StockConfig, out var removed).Should().BeSameAs(StockConfig);
        removed.Should().BeFalse();
    }

    [Fact]
    public void WithoutAMatchTheBlockIsAppendedOnce()
    {
        const string config = "Port 2222\n\n\n";

        var once = SshdConfigEditor.Apply(config, "jenkins");

        once.Should().StartWith("Port 2222\n\n" + SshdConfigEditor.BeginMarker).And.EndWith(SshdConfigEditor.EndMarker + "\n");
        SshdConfigEditor.Apply(once, "jenkins").Should().Be(once);
    }

    [Fact]
    public void CRLFFilesKeepCRLF()
    {
        var crlf = StockConfig.ReplaceLineEndings("\r\n");

        var updated = SshdConfigEditor.Apply(crlf, "jenkins");

        updated.Replace("\r\n", "", StringComparison.Ordinal).Should().NotContain("\n");
        SshdConfigEditor.Remove(updated, out _).Should().Be(crlf);
    }

    [Fact]
    public void AnUnterminatedBlockIsRemovedUpToTheNextMatchOnly()
    {
        var damaged = $"Port 22\n{SshdConfigEditor.BeginMarker}\nMatch User jenkins\n    PasswordAuthentication no\nMatch Group administrators\n    X11Forwarding no\n";

        var result = SshdConfigEditor.Remove(damaged, out var removed);

        removed.Should().BeTrue();
        result.Should().Be("Port 22\nMatch Group administrators\n    X11Forwarding no\n");
    }

    [Fact]
    public void ABeginMarkerOnTheLastLineIsRemovedWithoutThrowing()
    {
        SshdConfigEditor.Remove($"Port 22\n{SshdConfigEditor.BeginMarker}", out var removed).Should().Be("Port 22");
        removed.Should().BeTrue();
    }

    [Theory]
    [InlineData("", "22")]
    [InlineData("#Port 2200\n", "22")]
    [InlineData("Port 2222\n", "2222")]
    [InlineData("  port\t2022\nPort 2023\n", "2022,2023")]
    [InlineData("Port 0\nPort 70000\nPort 2024\n", "2024")]
    [InlineData("Match User x\nPort 2222\n", "22")]
    [InlineData("ListenAddress 0.0.0.0:2222\n", "2222")]
    [InlineData("Port 2200\nListenAddress 0.0.0.0\nListenAddress [::]:2300\n", "2200,2300")]
    [InlineData("Port=2222\nPort = 2223\n", "2222,2223")]
    [InlineData("ListenAddress=0.0.0.0:2222\n", "2222")]
    [InlineData("Match=all\nPort 2222\n", "22")]
    public void ThePortsAreTheGlobalPortAndListenAddressOnes(string config, string expected)
    {
        string.Join(",", SshdConfigEditor.ConfiguredPorts(config)).Should().Be(expected);
    }

    [Fact]
    public void APortGoesBeforeTheBlockAndReplacesTheFilesOwnPortUntilRemoved()
    {
        var config = "Port 22\n" + StockConfig;

        var applied = SshdConfigEditor.Apply(config, "jenkins", 2200);

        applied.Should().Contain(SshdConfigEditor.ReplacedPrefix + "Port 22\n");
        applied.IndexOf("Port 2200\n", StringComparison.Ordinal).Should().BeLessThan(applied.IndexOf("Match User jenkins", StringComparison.Ordinal));
        string.Join(",", SshdConfigEditor.ConfiguredPorts(applied)).Should().Be("2200");
        SshdConfigEditor.ManagedPort(applied).Should().Be(2200);
        SshdConfigEditor.Apply(applied, "jenkins").Should().Be(applied, "a re-run without a port keeps the earlier one");
        SshdConfigEditor.Apply(applied, "jenkins", 2300).Should().Be(SshdConfigEditor.Apply(config, "jenkins", 2300));
        SshdConfigEditor.Remove(applied, out var removed).Should().Be(config);
        removed.Should().BeTrue();
    }

    [Fact]
    public void LinesUsingTheEqualsSeparatorAreReadAsSshdReadsThem()
    {
        var config = "Port=22\nSubsystem sftp sftp-server.exe\n\nMatch=all\n    X11Forwarding no\n";

        var applied = SshdConfigEditor.Apply(config, "jenkins", 2200);

        applied.Should().Contain(SshdConfigEditor.ReplacedPrefix + "Port=22\n");
        applied.IndexOf(SshdConfigEditor.EndMarker, StringComparison.Ordinal)
            .Should().BeLessThan(applied.IndexOf("Match=all", StringComparison.Ordinal), "the block and its Port go before Match=all");
        string.Join(",", SshdConfigEditor.ConfiguredPorts(applied)).Should().Be("2200");
        SshdConfigEditor.Remove(applied, out _).Should().Be(config);
    }

    [Theory]
    [InlineData("ListenAddress 0.0.0.0:2222\n", 2200, "ListenAddress 0.0.0.0:2222")]
    [InlineData("ListenAddress 0.0.0.0:2222\n", 2222, "")]
    [InlineData("ListenAddress 0.0.0.0\n", 2200, "")]
    [InlineData("Match User x\nListenAddress 0.0.0.0:2222\n", 2200, "")]
    [InlineData("ListenAddress=0.0.0.0:2222\n", 2200, "ListenAddress=0.0.0.0:2222")]
    public void ListenAddressesWithAnotherPortAreFound(string config, int port, string expected)
    {
        string.Join(";", SshdConfigEditor.ListenAddressesOffPort(config, port)).Should().Be(expected);
    }

    // ─── SshAgentAccount ─────────────────────────────────────────────────────

    [Theory]
    [InlineData(null, null, "jenkins", true, "jenkins", ".\\jenkins")]
    [InlineData("  ", null, "jenkins", true, "jenkins", ".\\jenkins")]
    [InlineData("Builder", null, "Builder", true, "builder", ".\\Builder")]
    [InlineData(".\\builder", null, "builder", true, "builder", ".\\builder")]
    [InlineData("build01\\builder", null, "builder", true, "builder", ".\\builder")]
    [InlineData("CORP\\Builder", "CORP", "Builder", false, "corp\\builder", "CORP\\Builder")]
    public void AccountNamesParse(string? name, string? domain, string user, bool local, string pattern, string lookup)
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
    public void UnusableAccountNamesAreRefused(string name, string reason)
    {
        SshAgentAccount.Parse(name, Machine, out var error).Should().BeNull();
        error.Should().Contain(reason);
    }

    [Fact]
    public void ALongDomainUserNameIsLeftToTheDomain()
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
    public void ShellNamesResolveToTheirExe(string name, bool isCmd)
    {
        var shell = SshShell.Resolve(name, Windows, ProgramFiles, _ => true, out var error);

        error.Should().BeNull();
        shell!.IsCmd.Should().Be(isCmd);
        shell.Path.Should().EndWith(".exe");
        Path.IsPathFullyQualified(shell.Path).Should().BeTrue();
    }

    [Fact]
    public void AFullPathIsTakenAsGiven()
    {
        var path = Path.Join(ProgramFiles, "Git", "bin", "bash.exe");

        SshShell.Resolve($"\"{path}\"", Windows, ProgramFiles, _ => true, out _)!.Path.Should().Be(path);
    }

    [Theory]
    [InlineData("bash", "expected cmd")]
    [InlineData("pwsh", "does not exist")]
    public void UnknownOrMissingShellsAreRefused(string name, string reason)
    {
        SshShell.Resolve(name, Windows, ProgramFiles, _ => false, out var error).Should().BeNull();
        error.Should().Contain(reason);
    }

    // ─── SshSetup ────────────────────────────────────────────────────────────

    private static SshSetupOptions Options(SshShell? shell = null, bool firewall = true, string account = "jenkins",
        int? port = null, string? remote = null) =>
        new(SshAgentAccount.Parse(account, Machine, out _)!, Ed25519 + "\n", shell, firewall, Port: port, FirewallRemote: remote);

    [Fact]
    public void ADnsDomainAccountIsSetUpUnderItsNetbiosName()
    {
        var host = new FakeSshHost();
        host.Accounts.Add("corp.example.com\\builder");
        host.WindowsNames["corp.example.com\\builder"] = "CORP\\builder";
        var log = new List<string>();

        SshSetup.Apply(Options(account: "corp.example.com\\builder"), host, log.Add).Should().BeTrue();

        host.Files[host.Path("sshd_config")].Should().Contain("Match User corp\\builder")
            .And.NotContain("corp.example.com");
        host.Calls.Should().Contain($"WriteAuthorizedKeys {host.Path(SshdConfigEditor.AuthorizedKeysFileName)} CORP\\builder");
        log.Should().Contain(l => l.Contains("Using CORP\\builder, the name Windows gives corp.example.com\\builder"));
    }

    [Theory]
    [InlineData(null, "corp.example.com\\builder")]
    [InlineData("", "corp.example.com\\builder")]
    [InlineData("CORP\\", "corp.example.com\\builder")]
    [InlineData("CORP\\builder", "CORP\\builder")]
    public void TheWindowsNameReplacesADomainAccountNameOnlyWhenUsable(string? windowsName, string expected)
    {
        SshAgentAccount.Parse("corp.example.com\\builder", Machine, out _)!.WithWindowsName(windowsName)
            .QualifiedName.Should().Be(expected);
        SshAgentAccount.Parse("jenkins", Machine, out _)!.WithWindowsName("PC\\jenkins").QualifiedName.Should().Be("jenkins");
    }

    [Fact]
    public void AFreshMachineIsSetUpInOrder()
    {
        var host = new FakeSshHost { State = SshServerState.NotInstalled };

        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();

        host.Calls.Should().Equal(
            "InstallServer", "CreateConfigDirectory", "StartServer", "AccountExists jenkins", "CreateLocalUser jenkins",
            $"ValidateConfig {host.Path("sshd_config" + SshSetup.CandidateSuffix)}",
            "CopyFile sshd_config sshd_config.jenkinsasservice.undo",
            $"WriteAuthorizedKeys {host.Path(SshdConfigEditor.AuthorizedKeysFileName)} jenkins",
            "ReplaceFile", "RestartServer", $"SetFirewallRule {SshSetup.FirewallRuleName} 22");
        host.Files.Keys.Should().NotContain(k => k.Contains(".jenkinsasservice.undo", StringComparison.Ordinal)
            || k.EndsWith(SshSetupSnapshot.MarkerName(SshSetupSnapshot.Kind.Run), StringComparison.Ordinal));
        host.Files[host.Path("sshd_config")].Should().Contain("Match User jenkins");
        host.Files[host.Path(SshdConfigEditor.AuthorizedKeysFileName)].Should().Be(Ed25519 + "\n");
        host.Files.Should().NotContainKey(host.Path("sshd_config" + SshSetup.CandidateSuffix));
    }

    [Fact]
    public void ASecondRunNeitherRewritesSshdConfigNorRestartsSshd()
    {
        var host = new FakeSshHost();
        SshSetup.Apply(Options(), host, _ => { });
        host.Calls.Clear();

        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();

        host.Calls.Should().NotContain(c => c.StartsWith("ValidateConfig", StringComparison.Ordinal) || c == "RestartServer")
            .And.NotContain(c => c.StartsWith("CreateLocalUser", StringComparison.Ordinal));
    }

    [Fact]
    public void AConfigSshdRejectsIsNeverSwappedIn()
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
    public void AMissingDomainAccountIsNotCreated()
    {
        var host = new FakeSshHost();
        var log = new List<string>();

        SshSetup.Apply(Options(account: "CORP\\builder"), host, log.Add).Should().BeFalse();

        host.Calls.Should().NotContain(c => c.StartsWith("CreateLocalUser", StringComparison.Ordinal));
        log[^1].Should().Contain("must exist");
    }

    [Fact]
    public void AFailedCapabilityInstallStopsBeforeAnythingElse()
    {
        var host = new FakeSshHost { State = SshServerState.NotInstalled, InstallError = "0x800f0954" };
        var log = new List<string>();

        SshSetup.Apply(Options(), host, log.Add).Should().BeFalse();

        host.Calls.Should().Equal("InstallServer");
        log[^1].Should().Contain("0x800f0954").And.Contain("Add-WindowsCapability");
    }

    [Fact]
    public void TheFirewallRuleIsOptionalAndFollowsTheConfiguredPort()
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
    public void TheFirewallRuleOpensAListenAddressPort()
    {
        var host = new FakeSshHost();
        host.Files[host.Path("sshd_config")] = "ListenAddress 0.0.0.0:2222\n" + StockConfig;

        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();

        host.Calls.Should().Contain($"SetFirewallRule {SshSetup.FirewallRuleName} 2222");
    }

    [Fact]
    public void TheFirewallRuleFollowsThePortsSshdTReports()
    {
        var host = new FakeSshHost
        {
            Effective = "port 22\nlistenaddress 0.0.0.0:2022\nlistenaddress [::]:2022\npubkeyauthentication yes\npasswordauthentication no\n"
                + $"authenticationmethods publickey\nauthorizedkeysfile {SshdConfigEditor.AuthorizedKeysConfigPath}\n",
        };

        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();

        host.Calls.Should().Contain($"SetFirewallRule {SshSetup.FirewallRuleName} 2022");
    }

    [Fact]
    public void FirewallFalseRemovesTheRuleAnEarlierRunAdded()
    {
        var host = new FakeSshHost();
        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();
        host.FirewallRules.Should().ContainKey(SshSetup.FirewallRuleName);
        var log = new List<string>();

        SshSetup.Apply(Options(firewall: false), host, log.Add).Should().BeTrue();

        host.FirewallRules.Should().BeEmpty();
        log.Should().Contain(l => l.Contains($"removed the rule '{SshSetup.FirewallRuleName}'", StringComparison.Ordinal));
    }

    [Fact]
    public void TheFirewallRuleIsLimitedToTheGivenRemoteAddresses()
    {
        var host = new FakeSshHost();
        var log = new List<string>();

        SshSetup.Apply(Options(remote: "10.0.0.0/24"), host, log.Add).Should().BeTrue();

        host.FirewallRules[SshSetup.FirewallRuleName].Should().Be("22 10.0.0.0/24");
        log.Should().Contain(l => l.Contains("allowed from 10.0.0.0/24 only", StringComparison.Ordinal));
    }

    [Fact]
    public void APortMovesSshdTheRuleAndTheProbeAndSurvivesARerunWithoutIt()
    {
        var host = new FakeSshHost();
        var log = new List<string>();

        SshSetup.Apply(Options(port: 2200), host, log.Add).Should().BeTrue(string.Join("\n", log));

        host.Files[host.Path("sshd_config")].Should().Contain("Port 2200");
        host.FirewallRules[SshSetup.FirewallRuleName].Should().Be("2200");
        host.Probes.Should().Equal(("::1", 2200));
        log.Should().Contain(l => l.Contains("sshd listens on port 2200 (for every SSH user", StringComparison.Ordinal));
        log[^1].Should().Contain("on port 2200");

        host.Calls.Clear();
        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();
        host.Calls.Should().NotContain("RestartServer");
        host.FirewallRules[SshSetup.FirewallRuleName].Should().Be("2200");

        SshSetup.Remove(host, _ => { }).Should().BeTrue();
        host.Files[host.Path("sshd_config")].Should().Be(StockConfig);
    }

    [Fact]
    public void APortAListenAddressOverridesIsRefusedBeforeAnythingChanges()
    {
        var host = new FakeSshHost();
        var config = "ListenAddress 0.0.0.0:2222\n" + StockConfig;
        host.Files[host.Path("sshd_config")] = config;
        var log = new List<string>();

        SshSetup.Apply(Options(port: 2200), host, log.Add).Should().BeFalse();

        host.Files[host.Path("sshd_config")].Should().Be(config);
        log[^1].Should().Contain("ListenAddress 0.0.0.0:2222").And.Contain("--port 2200 cannot take effect");
    }

    [Fact]
    public void SshdListeningElsewhereThanThePortFailsTheSetup()
    {
        var host = new FakeSshHost
        {
            Effective = "port 22\npubkeyauthentication yes\npasswordauthentication no\nauthenticationmethods publickey\n"
                + $"authorizedkeysfile {SshdConfigEditor.AuthorizedKeysConfigPath}\n",
        };
        var log = new List<string>();

        SshSetup.Apply(Options(port: 2200), host, log.Add).Should().BeFalse();

        log.Should().Contain(l => l.Contains("not on --port 2200", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("10.0.0.5", "10.0.0.5")]
    [InlineData(" 10.0.0.0/24 , localsubnet", "10.0.0.0/24,LocalSubnet")]
    [InlineData("10.0.0.5-10.0.0.9", "10.0.0.5-10.0.0.9")]
    [InlineData("fe80::1,2001:db8::/32", "fe80::1,2001:db8::/32")]
    [InlineData("", null)]
    [InlineData("  ", null)]
    public void FirewallRemoteAddressesAreNormalized(string text, string? expected)
    {
        SshFirewallRemote.Normalize(text, out var error).Should().Be(expected);
        error.Should().BeNull();
    }

    [Theory]
    [InlineData("10")]
    [InlineData("0x0a.0.0.1")]
    [InlineData("10.0.0.0/33")]
    [InlineData("10.0.0.0/")]
    [InlineData("10.0.0.1 x")]
    [InlineData("10.0.0.1\" x")]
    [InlineData("fe80::1%eth0")]
    [InlineData("10.0.0.1-fe80::1")]
    [InlineData("10.0.0.1,")]
    [InlineData("controller.corp")]
    public void UnusableFirewallRemoteAddressesAreRefused(string text)
    {
        SshFirewallRemote.Normalize(text, out var error).Should().BeNull();
        error.Should().Contain("is not an IP address");
    }

    [Fact]
    public void CmdIsNotWrittenWhenNoDefaultShellIsSet()
    {
        var host = new FakeSshHost();

        SshSetup.Apply(Options(new SshShell(@"C:\Windows\System32\cmd.exe", IsCmd: true)), host, _ => { });

        host.DefaultShell.Should().BeNull();
    }

    [Fact]
    public void AChosenShellReplacesADifferentOneAndSaysSo()
    {
        var host = new FakeSshHost { DefaultShell = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" };
        var log = new List<string>();

        SshSetup.Apply(Options(new SshShell(@"C:\Windows\System32\cmd.exe", IsCmd: true)), host, log.Add);

        host.DefaultShell.Should().Be(@"C:\Windows\System32\cmd.exe");
        log.Should().Contain(l => l.Contains("changed from", StringComparison.Ordinal) && l.Contains("every SSH user", StringComparison.Ordinal));
    }

    [Fact]
    public void NoShellLeavesTheDefaultShellAlone()
    {
        var host = new FakeSshHost { DefaultShell = @"C:\tools\bash.exe" };

        SshSetup.Apply(Options(), host, _ => { });

        host.DefaultShell.Should().Be(@"C:\tools\bash.exe");
    }

    [Fact]
    public void RemoveUndoesTheBlockTheKeysFileAndTheRule()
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
    public void RemoveOnAnUntouchedMachineChangesNothing()
    {
        var host = new FakeSshHost();

        SshSetup.Remove(host, _ => { }).Should().BeTrue();

        host.Calls.Should().NotContain("ReplaceFile").And.NotContain("RestartServer");
    }

    // ─── putting a working setup back (snapshot) ─────────────────────────────

    private static readonly string Rotated = $"ssh-ed25519 {Blob("ssh-ed25519")} rotated@controller\n";

    private static IEnumerable<string> SnapshotFiles(FakeSshHost host) =>
        host.Files.Keys.Where(k => k.Contains(".jenkinsasservice.undo", StringComparison.Ordinal)
            || k.Contains(".jenkinsasservice.rollback", StringComparison.Ordinal)
            || k.EndsWith(SshSetupSnapshot.MarkerName(SshSetupSnapshot.Kind.Run), StringComparison.Ordinal)
            || k.EndsWith(SshSetupSnapshot.MarkerName(SshSetupSnapshot.Kind.Install), StringComparison.Ordinal));

    [Fact]
    public void AFailedRerunPutsBackTheKeysSshdConfigAndFirewallRuleThatWorked()
    {
        var host = new FakeSshHost();
        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();
        var config = host.Files[host.Path("sshd_config")];
        host.BannerError = "connection refused";
        var log = new List<string>();

        SshSetup.Apply(Options(port: 2200) with { AuthorizedKeys = Rotated }, host, log.Add).Should().BeFalse();

        host.Files[host.Path(SshdConfigEditor.AuthorizedKeysFileName)].Should().Be(Ed25519 + "\n");
        host.Files[host.Path("sshd_config")].Should().Be(config);
        host.FirewallRules[SshSetup.FirewallRuleName].Should().Be("22");
        SshFirewallState.Read(host).Ports.Should().Equal(22);
        SnapshotFiles(host).Should().BeEmpty();
        log[^1].Should().Contain("as it was before this run");
    }

    [Fact]
    public void AFailedRerunForAnotherAccountWithTheSameKeyGivesTheKeysFileBackToTheFirst()
    {
        var host = new FakeSshHost();
        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();
        var keys = host.Path(SshdConfigEditor.AuthorizedKeysFileName);
        host.BannerError = "connection refused";

        SshSetup.Apply(Options(account: "builder"), host, _ => { }).Should().BeFalse();

        host.Calls.Should().Contain($"WriteAuthorizedKeys {keys} builder");
        host.Files[keys].Should().Be(Ed25519 + "\n");
        host.Readers[keys].Should().Be("jenkins", "the snapshot's copy and its DACL are put back although the text matches");
    }

    [Fact]
    public void TheInstallersRollbackGivesTheKeysFileBackToTheEarlierAccount()
    {
        var host = new FakeSshHost();
        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();
        var keys = host.Path(SshdConfigEditor.AuthorizedKeysFileName);

        SshSetup.Snapshot(host, _ => { }).Should().BeTrue();
        SshSetup.Apply(Options(account: "builder"), host, _ => { }).Should().BeTrue();
        host.Readers[keys].Should().Be("builder");
        SshSetup.Rollback(host, _ => { }).Should().BeTrue();

        host.Readers[keys].Should().Be("jenkins");
    }

    [Fact]
    public void AFailedFirstRunLeavesNoKeysFileBlockOrRule()
    {
        var host = new FakeSshHost { BannerError = "connection refused" };

        SshSetup.Apply(Options(), host, _ => { }).Should().BeFalse();

        host.Files[host.Path("sshd_config")].Should().Be(StockConfig);
        host.Files.Should().NotContainKey(host.Path(SshdConfigEditor.AuthorizedKeysFileName));
        host.FirewallRules.Should().BeEmpty();
        SnapshotFiles(host).Should().BeEmpty();
    }

    [Fact]
    public void SshdFailingToRestartPutsTheOldConfigBackAndARetryRestartsIt()
    {
        var host = new FakeSshHost();
        host.RestartErrors.Enqueue("service did not start");
        var log = new List<string>();

        SshSetup.Apply(Options(), host, log.Add).Should().BeFalse();

        host.Files[host.Path("sshd_config")].Should().Be(StockConfig);
        log.Should().Contain(l => l.Contains("could not be restarted", StringComparison.Ordinal));
        host.Calls.Clear();

        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();

        host.Calls.Should().Contain("ReplaceFile").And.Contain("RestartServer");
        host.Files[host.Path("sshd_config")].Should().Contain("Match User jenkins");
    }

    [Fact]
    public void AFirewallRuleThatCannotBeDeletedFailsInsteadOfCountingAsNone()
    {
        var host = new FakeSshHost();
        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();
        host.RemoveFirewallError = "netsh could not delete the firewall rule (exit code 1).";
        var log = new List<string>();

        SshSetup.Apply(Options(firewall: false), host, log.Add).Should().BeFalse();
        log.Should().Contain(l => l.Contains("netsh could not delete", StringComparison.Ordinal));

        SshSetup.Remove(host, log.Add).Should().BeFalse();
        host.FirewallRules.Should().ContainKey(SshSetup.FirewallRuleName);
        SshFirewallState.Read(host).HasRule.Should().BeTrue("the state still names the rule, so a re-run removes it");

        host.RemoveFirewallError = null;
        SshSetup.Remove(host, _ => { }).Should().BeTrue();
        host.FirewallRules.Should().BeEmpty();
        host.Files.Should().NotContainKey(host.Path(SshFirewallState.FileName));
    }

    [Fact]
    public void RemoteAddressesDisableTheStockRuleUntilARunWithoutThemOrRemove()
    {
        var host = new FakeSshHost();
        var log = new List<string>();

        SshSetup.Apply(Options(remote: "10.0.0.5"), host, log.Add).Should().BeTrue();
        host.StockRuleEnabled.Should().BeFalse();
        SshFirewallState.Read(host).DisabledStockRule.Should().BeTrue();
        log.Should().Contain(l => l.Contains($"disabled OpenSSH's own rule '{SshFirewallState.StockRuleId}'", StringComparison.Ordinal));

        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();
        host.StockRuleEnabled.Should().BeTrue();

        SshSetup.Apply(Options(remote: "10.0.0.5"), host, _ => { }).Should().BeTrue();
        SshSetup.Remove(host, _ => { }).Should().BeTrue();
        host.StockRuleEnabled.Should().BeTrue();
        host.Files.Should().NotContainKey(host.Path(SshFirewallState.FileName));
    }

    [Fact]
    public void RemoteAddressesFailWhileAnotherAllowRuleAdmitsTheSshPortAndUndoTheRun()
    {
        var host = new FakeSshHost();
        host.OtherRules.Add("Open SSH to all");
        var log = new List<string>();

        SshSetup.Apply(Options(remote: "10.0.0.5"), host, log.Add).Should().BeFalse();

        log.Should().Contain(l => l.Contains("other enabled Windows Firewall rules also admit TCP 22: 'Open SSH to all'", StringComparison.Ordinal)
            && l.Contains("Disable-NetFirewallRule", StringComparison.Ordinal));
        host.FirewallRules.Should().BeEmpty("the failed run is rolled back");
        host.StockRuleEnabled.Should().BeTrue();
        host.Files.Should().NotContainKey(host.Path(SshFirewallState.FileName));

        host.OtherRules.Clear();
        SshSetup.Apply(Options(remote: "10.0.0.5"), host, _ => { }).Should().BeTrue();
        host.FirewallRules[SshSetup.FirewallRuleName].Should().Be("22 10.0.0.5");
    }

    [Fact]
    public void RemoteAddressesFailWhenTheOtherRulesCannotBeRead()
    {
        var host = new FakeSshHost { OtherRulesError = "exit code 1" };
        var log = new List<string>();

        SshSetup.Apply(Options(remote: "10.0.0.5"), host, log.Add).Should().BeFalse();

        log.Should().Contain(l => l.Contains("could not be checked: exit code 1", StringComparison.Ordinal));
        host.StockRuleEnabled.Should().BeTrue();
    }

    [Fact]
    public void WithoutRemoteAddressesOtherAllowRulesAreNotChecked()
    {
        var host = new FakeSshHost { OtherRulesError = "unreadable" };
        host.OtherRules.Add("Open SSH to all");

        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();
    }

    [Fact]
    public void AStockRuleSomeoneElseDisabledStaysDisabled()
    {
        var host = new FakeSshHost { StockRuleEnabled = false };

        SshSetup.Apply(Options(remote: "10.0.0.5"), host, _ => { }).Should().BeTrue();
        SshSetup.Remove(host, _ => { }).Should().BeTrue();

        host.Calls.Should().NotContain(c => c.StartsWith("EnableFirewallRule", StringComparison.Ordinal));
        host.StockRuleEnabled.Should().BeFalse();
    }

    [Fact]
    public void AStockRuleThatCannotBeDisabledFailsTheRunAndIsLeftEnabled()
    {
        var host = new FakeSshHost { EnableRuleError = "access denied" };
        var log = new List<string>();

        SshSetup.Apply(Options(remote: "10.0.0.5"), host, log.Add).Should().BeFalse();

        log.Should().Contain(l => l.Contains("could not limit sshd", StringComparison.Ordinal));
        host.StockRuleEnabled.Should().BeTrue();
        host.FirewallRules.Should().BeEmpty();
    }

    [Fact]
    public void AnotherPortSshdListensOnBesidesTheGivenOneFailsTheSetup()
    {
        var host = new FakeSshHost
        {
            Effective = "port 2200\nport 22\npubkeyauthentication yes\npasswordauthentication no\n"
                + $"authenticationmethods publickey\nauthorizedkeysfile {SshdConfigEditor.AuthorizedKeysConfigPath}\n",
        };
        var log = new List<string>();

        SshSetup.Apply(Options(port: 2200), host, log.Add).Should().BeFalse();

        log.Should().Contain(l => l.Contains("sshd listens on port 22 as well as on --port 2200", StringComparison.Ordinal));
    }

    [Fact]
    public void TheInstallersRollbackPutsAnEarlierSetupBackInsteadOfRemovingIt()
    {
        var host = new FakeSshHost();
        SshSetup.Apply(Options(remote: "10.0.0.5"), host, _ => { }).Should().BeTrue();
        var config = host.Files[host.Path("sshd_config")];

        SshSetup.Snapshot(host, _ => { }).Should().BeTrue();
        SshSetup.Apply(Options(port: 2200) with { AuthorizedKeys = Rotated }, host, _ => { }).Should().BeTrue();
        SshSetup.Rollback(host, _ => { }).Should().BeTrue();

        host.Files[host.Path(SshdConfigEditor.AuthorizedKeysFileName)].Should().Be(Ed25519 + "\n");
        SshSetup.Snapshot(host, _ => { });
        SshSetup.DiscardSnapshot(host, _ => { }).Should().BeTrue();
        host.Files[host.Path("sshd_config")].Should().Be(config);
        host.FirewallRules[SshSetup.FirewallRuleName].Should().Be("22 10.0.0.5");
        host.StockRuleEnabled.Should().BeFalse();
        SnapshotFiles(host).Should().BeEmpty();
    }

    [Fact]
    public void TheInstallersRollbackWithoutAnEarlierSetupRemovesWhatSetupAdded()
    {
        var host = new FakeSshHost();
        SshSetup.Snapshot(host, _ => { }).Should().BeTrue();
        SshSetup.Apply(Options(remote: "10.0.0.5"), host, _ => { }).Should().BeTrue();

        SshSetup.Rollback(host, _ => { }).Should().BeTrue();

        host.Files[host.Path("sshd_config")].Should().Be(StockConfig);
        host.Files.Should().NotContainKey(host.Path(SshdConfigEditor.AuthorizedKeysFileName));
        host.FirewallRules.Should().BeEmpty();
        host.StockRuleEnabled.Should().BeTrue();
        SnapshotFiles(host).Should().BeEmpty();
    }

    [Theory]
    [InlineData(new[] { "remove-ssh", "--snapshot", "true" }, true, false)]
    [InlineData(new[] { "remove-ssh", "--rollback", "true" }, false, true)]
    [InlineData(new[] { "remove-ssh", "--snapshot", "", "--remove-server", "true" }, false, false)]
    public void SnapshotAndRollbackParse(string[] args, bool snapshot, bool rollback)
    {
        var (options, error) = RemoveSshCommand.Parse(args);

        error.Should().BeNull();
        options!.Snapshot.Should().Be(snapshot);
        options.Rollback.Should().Be(rollback);
        options.DiscardSnapshot.Should().BeFalse();
        RemoveSshCommand.Parse(["remove-ssh", "--discard-snapshot", "true"]).Options!.DiscardSnapshot.Should().BeTrue();
        RemoveSshCommand.Parse(["remove-ssh", "--discard-snapshot", "1"]).Options!.DiscardSnapshot.Should().BeFalse("only true is on");
    }

    [Theory]
    [InlineData("--snapshot", "true", "--rollback", "true")]
    [InlineData("--rollback", "true", "--delete-account", "true")]
    [InlineData("--discard-snapshot", "true", "--snapshot", "true")]
    public void SnapshotAndRollbackEachGoAlone(params string[] args)
    {
        RemoveSshCommand.Parse(["remove-ssh", .. args]).Error.Should().Contain("each go alone");
    }

    // ─── opt-in removal (uninstall's advanced choices) ──────────────────────

    private static readonly SshShell Pwsh = new(@"C:\Program Files\PowerShell\7\pwsh.exe", IsCmd: false);
    private static readonly SshRemoveOptions Everything = new(RemoveServer: true, RestoreShell: true, DeleteAccount: true);

    private static SshCreatedAccount Created(string user) => new(user, FakeSshHost.SidOf(user));

    [Fact]
    public void OnlyTheAccountSetupCreatedIsDeletedNotANamesake()
    {
        var host = new FakeSshHost();
        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();
        host.Sids["jenkins"] = "S-1-5-21-replaced";
        var log = new List<string>();

        SshSetup.Remove(host, log.Add, new SshRemoveOptions(DeleteAccount: true)).Should().BeTrue();

        host.Accounts.Should().Contain("jenkins");
        host.Calls.Should().NotContain(c => c.StartsWith("DeleteLocalUser", StringComparison.Ordinal));
        log.Should().Contain(l => l.Contains("not deleted: it is another account (S-1-5-21-replaced)", StringComparison.Ordinal));
        host.Files.Should().NotContainKey(host.Path(SshSetupRecord.FileName), "it is no longer setup-ssh's to delete");
    }

    [Fact]
    public void AnAccountRecordedByNameOnlyIsNeverDeleted()
    {
        var host = new FakeSshHost();
        host.Accounts.Add("jenkins");
        host.Files[host.Path(SshSetupRecord.FileName)] = "InstalledServer=0\nCreatedAccount=jenkins\n";
        var log = new List<string>();

        SshSetup.Remove(host, log.Add, new SshRemoveOptions(DeleteAccount: true)).Should().BeTrue();

        host.Accounts.Should().Contain("jenkins");
        log.Should().Contain(l => l.Contains("recorded without its SID", StringComparison.Ordinal));
    }

    [Fact]
    public void AnAccountCreatedMeanwhileBySomeoneElseIsUsedButNotRecorded()
    {
        var host = new FakeSshHost { CreateUserExisted = true };

        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();

        host.Files.Should().NotContainKey(host.Path(SshSetupRecord.FileName));
    }

    [Fact]
    public void AnAccountCreatedButLeftHalfSetUpIsStillRecorded()
    {
        var host = new FakeSshHost { CreateUserError = "the user was created, but adding it to Users failed with 5." };
        var log = new List<string>();

        SshSetup.Apply(Options(), host, log.Add).Should().BeFalse();

        RecordOf(host).CreatedAccounts.Should().BeEquivalentTo([Created("jenkins")]);
        log[^1].Should().Contain("adding it to Users failed");
    }

    [Fact]
    public void ACapabilityInstalledBeforeSshdFailedToStartIsRecorded()
    {
        var host = new FakeSshHost { State = SshServerState.NotInstalled, StartError = "1053" };

        SshSetup.Apply(Options(), host, _ => { }).Should().BeFalse();

        RecordOf(host).InstalledServer.Should().BeTrue();
    }

    [Fact]
    public void AFailedFirstStartWithNoSshFolderYetIsRecordedAndARetryCanRemoveTheServer()
    {
        // A fresh install: %ProgramData%\ssh does not exist until something creates it.
        var host = new FakeSshHost { State = SshServerState.NotInstalled, StartError = "1053", ConfigDirectoryExists = false };
        var log = new List<string>();

        SshSetup.Apply(Options(), host, log.Add).Should().BeFalse();

        host.Calls.Should().StartWith(["InstallServer", "CreateConfigDirectory", "StartServer"]);
        RecordOf(host).InstalledServer.Should().BeTrue("the folder was made before sshd's start failed");
        log.Should().NotContain(l => l.Contains("will not remove it", StringComparison.Ordinal));

        host.StartError = null;
        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue("the retry finds the capability installed");
        RecordOf(host).InstalledServer.Should().BeTrue("the retry keeps what the first run recorded");

        SshSetup.Remove(host, _ => { }, new SshRemoveOptions(RemoveServer: true)).Should().BeTrue();
        host.State.Should().Be(SshServerState.NotInstalled);
    }

    [Fact]
    public void AnSshFolderThatCannotBeMadeAheadLeavesTheRecordToAfterTheStart()
    {
        var host = new FakeSshHost
        {
            State = SshServerState.NotInstalled, ConfigDirectoryExists = false, CreateDirectoryError = "Access is denied.",
        };
        var log = new List<string>();

        SshSetup.Apply(Options(), host, log.Add).Should().BeTrue();

        log.Should().Contain(l => l.Contains("could not be created ahead of sshd (Access is denied.)", StringComparison.Ordinal));
        RecordOf(host).InstalledServer.Should().BeTrue("sshd's own start made the folder");
    }

    [Fact]
    public void BothAFolderThatCannotBeMadeAndAFailedStartAreWarnedAbout()
    {
        var host = new FakeSshHost
        {
            State = SshServerState.NotInstalled, ConfigDirectoryExists = false, CreateDirectoryError = "Access is denied.",
            StartError = "1053",
        };
        var log = new List<string>();

        SshSetup.Apply(Options(), host, log.Add).Should().BeFalse();

        log.Should().Contain(l => l.Contains("so remove-ssh will not remove it", StringComparison.Ordinal));
        host.Files.Should().NotContainKey(host.Path(SshSetupRecord.FileName));
    }

    [Fact]
    public void AnUntrustedSshFolderMadeBeforeTheInstallStopsSetupBeforeAnythingIsInstalledOrWritten()
    {
        var host = new FakeSshHost { State = SshServerState.NotInstalled };
        host.DirectoryProblems.Enqueue("S-1-5-21-1-2-3-1001 may write to it (FullControl).");
        var log = new List<string>();
        var before = new Dictionary<string, string>(host.Files);

        SshSetup.Apply(Options(), host, log.Add).Should().BeFalse();

        host.Calls.Should().NotContain("InstallServer");
        host.Files.Should().Equal(before, "nothing is written into the folder");
        log.Should().Contain(l => l.Contains("is not safe to write into: S-1-5-21-1-2-3-1001 may write", StringComparison.Ordinal));
        log.Should().NotContain(l => l.Contains("did not record it", StringComparison.Ordinal));
    }

    [Fact]
    public void AnSshFolderMadeBySomeoneElseDuringTheInstallIsNotWrittenInto()
    {
        // Missing at the first check, then made by a local user before setup-ssh could create it.
        var host = new FakeSshHost { State = SshServerState.NotInstalled, ConfigDirectoryExists = false };
        host.DirectoryProblems.Enqueue("it is owned by S-1-5-21-1-2-3-1001, not by SYSTEM or Administrators.");
        var log = new List<string>();
        var before = new Dictionary<string, string>(host.Files);

        SshSetup.Apply(Options(), host, log.Add).Should().BeFalse();

        host.Calls.Should().Equal("InstallServer", "CreateConfigDirectory");
        host.Files.Should().Equal(before, "nothing is written into the folder");
        log.Should().Contain(l => l.Contains("did not record it, so remove-ssh will not remove it", StringComparison.Ordinal));
    }

    [Fact]
    public void AnSshFolderLeftUntrustedAfterSshdStartsIsNotWrittenInto()
    {
        var host = new FakeSshHost { State = SshServerState.NotRunning, ConfigDirectoryExists = false };
        var log = new List<string>();
        var before = new Dictionary<string, string>(host.Files);
        host.DirectoryProblems.Enqueue("it is a link (reparse point), not a plain folder.");

        SshSetup.Apply(Options(), host, log.Add).Should().BeFalse();

        host.Calls.Should().Equal("StartServer");
        host.Files.Should().Equal(before, "nothing is written into the folder");
        log[^1].Should().Contain("it is a link (reparse point)");
    }

    [Theory]
    [InlineData("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;AU)", null)]
    [InlineData("O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;CIIO;FA;;;CO)(A;OICI;0x1200a9;;;BU)", null)]
    [InlineData("O:BUD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", "owned by S-1-5-32-545")]
    [InlineData("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;CI;0x100116;;;BU)", "S-1-5-32-545 may write")]
    [InlineData("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;FA;;;AU)", "S-1-5-11 may write")]
    public void TheSshFolderCheckAcceptsOnlySystemAndAdministratorsAsOwnerAndWriters(string sddl, string? problem)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var security = new System.Security.AccessControl.DirectorySecurity();
        security.SetSecurityDescriptorSddlForm(sddl);

        var found = WindowsSshHost.DirectoryProblem(FileAttributes.Directory, security);

        if (problem is null)
        {
            found.Should().BeNull();
        }
        else
        {
            found.Should().Contain(problem);
        }
    }

    // 0x100004 lets users create a folder in a drive's root, and 0x1301bf is Modify.
    [Theory]
    [InlineData("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x100004;;;AU)(A;OICIIO;0x1301bf;;;AU)", true, null)]
    [InlineData("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;AU)", true, null)]
    [InlineData("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;AU)", false, "S-1-5-11 may write")]
    [InlineData("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)", true, "S-1-5-32-545 may write")]
    [InlineData("O:BUD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", false, "owned by S-1-5-32-545")]
    public void AFolderAboveIsRefusedOnlyWhenSomeoneElseCouldReplaceWhatItHolds(string sddl, bool isRoot, string? problem)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var security = new System.Security.AccessControl.DirectorySecurity();
        security.SetSecurityDescriptorSddlForm(sddl);

        var found = WindowsSshHost.AncestorProblem(FileAttributes.Directory, security, isRoot);

        if (problem is null)
        {
            found.Should().BeNull();
        }
        else
        {
            found.Should().Contain(problem);
        }
    }

    [Fact]
    public void TheSshFolderCheckRejectsALink()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var security = new System.Security.AccessControl.DirectorySecurity();
        security.SetSecurityDescriptorSddlForm(WindowsSshHost.ConfigDirectorySddl);

        WindowsSshHost.DirectoryProblem(FileAttributes.Directory | FileAttributes.ReparsePoint, security)
            .Should().Contain("link");
    }

    [Fact]
    public void ARollbackSetsTheRecordedRuleAgainEvenWhenTheStateFileAlreadyMatches()
    {
        var host = new FakeSshHost();
        var target = new SshFirewallState([2200], "10.0.0.0/24", DisabledStockRule: false);
        SshFirewallState.Write(host, target);
        host.FirewallRules[SshSetup.FirewallRuleName] = "2200";

        SshSetup.RestoreFirewall(host, target, _ => { }).Should().BeTrue();

        host.FirewallRules[SshSetup.FirewallRuleName].Should().Be("2200 10.0.0.0/24");
    }

    private static SshSetupRecord RecordOf(FakeSshHost host) =>
        SshSetupRecord.Parse(host.ReadText(host.Path(SshSetupRecord.FileName)));

    [Fact]
    public void SetupRecordsWhatItAddedBeyondSshdsFiles()
    {
        var host = new FakeSshHost { State = SshServerState.NotInstalled, DefaultShell = @"C:\tools\bash.exe" };

        SshSetup.Apply(Options(Pwsh), host, _ => { }).Should().BeTrue();

        RecordOf(host).Should().BeEquivalentTo(new SshSetupRecord(true, [Created("jenkins")], Pwsh.Path, @"C:\tools\bash.exe"));
    }

    [Fact]
    public void ARerunKeepsTheFirstRunsRecord()
    {
        var host = new FakeSshHost { State = SshServerState.NotInstalled };
        SshSetup.Apply(Options(Pwsh), host, _ => { }).Should().BeTrue();

        SshSetup.Apply(Options(new SshShell(@"C:\Windows\System32\cmd.exe", IsCmd: true)), host, _ => { }).Should().BeTrue();

        // The server and account were there by then, but setup-ssh still added them; the shell to put back is the first.
        RecordOf(host).Should().BeEquivalentTo(new SshSetupRecord(true, [Created("jenkins")], @"C:\Windows\System32\cmd.exe", null));
    }

    [Fact]
    public void SetupOnAPreparedMachineRecordsNothingToUndo()
    {
        var host = new FakeSshHost { DefaultShell = Pwsh.Path };
        host.Accounts.Add("jenkins");

        SshSetup.Apply(Options(Pwsh), host, _ => { }).Should().BeTrue();

        host.Files.Should().NotContainKey(host.Path(SshSetupRecord.FileName), "the MSI offers its uninstall choices only by it");
    }

    [Fact]
    public void RemoveWithoutOptionsKeepsTheServerTheShellAndTheAccount()
    {
        var host = new FakeSshHost { State = SshServerState.NotInstalled };
        SshSetup.Apply(Options(Pwsh), host, _ => { }).Should().BeTrue();

        SshSetup.Remove(host, _ => { }).Should().BeTrue();

        host.Calls.Should().NotContain(c => c.StartsWith("DeleteLocalUser", StringComparison.Ordinal)).And.NotContain("RemoveServer");
        host.DefaultShell.Should().Be(Pwsh.Path);
        RecordOf(host).Should().BeEquivalentTo(new SshSetupRecord(true, [Created("jenkins")], Pwsh.Path, null),
            "what is still in place stays setup-ssh's to undo later");
    }

    [Fact]
    public void AReinstallAfterARollbackCanStillRemoveWhatTheFirstInstallAdded()
    {
        var host = new FakeSshHost { State = SshServerState.NotInstalled };
        SshSetup.Apply(Options(Pwsh), host, _ => { }).Should().BeTrue();
        SshSetup.Remove(host, _ => { }).Should().BeTrue(); // a plain uninstall, or RollbackSetupSsh without a snapshot

        // The server and the account are there now, so this run adds neither.
        SshSetup.Apply(Options(Pwsh), host, _ => { }).Should().BeTrue();
        SshSetup.Remove(host, _ => { }, Everything).Should().BeTrue();

        host.State.Should().Be(SshServerState.NotInstalled);
        host.Accounts.Should().NotContain("jenkins");
        host.DefaultShell.Should().BeNull();
        host.Files.Should().NotContainKey(host.Path(SshSetupRecord.FileName));
    }

    [Fact]
    public void RemoveWithEveryOptionUndoesWhatSetupAddedServerLast()
    {
        var host = new FakeSshHost { State = SshServerState.NotInstalled };
        SshSetup.Apply(Options(Pwsh), host, _ => { }).Should().BeTrue();
        var log = new List<string>();

        SshSetup.Remove(host, log.Add, Everything).Should().BeTrue();

        host.DefaultShell.Should().BeNull("there was none before setup-ssh, i.e. cmd");
        host.Accounts.Should().NotContain("jenkins");
        host.State.Should().Be(SshServerState.NotInstalled);
        host.Calls.Should().EndWith("RemoveServer");
        host.Files.Should().NotContainKey(host.Path(SshSetupRecord.FileName));
        log.Should().Contain(l => l.Contains("Deleted the local user jenkins", StringComparison.Ordinal));
    }

    [Fact]
    public void RemoveNeverUndoesWhatWasThereBeforeSetup()
    {
        var host = new FakeSshHost { DefaultShell = Pwsh.Path };
        host.Accounts.Add("jenkins");
        SshSetup.Apply(Options(Pwsh), host, _ => { }).Should().BeTrue();
        var log = new List<string>();

        SshSetup.Remove(host, log.Add, Everything).Should().BeTrue();

        host.Calls.Should().NotContain(c => c.StartsWith("DeleteLocalUser", StringComparison.Ordinal)).And.NotContain("RemoveServer");
        host.DefaultShell.Should().Be(Pwsh.Path);
        host.Accounts.Should().Contain("jenkins");
        log.Should().Contain("OpenSSH Server left installed: it was there before setup-ssh.");
    }

    [Fact]
    public void RemoveWithoutARecordUndoesNothingBeyondSshdsFiles()
    {
        var host = new FakeSshHost { DefaultShell = Pwsh.Path };
        host.Accounts.Add("jenkins");

        SshSetup.Remove(host, _ => { }, Everything).Should().BeTrue();

        host.Calls.Should().NotContain(c => c.StartsWith("DeleteLocalUser", StringComparison.Ordinal)).And.NotContain("RemoveServer");
        host.DefaultShell.Should().Be(Pwsh.Path);
    }

    [Fact]
    public void AShellChangedAfterSetupIsNotRestored()
    {
        var host = new FakeSshHost();
        SshSetup.Apply(Options(Pwsh), host, _ => { }).Should().BeTrue();
        host.DefaultShell = @"C:\tools\bash.exe";

        SshSetup.Remove(host, _ => { }, new SshRemoveOptions(RestoreShell: true)).Should().BeTrue();

        host.DefaultShell.Should().Be(@"C:\tools\bash.exe");
    }

    [Fact]
    public void TheReplacedShellIsPutBack()
    {
        var host = new FakeSshHost { DefaultShell = @"C:\tools\bash.exe" };
        SshSetup.Apply(Options(Pwsh), host, _ => { }).Should().BeTrue();

        SshSetup.Remove(host, _ => { }, new SshRemoveOptions(RestoreShell: true)).Should().BeTrue();

        host.DefaultShell.Should().Be(@"C:\tools\bash.exe");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AFailedUndoKeepsTheRecordForARerun(bool serverFails)
    {
        var host = new FakeSshHost { State = SshServerState.NotInstalled };
        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();
        host.RemoveServerError = serverFails ? "DISM exited with 5." : null;
        host.DeleteUserError = serverFails ? null : "NetUserDel failed with 5.";
        var log = new List<string>();

        SshSetup.Remove(host, log.Add, Everything).Should().BeFalse();

        RecordOf(host).Should().BeEquivalentTo(serverFails
            ? new SshSetupRecord(true, [], null, null)
            : new SshSetupRecord(false, [Created("jenkins")], null, null), "it lists only what is left");
        host.Files[host.Path("sshd_config")].Should().NotContain(SshdConfigEditor.AuthorizedKeysFileName, "sshd's files are undone anyway");
        log.Should().Contain(l => l.Contains("still lists what could not be removed, so remove-ssh can be run again", StringComparison.Ordinal));

        host.RemoveServerError = host.DeleteUserError = null;
        SshSetup.Remove(host, _ => { }, Everything).Should().BeTrue();
        host.Files.Should().NotContainKey(host.Path(SshSetupRecord.FileName));
        host.State.Should().Be(SshServerState.NotInstalled);
        host.Accounts.Should().NotContain("jenkins");
    }

    [Fact]
    public void AProfileThatStaysIsAWarningNotAFailure()
    {
        var host = new FakeSshHost();
        SshSetup.Apply(Options(), host, _ => { }).Should().BeTrue();
        host.DeleteUserWarning = "its profile could not be deleted";
        var log = new List<string>();

        SshSetup.Remove(host, log.Add, new SshRemoveOptions(DeleteAccount: true)).Should().BeTrue();

        log.Should().Contain(l => l.Contains("Warning: its profile could not be deleted", StringComparison.Ordinal));
    }

    [Fact]
    public void TheRecordRoundTripsAndIgnoresWhatItDoesNotKnow()
    {
        var record = new SshSetupRecord(true, [Created("jenkins"), new SshCreatedAccount("builder", null)], Pwsh.Path, null);

        SshSetupRecord.Parse(record.Format()).Should().BeEquivalentTo(record);
        SshSetupRecord.Parse("garbage\r\nCreatedAccount=a|S-1-5-21-9\r\nCreatedAccount=A\r\nCreatedAccount=|S-1\r\nFuture=1\r\n")
            .Should().BeEquivalentTo(SshSetupRecord.Empty with { CreatedAccounts = [new SshCreatedAccount("a", "S-1-5-21-9")] });
        SshSetupRecord.Parse(null).Should().BeEquivalentTo(SshSetupRecord.Empty);
    }

    [Theory]
    [InlineData(new[] { "remove-ssh" }, false, false, false)]
    [InlineData(new[] { "remove-ssh", "--remove-server", "true", "--restore-shell", "", "--delete-account", "TRUE" }, true, false, true)]
    [InlineData(new[] { "remove-ssh", "--remove-server", "1", "--restore-shell", "yes", "--delete-account", "on" }, false, false, false)]
    [InlineData(new[] { "remove-ssh", "--remove-server", "maybe", "--restore-shell", "true", "--delete-account", "0" }, false, true, false)]
    public void RemoveSshSwitchesAreOnOnlyForTrue(string[] args, bool server, bool shell, bool account)
    {
        var (options, error) = RemoveSshCommand.Parse(args);

        error.Should().BeNull();
        options.Should().Be(new SshRemoveOptions(server, shell, account));
    }

    [Fact]
    public void RemoveSshRefusesAnUnknownOption()
    {
        RemoveSshCommand.Parse(["remove-ssh", "--everything", "1"]).Error.Should().NotBeNull();
    }

    // ─── setup-ssh options ───────────────────────────────────────────────────

    private static (SshSetupOptions? Options, string? Error) Parse(params string[] args) =>
        SetupSshCommand.Parse(["setup-ssh", .. args], path => path == "keys.pub" ? Ed25519 : throw new FileNotFoundException("missing"),
            _ => true, Machine, Windows, ProgramFiles);

    [Fact]
    public void TheInstallerCommandLineParsesWithBlankOptionalValues()
    {
        var (options, error) = Parse("--account", "\"\"", "--key", Ed25519, "--key-file", "", "--shell", "", "--firewall", "true");

        error.Should().BeNull();
        options!.Account.User.Should().Be("jenkins");
        options.AuthorizedKeys.Should().Be(Ed25519 + "\n");
        options.Shell.Should().BeNull();
        options.Firewall.Should().BeTrue();
    }

    [Fact]
    public void AKeyFileIsReadAndTheFirewallDefaultsOn()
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
    [InlineData(new[] { "--firewall", "maybe", "--key-file", "keys.pub" }, "--firewall must be true, false, or the addresses")]
    [InlineData(new[] { "--shell", "bash", "--key-file", "keys.pub" }, "--shell 'bash'")]
    [InlineData(new[] { "--remove" }, "not a recognised option")]
    [InlineData(new[] { "--key-file", "keys.pub", "--port", "0" }, "--port '0' must be a number from 1 to 65535")]
    [InlineData(new[] { "--key-file", "keys.pub", "--port", "70000" }, "--port '70000'")]
    [InlineData(new[] { "--key-file", "keys.pub", "--port", "22x" }, "--port '22x'")]
    [InlineData(new[] { "--key-file", "keys.pub", "--port", "+22" }, "--port '+22'")]
    [InlineData(new[] { "--key-file", "keys.pub", "--firewall", "10" }, "--firewall must be true, false, or the addresses to admit: '10'")]
    public void BadOptionsAreRefused(string[] args, string reason)
    {
        var (options, error) = Parse(args);

        options.Should().BeNull();
        error.Should().Contain(reason);
    }

    [Theory]
    [InlineData("", null)]
    [InlineData("2200", 2200)]
    [InlineData("65535", 65535)]
    public void ThePortIsOptional(string value, int? expected)
    {
        var (options, error) = Parse("--key-file", "keys.pub", "--port", value);

        error.Should().BeNull();
        options!.Port.Should().Be(expected);
    }

    [Fact]
    public void FirewallRemoteAddressesAreParsed()
    {
        var options = Parse("--key-file", "keys.pub", "--firewall", "10.0.0.5, LocalSubnet").Options!;
        options.Firewall.Should().BeTrue();
        options.FirewallRemote.Should().Be("10.0.0.5,LocalSubnet");
        Parse("--key-file", "keys.pub", "--firewall", "true").Options!.FirewallRemote.Should().BeNull();
    }

    [Theory]
    [InlineData("true", true)]
    [InlineData("", false)]
    [InlineData("false", false)]
    [InlineData("1", false)]
    [InlineData("maybe", false)]
    [InlineData("2", false)]
    public void OnlyTrueSkipsVerificationAndNoValueIsAnError(string value, bool skip)
    {
        var (options, error) = Parse("--key-file", "keys.pub", "--skip-verification", value);

        error.Should().BeNull();
        options!.SkipVerification.Should().Be(skip);
    }

    [Fact]
    public void ABlankFirewallValueIsAnUntickedBox()
    {
        Parse("--key-file", "keys.pub", "--firewall", "").Options!.Firewall.Should().BeFalse();
    }

    [Fact]
    public void RemoveSshTakesNoOptions()
    {
        RemoveSshCommand.Run(["remove-ssh", "--force"], new FakeSshHost()).Should().Be(1);
        RemoveSshCommand.Run(["remove-ssh"], new FakeSshHost()).Should().Be(0);
    }

    [Fact]
    public void SetupSshRunsAgainstTheHostAndFailsWithExitCode1()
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
    public void ASetupIsCheckedReadBackAndProbedOnLoopback()
    {
        var host = new FakeSshHost();
        var log = new List<string>();

        SshSetup.Apply(Verified(), host, log.Add).Should().BeTrue(string.Join("\n", log));

        host.Probes.Should().Equal(("::1", 22));
        log.Should().Contain(l => l.StartsWith("sshd answers on [::1]:22: SSH-2.0-", StringComparison.Ordinal));
        log.Should().Contain(l => l.StartsWith("Warning: no java.exe", StringComparison.Ordinal));
    }

    [Fact]
    public void SshdNotAnsweringFailsTheSetupAndNamesTheEscape()
    {
        var host = new FakeSshHost { BannerError = "connection refused" };
        var log = new List<string>();

        SshSetup.Apply(Verified(), host, log.Add).Should().BeFalse();

        log.Should().Contain(l => l.Contains("does not answer on [::1]:22: connection refused", StringComparison.Ordinal)
            && l.Contains("JENKINS_SKIP_VERIFICATION=true", StringComparison.Ordinal));
        log.Should().NotContain(l => l.StartsWith("SSH agent ready", StringComparison.Ordinal));
    }

    [Fact]
    public void SkippingVerificationSkipsOnlyThePortAndJavaChecks()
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
    public void AJavaPathWithoutJavaExeFailsAndOneWithItPasses()
    {
        var log = new List<string>();
        SshSetup.Apply(Verified(javaPath: @"C:\jdk\bin"), new FakeSshHost(), log.Add).Should().BeFalse();
        log.Should().Contain(l => l.Contains(@"--java-path 'C:\jdk\bin' does not contain java.exe", StringComparison.Ordinal));

        var host = new FakeSshHost();
        host.ExistingFiles.Add(Path.Join(@"C:\jdk\bin", "java.exe"));
        SshSetup.Apply(Verified(javaPath: @"C:\jdk\bin"), host, _ => { }).Should().BeTrue();
    }

    [Fact]
    public void ABlankJavaPathFindsTheMachineJavaHome()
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
    public void AMissingFirewallRuleOrChangedKeysFileFailsTheSetup()
    {
        var host = new FakeSshHost();
        var log = new List<string>();
        var keysPath = host.Path(SshdConfigEditor.AuthorizedKeysFileName);
        var options = Verified();
        SshSetup.Apply(options, host, _ => { }).Should().BeTrue();
        host.FirewallRules.Clear();
        host.Files[keysPath] = "tampered\n";

        var effective = host.EffectiveConfig(host.Path("sshd_config"), options.Account.MatchPattern, out var effectiveError);
        SshSetupVerifier.Verify(options, host, keysPath, effective, effectiveError, [22], log.Add).Should().BeFalse();

        log.Should().Contain(l => l.Contains("does not hold the key(s) just written", StringComparison.Ordinal));
        log.Should().Contain(l => l.Contains($"'{SshSetup.FirewallRuleName}' is missing", StringComparison.Ordinal));
    }

    [Fact]
    public void AFirewallRuleThatCouldNotBeLookedUpFailsTheSetupNotAsMissing()
    {
        var host = new FakeSshHost();
        var log = new List<string>();
        var keysPath = host.Path(SshdConfigEditor.AuthorizedKeysFileName);
        var options = Verified();
        SshSetup.Apply(options, host, _ => { }).Should().BeTrue();
        host.RuleLookupError = "timed out";

        var effective = host.EffectiveConfig(host.Path("sshd_config"), options.Account.MatchPattern, out var effectiveError);
        SshSetupVerifier.Verify(options, host, keysPath, effective, effectiveError, [22], log.Add).Should().BeFalse();

        log.Should().Contain(l => l.Contains($"'{SshSetup.FirewallRuleName}' could not be checked: timed out", StringComparison.Ordinal));
        log.Should().NotContain(l => l.Contains("is missing", StringComparison.Ordinal));
    }

    [Fact]
    public void AnUnreadableEffectiveConfigFailsTheSetupAndProbesTheConfiguredPort()
    {
        var host = new FakeSshHost { EffectiveError = "exit code 255. bad" };
        var log = new List<string>();

        SshSetup.Apply(Verified(), host, log.Add).Should().BeFalse();

        log.Should().Contain(l => l.Contains("sshd -T could not show the effective config for jenkins: exit code 255. bad", StringComparison.Ordinal));
        host.Probes.Should().Equal(("127.0.0.1", 22));
    }

    private const string GroupLookupError = "exit code 255. ga_init, unable to resolve user jenkins";

    [Fact]
    public void AGroupLookupFailureOutsideSYSTEMRunsTheCheckAsSYSTEM()
    {
        var host = new FakeSshHost { EffectiveError = GroupLookupError, RunsAsSystem = false };
        var log = new List<string>();

        SshSetup.Apply(Verified(), host, log.Add).Should().BeTrue();

        host.Calls.Should().ContainSingle(c => c == "EffectiveConfigAsSystem jenkins");
        log.Should().NotContain(l => l.StartsWith("Error:", StringComparison.Ordinal)
            || l.Contains("sshd -T could not", StringComparison.Ordinal));
        host.Probes.Should().Equal(("::1", 22));
    }

    [Fact]
    public void AProblemFoundByTheCheckRunAsSYSTEMFailsTheSetup()
    {
        var host = new FakeSshHost
        {
            EffectiveError = GroupLookupError,
            RunsAsSystem = false,
            Effective = "port 22\npubkeyauthentication yes\npasswordauthentication yes\nauthenticationmethods any\n"
                + "authorizedkeysfile .ssh/authorized_keys\n",
        };
        var log = new List<string>();

        SshSetup.Apply(Verified(), host, log.Add).Should().BeFalse();

        log.Should().Contain(l => l.StartsWith("Error: sshd's effective config for jenkins", StringComparison.Ordinal));
    }

    [Fact]
    public void ACheckThatCannotRunAsSYSTEMFailsTheSetup()
    {
        var host = new FakeSshHost { EffectiveError = GroupLookupError, RunsAsSystem = false, AsSystemError = "no task." };
        var log = new List<string>();

        SshSetup.Apply(Verified(), host, log.Add).Should().BeFalse();

        log.Should().Contain("Error: sshd -T could not show the effective config for jenkins: as SYSTEM: no task.");
    }

    [Fact]
    public void AGroupLookupFailureAsSYSTEMStillFailsTheSetup()
    {
        var host = new FakeSshHost { EffectiveError = GroupLookupError, RunsAsSystem = true };
        var log = new List<string>();

        SshSetup.Apply(Verified(), host, log.Add).Should().BeFalse();

        host.Calls.Should().NotContain(c => c.StartsWith("EffectiveConfigAsSystem", StringComparison.Ordinal));

        log.Should().Contain(l => l.Contains("sshd -T could not show the effective config for jenkins: " + GroupLookupError, StringComparison.Ordinal));
    }

    [Fact]
    public void AnotherSshdTFailureOutsideSYSTEMStillFailsTheSetup()
    {
        var host = new FakeSshHost { EffectiveError = "exit code 255. bad", RunsAsSystem = false };

        SshSetup.Apply(Verified(), host, _ => { }).Should().BeFalse();

        host.Calls.Should().NotContain(c => c.StartsWith("EffectiveConfigAsSystem", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("exit code 255. ga_init, unable to resolve user jenkins", true)]
    [InlineData("GA_INIT failed", true)]
    [InlineData("exit code 255. bad", false)]
    [InlineData(null, false)]
    public void TheGroupLookupFailureIsRecognised(string? error, bool expected) =>
        SshSetupVerifier.NeedsSystemToResolveGroups(error).Should().Be(expected);

    [Theory]
    [InlineData("authorizedkeysfile __PROGRAMDATA__/ssh/jenkinsasservice_authorized_keys", true)]
    [InlineData("authorizedkeysfile __programdata__/SSH/JenkinsAsService_authorized_keys", true)]
    [InlineData("authorizedkeysfile {ProgramData}/ssh/jenkinsasservice_authorized_keys", true)]
    [InlineData("authorizedkeysfile .ssh/authorized_keys", false)]
    [InlineData("authorizedkeysfile __PROGRAMDATA__/ssh/administrators_authorized_keys", false)]
    public void TheKeysFileMayComeBackAsWrittenOrExpanded(string line, bool ours)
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
    public void AGlobalAllowListTheAgentIsNotOnIsReported(string lists, int problems)
    {
        var host = new FakeSshHost();
        var config = SshEffectiveConfig.Parse(
            "authorizedkeysfile __PROGRAMDATA__/ssh/jenkinsasservice_authorized_keys\npubkeyauthentication yes\n"
            + "passwordauthentication no\nauthenticationmethods publickey\n" + lists);

        SshSetupVerifier.EffectiveConfigProblems(config, host.ConfigDirectory, host.Path(SshdConfigEditor.AuthorizedKeysFileName), "jenkins")
            .Should().HaveCount(problems);
    }

    [Fact]
    public void AGlobalAllowListIsOverriddenForTheAgentAndADenyListIsAWarning()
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
    public void TheAccessListsAreReadFromTheGlobalSectionOnly()
    {
        var config = SshdConfigEditor.Apply("AllowUsers admin\n" + StockConfig + "Match User other\n    DenyUsers x\n", "jenkins");

        var (allow, deny) = SshdConfigEditor.GlobalAccessLists(config);

        allow.Should().Equal("AllowUsers admin");
        deny.Should().BeEmpty();
    }

    [Fact]
    public void APasswordOrExtraMethodInTheEffectiveConfigIsReported()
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
    public void TheProbeTargetFollowsTheFirstListenAddress(string output, int fallback, string address, int port)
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

        /// <summary>Each rule's ports, then its remote addresses if any ("22", "2200 10.0.0.0/24").</summary>
        public Dictionary<string, string> FirewallRules { get; } = [];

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

        public string? StartError { get; set; }

        /// <summary>Whether %ProgramData%\ssh exists: writes into it fail while it does not.</summary>
        public bool ConfigDirectoryExists { get; set; } = true;

        public string? CreateDirectoryError { get; set; }

        public string? CreateConfigDirectory()
        {
            Calls.Add("CreateConfigDirectory");
            ConfigDirectoryExists |= CreateDirectoryError is null;
            return CreateDirectoryError;
        }

        /// <summary>ConfigDirectoryProblem's answers in turn while the folder exists (null = safe); once used up, safe.</summary>
        public Queue<string?> DirectoryProblems { get; } = new();

        public string? ConfigDirectoryProblem() =>
            ConfigDirectoryExists && DirectoryProblems.TryDequeue(out var problem) ? problem : null;

        public string? StartServer()
        {
            Calls.Add("StartServer");
            if (StartError is null)
            {
                State = SshServerState.Running;
                ConfigDirectoryExists = true;
            }

            return StartError;
        }

        /// <summary>RestartServer's answers in turn (null = success); once used up, success.</summary>
        public Queue<string?> RestartErrors { get; } = new();

        public string? RestartServer()
        {
            Calls.Add("RestartServer");
            return RestartErrors.Count > 0 ? RestartErrors.Dequeue() : null;
        }

        public bool AccountExists(SshAgentAccount account)
        {
            Calls.Add($"AccountExists {account.QualifiedName}");
            return Accounts.Contains(account.QualifiedName);
        }

        public string? AccountWindowsName(SshAgentAccount account) =>
            WindowsNames.GetValueOrDefault(account.QualifiedName) ?? account.QualifiedName;

        public Dictionary<string, string> WindowsNames { get; } = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>The SID each account resolves to now; <see cref="SidOf"/> when not set.</summary>
        public Dictionary<string, string> Sids { get; } = new(StringComparer.OrdinalIgnoreCase);

        public static string SidOf(string user) => $"S-1-5-21-{user.ToLowerInvariant()}";

        /// <summary>NetUserAdd found the account there already (created meanwhile).</summary>
        public bool CreateUserExisted { get; set; }

        /// <summary>Created, then a later step failed and it could not be deleted again.</summary>
        public string? CreateUserError { get; set; }

        public string? CreateLocalUser(string user, out string? sid)
        {
            Calls.Add($"CreateLocalUser {user}");
            Accounts.Add(user);
            sid = CreateUserExisted ? null : SidOf(user);
            return CreateUserError;
        }

        public string? LocalUserSid(string user) =>
            Accounts.Contains(user) ? Sids.GetValueOrDefault(user) ?? SidOf(user) : null;

        public string? DeleteUserError { get; set; }

        public string? DeleteUserWarning { get; set; }

        public string? RemoveServerError { get; set; }

        public string? DeleteLocalUser(string user, out string? warning)
        {
            Calls.Add($"DeleteLocalUser {user}");
            warning = DeleteUserError is null ? DeleteUserWarning : null;
            if (DeleteUserError is null)
            {
                Accounts.Remove(user);
            }

            return DeleteUserError;
        }

        public string? RemoveServer()
        {
            Calls.Add("RemoveServer");
            if (RemoveServerError is null)
            {
                State = SshServerState.NotInstalled;
            }

            return RemoveServerError;
        }

        public string? ReadText(string path) => Files.GetValueOrDefault(path);

        public void WriteText(string path, string text)
        {
            if (!ConfigDirectoryExists && path.StartsWith(ConfigDirectory, StringComparison.Ordinal))
            {
                throw new DirectoryNotFoundException($"Could not find a part of the path '{path}'.");
            }

            Files[path] = text;
        }

        public void WriteAuthorizedKeys(string path, string text, SshAgentAccount reader)
        {
            Calls.Add($"WriteAuthorizedKeys {path} {reader.QualifiedName}");
            Files[path] = text;
            Readers[path] = reader.QualifiedName;
        }

        /// <summary>The account each keys file's DACL lets read it; CopyFile carries it, as the real host copies the DACL.</summary>
        public Dictionary<string, string> Readers { get; } = [];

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

        public void SetFirewallRule(string name, IReadOnlyList<int> ports, string? remote)
        {
            var rule = string.Join(",", ports) + (remote is null ? string.Empty : $" {remote}");
            Calls.Add($"SetFirewallRule {name} {rule}");
            FirewallRules[name] = rule;
        }

        public string? RemoveFirewallError { get; set; }

        public bool RemoveFirewallRule(string name, out string? error)
        {
            Calls.Add($"RemoveFirewallRule {name}");
            error = FirewallRules.ContainsKey(name) ? RemoveFirewallError : null;
            return error is null && FirewallRules.Remove(name);
        }

        /// <summary>OpenSSH's stock rule: enabled (the capability's default), disabled, or null when absent.</summary>
        public bool? StockRuleEnabled { get; set; } = true;

        public string? StockRuleReadError { get; set; }

        public string? EnableRuleError { get; set; }

        public bool? FirewallRuleEnabled(string id, out string? error)
        {
            error = StockRuleReadError;
            return error is null && id == SshFirewallState.StockRuleId ? StockRuleEnabled : null;
        }

        public string? EnableFirewallRule(string id, bool enabled)
        {
            Calls.Add($"EnableFirewallRule {id} {enabled}");
            if (EnableRuleError is null)
            {
                StockRuleEnabled = enabled;
            }

            return EnableRuleError;
        }

        public void CopyFile(string source, string destination)
        {
            Calls.Add($"CopyFile {System.IO.Path.GetFileName(source)} {System.IO.Path.GetFileName(destination)}");
            Files[destination] = Files[source];
            if (Readers.TryGetValue(source, out var reader))
            {
                Readers[destination] = reader;
            }
        }

        /// <summary>What sshd -T prints; null derives it from sshd_config (the agent block applies, or not).</summary>
        public string? Effective { get; set; }

        public string? EffectiveError { get; set; }

        public bool RunsAsSystem { get; set; } = true;

        public string? BannerError { get; set; }

        public List<(string Address, int Port)> Probes { get; } = [];

        public HashSet<string> ExistingFiles { get; } = new(StringComparer.OrdinalIgnoreCase);

        public Dictionary<string, string> MachineVariables { get; } = new(StringComparer.OrdinalIgnoreCase);

        public string? RuleLookupError { get; set; }

        public bool? FirewallRuleExists(string name, out string? error)
        {
            error = RuleLookupError;
            return error is null ? FirewallRules.ContainsKey(name) : null;
        }

        /// <summary>Other enabled allow rules for sshd's ports; OpenSSH's stock rule is added while it is enabled.</summary>
        public List<string> OtherRules { get; } = [];

        public string? OtherRulesError { get; set; }

        public IReadOnlyList<string>? OtherAllowRules(IReadOnlyList<int> ports, out string? error)
        {
            error = OtherRulesError;
            return error is not null ? null
                : StockRuleEnabled == true && ports.Contains(22) ? [.. OtherRules, "OpenSSH SSH Server (sshd)"] : OtherRules;
        }

        public string? EffectiveConfig(string configPath, string user, out string? error)
        {
            error = EffectiveError;
            return EffectiveError is null ? Settings(configPath) : null;
        }

        /// <summary>Why the check run as SYSTEM fails; null when it answers.</summary>
        public string? AsSystemError { get; set; }

        public string? EffectiveConfigAsSystem(string user, out string? error)
        {
            Calls.Add($"EffectiveConfigAsSystem {user}");
            error = AsSystemError;
            return AsSystemError is null ? Settings(System.IO.Path.Join(ConfigDirectory, SshSetup.SshdConfigFileName)) : null;
        }

        private string Settings(string configPath)
        {
            if (Effective is not null)
            {
                return Effective;
            }

            var config = Files[configPath];
            var port = SshdConfigEditor.ConfiguredPorts(config)[0];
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

        public bool FileExists(string path) => ExistingFiles.Contains(path) || Files.ContainsKey(path);

        public string? MachineVariable(string name) => MachineVariables.GetValueOrDefault(name);
    }
}
