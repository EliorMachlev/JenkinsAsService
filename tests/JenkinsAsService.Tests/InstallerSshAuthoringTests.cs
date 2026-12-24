// Copyright (c) 2024 All rights reserved
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// The Ssh-mode install (#113, phase 2) as the MSI authors it: the fresh-install config actions run in their
/// sequence against one config with the properties expanded as an Ssh install leaves them, and SetupSsh's command line
/// parses into the options the wizard collected.
/// </summary>
[Collection(ConsoleCollection.Name)]
public sealed class InstallerSshAuthoringTests : IDisposable
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";
    private readonly TempDirectory _tempDir = new("JAS_SshMsi_");

    public void Dispose() => _tempDir.Dispose();

    private static XDocument Package() => RepoFiles.Installer("Package.wxs");
    private static string? Id(XElement e) => (string?)e.Attribute("Id");

    private static string Command(string action) =>
        (string)Package().Descendants(Wix + "CustomAction").Single(c => Id(c) == action).Attribute("ExeCommand")!;

    private static string[] Expand(string action, IReadOnlyDictionary<string, string> values) =>
        InstallerVerificationAuthoringTests.Split(
            InstallerVerificationAuthoringTests.Format(Command(action), p => values.GetValueOrDefault(p, "")));

    private static readonly string Key = $"ssh-ed25519 {TestSshKeys.Blob("ssh-ed25519")} jenkins@controller";

    /// <summary>The fresh-install rows that write the config, in sequence order (SetDataDir aside: it moves the tree).</summary>
    private static List<string> FreshConfigActions()
    {
        var rows = Package().Descendants(Wix + "InstallExecuteSequence").Single().Elements(Wix + "Custom")
            .ToDictionary(r => (string)r.Attribute("Action")!, r => (string?)r.Attribute("After"));
        var order = new List<string> { "WriteConfig" };
        while (rows.FirstOrDefault(r => r.Value == order[^1]).Key is { } next)
        {
            order.Add(next);
        }

        return order.Where(a => Command(a).StartsWith("update-secret", StringComparison.Ordinal) && a != "SetDataDir")
            .ToList();
    }

    [Fact]
    public void Ssh_mode_writes_its_config_in_place_of_WriteConfig()
    {
        var rows = Package().Descendants(Wix + "InstallExecuteSequence").Single().Elements(Wix + "Custom")
            .ToDictionary(r => (string)r.Attribute("Action")!, r => (string)r.Attribute("Condition")!);

        rows["WriteConfig"].Should().EndWith("AND NOT (JENKINS_CONNECTION_MODE ~= \"Ssh\")");
        rows["WriteSshConfig"].Should().EndWith("AND JENKINS_CONNECTION_MODE ~= \"Ssh\"");
        rows["SetupSsh"].Should().Be(rows["WriteSshConfig"]);
        rows["RollbackSetupSsh"].Should().Be(rows["WriteSshConfig"]);
        rows["SnapshotSsh"].Should().Be(rows["WriteSshConfig"] + " AND NOT RollbackDisabled",
            "with rollback disabled nothing restores a snapshot, so none is taken");
        rows["DiscardSshSnapshot"].Should().Be(rows["WriteSshConfig"]);
        rows["RemoveSsh"].Should().Contain("REMOVE=\"ALL\"").And.Contain("NOT UPGRADINGPRODUCTCODE");
    }

    [Fact]
    public void The_rollback_is_scheduled_before_the_action_it_undoes()
    {
        var rows = Package().Descendants(Wix + "InstallExecuteSequence").Single().Elements(Wix + "Custom");
        ((string?)rows.Single(r => (string?)r.Attribute("Action") == "SetupSsh").Attribute("After"))
            .Should().Be("RollbackSetupSsh");
        var rollback = Package().Descendants(Wix + "CustomAction").Single(c => Id(c) == "RollbackSetupSsh");
        ((string?)rollback.Attribute("Execute")).Should().Be("rollback");
    }

    [Fact]
    public void The_snapshot_is_taken_before_the_rollback_is_armed_and_discarded_on_commit()
    {
        var after = Package().Descendants(Wix + "InstallExecuteSequence").Single().Elements(Wix + "Custom")
            .ToDictionary(r => (string)r.Attribute("Action")!, r => (string?)r.Attribute("After"));
        after["RollbackSetupSsh"].Should().Be("SnapshotSsh", "a failed snapshot must leave no rollback to run");
        after["DiscardSshSnapshot"].Should().Be("SetupSsh");

        string Execute(string id) =>
            (string)Package().Descendants(Wix + "CustomAction").Single(c => Id(c) == id).Attribute("Execute")!;
        Execute("SnapshotSsh").Should().Be("deferred");
        Execute("DiscardSshSnapshot").Should().Be("commit");

        RemoveSshCommand.Parse([.. Command("SnapshotSsh").Split(' ')]).Options!.Snapshot.Should().BeTrue();
        RemoveSshCommand.Parse([.. Command("RollbackSetupSsh").Split(' ')]).Options!.Rollback.Should().BeTrue();
        RemoveSshCommand.Parse([.. Command("DiscardSshSnapshot").Split(' ')]).Options!.DiscardSnapshot.Should().BeTrue();
    }

    [Theory]
    [InlineData("", "", "")]
    [InlineData("", "--svs", "--svs")]
    [InlineData("http://proxy.corp:3128", "--defer-reachability", "")]
    [InlineData("http://proxy.corp:3128", "--svs", "--svs")]
    public void A_fresh_ssh_install_runs_every_config_action(string proxy, string skip, string skipNetwork)
    {
        // The skip slots as SetJasSkipVerificationArg / SetJasDeferReachabilityArg / JasSkipNetworkVerificationArg fill them.
        var values = new Dictionary<string, string>
        {
            ["JENKINS_CONNECTION_MODE"] = "Ssh",
            ["JENKINS_PROXY"] = proxy,
            ["JasSkipVerificationArg"] = skip,
            ["JasSkipNetworkVerificationArg"] = skipNetwork,
        };

        var actions = FreshConfigActions();
        actions.Should().Contain("WriteSshConfig").And.Contain("WriteNetwork1");
        foreach (var action in actions.Where(a => a != "WriteConfig"))
        {
            UpdateSecretCommand.Run(Expand(action, values), _tempDir, TestVerifiers.AlwaysReachable())
                .Should().Be(0, $"{action} must accept the Ssh config");
        }

        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        settings.Mode.Should().Be(ConnectionMode.Ssh);
        settings.Url.Should().BeEmpty();
        settings.Proxy.Url.Should().Be(proxy);
        var act = () => ServiceSettingsValidator.Validate(settings);
        act.Should().NotThrow("the service starts on what the install wrote");
    }

    [Theory]
    [InlineData("", "jenkins", "true", true)]
    [InlineData(@"CORP\svc-jenkins", "svc-jenkins", "false", false)]
    public void SetupSsh_parses_what_the_wizard_collected(string account, string user, string firewall, bool open)
    {
        var values = new Dictionary<string, string>
        {
            ["JENKINS_SSH_KEY"] = Key,
            ["JENKINS_SSH_ACCOUNT"] = account,
            ["JENKINS_SSH_SHELL"] = "cmd",
            ["JENKINS_SSH_FIREWALL"] = firewall,
        };
        var windows = Path.Join(Path.GetTempPath(), "Windows");

        var (options, error) = SetupSshCommand.Parse(Expand("SetupSsh", values),
            _ => throw new FileNotFoundException("no key file was given"), _ => true, "BUILD01", windows,
            Path.Join(Path.GetTempPath(), "Program Files"));

        error.Should().BeNull();
        options!.Account.User.Should().Be(user);
        options.AuthorizedKeys.Should().Be(Key + "\n");
        options.Shell!.IsCmd.Should().BeTrue();
        options.Firewall.Should().Be(open);
    }

    [Theory]
    [InlineData("", "true", null, true, null)]
    [InlineData("2222", "10.0.0.0/24, 10.0.1.5", 2222, true, "10.0.0.0/24,10.0.1.5")]
    [InlineData("65535", "false", 65535, false, null)]
    public void SetupSsh_takes_the_port_and_the_firewall_addresses(string port, string firewall, int? expectedPort, bool open,
        string? remote)
    {
        var values = new Dictionary<string, string>
        {
            ["JENKINS_SSH_KEY"] = Key,
            ["JENKINS_SSH_SHELL"] = "keep",
            ["JENKINS_SSH_FIREWALL"] = firewall,
            ["JENKINS_SSH_PORT"] = port,
        };

        var (options, error) = SetupSshCommand.Parse(Expand("SetupSsh", values),
            _ => throw new FileNotFoundException("no key file was given"), _ => true, "BUILD01",
            Path.Join(Path.GetTempPath(), "Windows"), Path.Join(Path.GetTempPath(), "Program Files"));

        error.Should().BeNull();
        options!.Port.Should().Be(expectedPort);
        options.Firewall.Should().Be(open);
        options.FirewallRemote.Should().Be(remote);
    }

    [Fact]
    public void SetupSsh_reads_a_key_file_when_no_key_is_given()
    {
        var values = new Dictionary<string, string>
        {
            ["JENKINS_SSH_KEY_FILE"] = @"C:\keys\controller.pub",
            ["JENKINS_SSH_SHELL"] = "keep",
            ["JENKINS_SSH_FIREWALL"] = "true",
        };

        var (options, error) = SetupSshCommand.Parse(Expand("SetupSsh", values),
            path => path == @"C:\keys\controller.pub" ? Key : throw new FileNotFoundException(path), _ => true, "BUILD01",
            Path.Join(Path.GetTempPath(), "Windows"), Path.Join(Path.GetTempPath(), "Program Files"));

        error.Should().BeNull();
        options!.AuthorizedKeys.Should().Be(Key + "\n");
        options.Shell.Should().BeNull("keep leaves the default shell alone");
    }

    [Theory]
    [InlineData("true", @"C:\jdk\bin", true, @"C:\jdk\bin")]
    [InlineData("", @"C:\jdk\bin\", false, @"C:\jdk\bin")]
    [InlineData("false", "", false, null)]
    public void SetupSsh_takes_the_skip_switch_and_the_java_path(string skip, string javaPath, bool skipped, string? expected)
    {
        var values = new Dictionary<string, string>
        {
            ["JENKINS_SSH_KEY"] = Key,
            ["JENKINS_SSH_SHELL"] = "keep",
            ["JENKINS_SSH_FIREWALL"] = "true",
            ["JENKINS_SKIP_VERIFICATION"] = skip,
            ["JENKINS_JAVA_PATH"] = javaPath,
        };

        var (options, error) = SetupSshCommand.Parse(Expand("SetupSsh", values),
            _ => throw new FileNotFoundException("no key file was given"), _ => true, "BUILD01",
            Path.Join(Path.GetTempPath(), "Windows"), Path.Join(Path.GetTempPath(), "Program Files"));

        error.Should().BeNull();
        options!.SkipVerification.Should().Be(skipped);
        options.JavaPath.Should().Be(expected, "a trailing backslash eats only the closing quote of the LAST argument");
    }

    [Fact]
    public void SetupSsh_fits_the_target_limit_with_the_java_path_last()
    {
        var command = (string)Package().Descendants(Wix + "CustomAction").Single(c => Id(c) == "SetupSsh")
            .Attribute("ExeCommand")!;

        command.Length.Should().BeLessThan(256, "CustomAction.Target holds 255 characters (ICE03)");
        command.Should().EndWith("--java-path \"[JENKINS_JAVA_PATH]\"");
    }

    [Fact]
    public void Every_launch_condition_message_fits_its_column()
    {
        // LaunchCondition.Description holds 255 characters too; a longer message is an ICE03 overflow.
        Package().Descendants(Wix + "Launch").Select(l => (string)l.Attribute("Message")!)
            .Should().OnlyContain(m => m.Length < 256);
    }

    [Fact]
    public void Every_launch_condition_fits_its_column()
    {
        // LaunchCondition.Condition holds 255 characters, as CustomAction.Target does.
        var conditions = Package().Descendants(Wix + "Launch").Select(l => (string)l.Attribute("Condition")!).ToList();

        conditions.Should().OnlyContain(c => c.Length < 256);
        foreach (var name in new[] { "JENKINS_SSH_KEY", "JENKINS_SSH_KEY_FILE", "JENKINS_SSH_ACCOUNT", "JENKINS_SSH_FIREWALL" })
        {
            conditions.Should().Contain(c => c.Contains($"{name} >< JAS_DOUBLE_QUOTE", StringComparison.Ordinal)
                && c.Contains($"{name} >> \"\\\"", StringComparison.Ordinal), $"SetupSsh quotes {name}");
        }
    }

    [Theory]
    [InlineData("", "", "", false, false, false)]
    [InlineData("true", "", "", true, false, false)]
    [InlineData("", "true", "true", false, true, true)]
    [InlineData("stray", "true", "", false, true, false)]
    public void RemoveSsh_passes_uninstalls_opt_in_choices(string server, string shell, string account, bool removeServer,
        bool restoreShell, bool deleteAccount)
    {
        var args = Expand("RemoveSsh", new Dictionary<string, string>
        {
            ["JENKINS_SSH_REMOVE_SERVER"] = server, ["JENKINS_SSH_RESTORE_SHELL"] = shell, ["JENKINS_SSH_DELETE_ACCOUNT"] = account,
        });

        var (options, error) = RemoveSshCommand.Parse(args);

        error.Should().BeNull();
        options.Should().Be(new SshRemoveOptions(removeServer, restoreShell, deleteAccount));
        Command("RemoveSsh").Length.Should().BeLessThan(256, "CustomAction.Target holds 255 characters (ICE03)");
        Command("RollbackSetupSsh").Should().Be("remove-ssh --rollback true",
            "a rolled-back install puts the earlier files back and keeps the capability, account and shell");
    }

    [Fact]
    public void Uninstalls_choices_default_to_keeping_everything()
    {
        foreach (var name in new[] { "JENKINS_SSH_REMOVE_SERVER", "JENKINS_SSH_RESTORE_SHELL", "JENKINS_SSH_DELETE_ACCOUNT" })
        {
            var property = Package().Descendants(Wix + "Property").Single(p => Id(p) == name);
            property.Attribute("Value").Should().BeNull($"{name} must start cleared");
            ((string?)property.Attribute("Secure")).Should().Be("yes", "a property set in the wizard reaches the elevated server only if secure");
        }
    }

    [Fact]
    public void Remove_shows_the_ssh_choices_only_where_setup_ssh_ran()
    {
        var dialogs = RepoFiles.Installer("ConfigDialog.wxs");
        var remove = dialogs.Descendants(Wix + "Publish")
            .Where(p => (string?)p.Attribute("Dialog") == "MaintenanceTypeDlg" && (string?)p.Attribute("Control") == "RemoveButton")
            .ToDictionary(p => (string)p.Attribute("Value")!, p => (string?)p.Attribute("Condition"));
        remove["SshRemoveDlg"].Should().Be("JAS_SSH_RECORD");
        remove["BeforeStartDlg"].Should().Be("NOT JAS_SSH_RECORD");

        var dialog = dialogs.Descendants(Wix + "Dialog").Single(d => Id(d) == "SshRemoveDlg");
        dialog.Descendants(Wix + "Control").Where(c => (string?)c.Attribute("Type") == "CheckBox")
            .Select(c => (string?)c.Attribute("Property"))
            .Should().BeEquivalentTo("JENKINS_SSH_REMOVE_SERVER", "JENKINS_SSH_RESTORE_SHELL", "JENKINS_SSH_DELETE_ACCOUNT");

        var record = Package().Descendants(Wix + "Property").Single(p => Id(p) == "JAS_SSH_RECORD");
        ((string?)record.Descendants(Wix + "FileSearch").Single().Attribute("Name")).Should().Be(SshSetupRecord.FileName);
    }
}
