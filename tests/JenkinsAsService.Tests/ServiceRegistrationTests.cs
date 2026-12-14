// Copyright (c) 2024 All rights reserved
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// The parts of the service registration that need no SCM: the verbs' parsing, the password rule the installer
/// mirrors, the rollback record and the snapshot file. Creating, updating and deleting a real service is for
/// Test-MsiLifecycle.ps1 on a genuine install.
/// </summary>
public class ServiceRegistrationTests : IDisposable
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";
    private readonly string _root = Path.Combine(Path.GetTempPath(), "jas-svcsnap-" + Guid.NewGuid().ToString("N"));

    public ServiceRegistrationTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        if (Directory.Exists(_root))
        {
            Directory.Delete(_root, recursive: true);
        }

        GC.SuppressFinalize(this);
    }

    // ─── register-service ───────────────────────────────────────────────────────

    [Fact]
    public void Register_parses_the_installers_command_line()
    {
        var options = RegisterServiceCommand.ParseArguments(
            [RegisterServiceCommand.Name, "--account", @"CORP\svc", "--password", " p a s s "]);

        options.Should().Be(new RegisterServiceCommand.Options(@"CORP\svc", " p a s s ", false, null));
    }

    [Theory]
    [InlineData("")]
    [InlineData("\"\"")]
    public void An_empty_password_is_none_so_the_stored_one_is_kept(string password)
    {
        RegisterServiceCommand.ParseArguments(["--account", @"CORP\svc", "--password", password])
            .Password.Should().BeNull();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public void No_account_is_the_virtual_account_of_the_service(string? account)
    {
        string[] args = account is null ? [RegisterServiceCommand.Name] : [RegisterServiceCommand.Name, "--account", account];

        RegisterServiceCommand.ParseArguments(args).Account.Should().Be(@"NT SERVICE\Jenkins");
    }

    [Fact]
    public void Rollback_is_a_flag()
    {
        var options = RegisterServiceCommand.ParseArguments(["--rollback", "--account", @"CORP\svc"]);

        options.Rollback.Should().BeTrue();
        options.Error.Should().BeNull();
    }

    [Theory]
    [InlineData("--account")]
    [InlineData("--password")]
    [InlineData("--bogus")]
    public void A_bad_command_line_is_an_error(string arg)
    {
        RegisterServiceCommand.ParseArguments([arg]).Error.Should().NotBeNull();
    }

    [Theory]
    [InlineData(@"CORP\jenkins-agent", true)]
    [InlineData(@".\builder", true)]
    [InlineData(@"CORP\jenkins-agent$", false)]
    [InlineData(@"NT SERVICE\Jenkins", false)]
    [InlineData(@"nt service\Jenkins", false)]
    [InlineData(@"NT AUTHORITY\NetworkService", false)]
    [InlineData("LocalSystem", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void NeedsPassword_matches_the_installers_rule(string? account, bool needs)
    {
        ServiceRegistration.NeedsPassword(account).Should().Be(needs);

        if (account is not null)
        {
            var condition = (string)RepoFiles.Installer("InstallLocation.wxs")
                .Descendants(Wix + "SetProperty")
                .Single(s => (string?)s.Attribute("Action") == "FlagAccountNeedsPassword")
                .Attribute("Condition")!;
            MsiCondition.Evaluate(condition, new Dictionary<string, string> { ["SERVICE_ACCOUNT"] = account })
                .Should().Be(needs, "FlagAccountNeedsPassword applies the same test");
        }
    }

    [Fact]
    public void Accounts_spelled_in_another_case_are_the_same()
    {
        ServiceRegistration.SameAccount(@"CORP\Svc", @" corp\SVC").Should().BeTrue();
        ServiceRegistration.SameAccount(@"CORP\svc", @"CORP\other").Should().BeFalse();
    }

    [Fact]
    public void The_image_path_is_quoted()
    {
        ServiceRegistration.BinaryPathFor(@"C:\Program Files\JenkinsAsService\JenkinsAsService.exe")
            .Should().Be(@"""C:\Program Files\JenkinsAsService\JenkinsAsService.exe""");
    }

    // ─── The rollback record ───────────────────────────────────────────────────

    [Fact]
    public void The_record_round_trips_and_holds_no_password()
    {
        var state = new ServiceRegistration.State(0x10, 2, 1, @"""C:\x\JenkinsAsService.exe""", @"CORP\svc", "Jenkins Agent Service");

        var json = state.ToJson();

        ServiceRegistration.State.FromJson(json).Should().Be(state);
        json.Should().NotContainEquivalentOf("password");
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("{\"serviceType\":16}")]
    [InlineData("{\"serviceType\":16,\"startType\":2,\"errorControl\":1,\"binaryPath\":\"\",\"account\":\"a\",\"displayName\":\"d\"}")]
    [InlineData("{\"serviceType\":\"x\",\"startType\":2,\"errorControl\":1,\"binaryPath\":\"p\",\"account\":\"a\",\"displayName\":\"d\"}")]
    public void A_damaged_record_restores_nothing(string json)
    {
        ServiceRegistration.State.FromJson(json).Should().BeNull();
    }

    // ─── service-snapshot / unregister-service ────────────────────────────────

    [Fact]
    public void Discard_removes_the_record()
    {
        var path = Path.Join(_root, ServiceSnapshotCommand.SnapshotFileName);
        File.WriteAllText(path, ServiceSnapshotCommand.NoServiceContent);

        ServiceSnapshotCommand.Run([ServiceSnapshotCommand.Name, "--discard"], _root).Should().Be(0);

        File.Exists(path).Should().BeFalse();
    }

    [Fact]
    public void Discard_without_a_record_succeeds()
    {
        ServiceSnapshotCommand.Run([ServiceSnapshotCommand.Name, "--discard"], _root).Should().Be(0);
    }

    [Theory]
    [InlineData]
    [InlineData("--save", "--restore")]
    [InlineData("--keep")]
    public void Snapshot_needs_exactly_one_option(params string[] options)
    {
        ServiceSnapshotCommand.Run([ServiceSnapshotCommand.Name, .. options], _root).Should().Be(1);
    }

    [Fact]
    public void Unregister_takes_no_arguments()
    {
        UnregisterServiceCommand.ParseArguments([UnregisterServiceCommand.Name]).Should().BeNull();
        UnregisterServiceCommand.ParseArguments([UnregisterServiceCommand.Name, "--force"]).Should().NotBeNull();
    }

    [Fact]
    public void Only_errors_reach_the_failure_sink()
    {
        var recorded = new List<string>();
        var log = ServiceCommandLog.For(recorded.Add);

        log("Created the 'Jenkins' service.");
        log("Error: could not register.");

        recorded.Should().Equal("Error: could not register.");
    }
}
