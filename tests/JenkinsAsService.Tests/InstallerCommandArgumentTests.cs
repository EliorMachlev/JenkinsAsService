// Copyright (c) 2024 All rights reserved

using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Argument parsing for the two verbs the MSI invokes as EXE custom actions in place of the WiX Util
/// extension (see the installer .wixproj). Both are formatted from MSI properties, so the awkward inputs
/// are the ones a directory property or an empty property produces.
/// </summary>
public class InstallerCommandArgumentTests
{
    [Fact]
    public void GrantDataAccess_parses_path_and_account()
    {
        var (path, account, error) = GrantDataAccessCommand.ParseArguments(
            ["grant-data-access", "--path", @"D:\Jenkins Data", "--account", @"NT SERVICE\Jenkins"]);

        error.Should().BeNull();
        path.Should().Be(@"D:\Jenkins Data");
        account.Should().Be(@"NT SERVICE\Jenkins");
    }

    /// <summary>
    /// [DATAFOLDER] resolves with a trailing backslash, and the authored <c>"[DATAFOLDER]\"</c> collapses to
    /// a path with a stray trailing quote once CommandLineToArgvW has had it. Same trap SetDataDir carries.
    /// </summary>
    [Fact]
    public void GrantDataAccess_recovers_a_directory_property_with_its_trailing_quote()
    {
        var (path, _, error) = GrantDataAccessCommand.ParseArguments(
            ["--path", @"D:\Jenkins\""", "--account", "svc"]);

        error.Should().BeNull();
        path.Should().Be(@"D:\Jenkins");
    }

    /// <summary>
    /// With Remoting:FailIfWorkDirIsMissing, remoting refuses to start unless work\ and its internal folder both
    /// exist, so grant-data-access provisions the configured one (default <c>remoting</c>) before the first start.
    /// </summary>
    [Theory]
    [InlineData(null, "remoting")]
    [InlineData("", "remoting")]
    [InlineData(" meta ", "meta")]
    public void GrantDataAccess_creates_the_work_folder_and_remoting_internal_folder(string? configured, string expected)
    {
        var data = Path.Combine(Path.GetTempPath(), "JAS_Grant_" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            GrantDataAccessCommand.CreateWorkDirectory(data, configured).Should().BeTrue();

            Directory.Exists(Path.Join(DataPaths.ComputeWorkDirectory(data), expected)).Should().BeTrue();
        }
        finally
        {
            Directory.Delete(data, recursive: true);
        }
    }

    [Fact]
    public void GrantDataAccess_creates_nothing_through_a_work_folder_that_is_a_link()
    {
        // The service account may write the data folder, so it can swap work\ for a link; this runs as SYSTEM.
        var data = Path.Combine(Path.GetTempPath(), "JAS_Grant_" + Guid.NewGuid().ToString("N")[..8]);
        var elsewhere = data + "_elsewhere";
        Directory.CreateDirectory(data);
        Directory.CreateDirectory(elsewhere);
        try
        {
            try
            {
                Directory.CreateSymbolicLink(DataPaths.ComputeWorkDirectory(data), elsewhere);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return; // Windows needs Developer Mode or the privilege to create a symbolic link
            }

            GrantDataAccessCommand.CreateWorkDirectory(data, null).Should().BeTrue();

            Directory.EnumerateFileSystemEntries(elsewhere).Should().BeEmpty("nothing is created through the link");
        }
        finally
        {
            Directory.Delete(data, recursive: true);
            Directory.Delete(elsewhere, recursive: true);
        }
    }

    [Fact]
    public void GrantDataAccess_creates_only_the_work_folder_for_an_invalid_internal_folder()
    {
        var data = Path.Combine(Path.GetTempPath(), "JAS_Grant_" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            GrantDataAccessCommand.CreateWorkDirectory(data, "..").Should().BeTrue();

            var work = DataPaths.ComputeWorkDirectory(data);
            Directory.Exists(work).Should().BeTrue();
            Directory.EnumerateFileSystemEntries(work).Should().BeEmpty("the service's validation reports the bad name");
        }
        finally
        {
            Directory.Delete(data, recursive: true);
        }
    }

    [Fact]
    public void GrantDataAccess_defers_the_path_when_it_is_not_given()
    {
        // Null means "use the configured data directory", which is how a relocated Folders:Data
        // stays honoured. An account, by contrast, has no safe default.
        var (path, account, error) = GrantDataAccessCommand.ParseArguments(["--account", "svc"]);

        error.Should().BeNull();
        path.Should().BeNull();
        account.Should().Be("svc");
    }

    private static readonly string[][] AccountlessArgumentRows =
    [
        ["grant-data-access"],
        ["--path", @"D:\Jenkins"],
        ["--account", ""],
        ["--account", "   "],
    ];

    public static TheoryData<string[]> AccountlessArguments => new(AccountlessArgumentRows);

    [Theory]
    [MemberData(nameof(AccountlessArguments))]
    public void GrantDataAccess_requires_an_account(string[] args)
    {
        // Falling back to a built-in name would silently ACL the wrong identity on any install that
        // overrode SERVICE_ACCOUNT — the exact failure the removed SERVICE_ACCOUNT_NAME split invited.
        GrantDataAccessCommand.ParseArguments(args).Error.Should().NotBeNull();
    }

    [Fact]
    public void GrantDataAccess_rejects_a_flag_with_no_value()
    {
        GrantDataAccessCommand.ParseArguments(["--account", "svc", "--path"])
            .Error.Should().Contain("--path");
    }

    [Fact]
    public void GrantDataAccess_rejects_an_unknown_argument()
    {
        // Reported by position, not echoed: an unrecognised argument may be a misplaced value.
        GrantDataAccessCommand.ParseArguments(["--account", "svc", "--wat"])
            .Error.Should().Contain("argument 2").And.NotContain("--wat");
    }

    [Fact]
    public void ConfigureRecovery_defaults_to_the_installed_service_name()
    {
        var (serviceName, error) = ConfigureRecoveryCommand.ParseArguments(["configure-recovery"]);

        error.Should().BeNull();
        serviceName.Should().Be(ConfigureRecoveryCommand.DefaultServiceName);
    }

    [Fact]
    public void ConfigureRecovery_accepts_an_explicit_service()
    {
        ConfigureRecoveryCommand.ParseArguments(["--service", "Jenkins2"])
            .ServiceName.Should().Be("Jenkins2");
    }

    [Fact]
    public void WaitForExit_takes_no_arguments()
    {
        WaitForExitCommand.ParseArguments(["wait-for-exit"]).Should().BeNull();
        WaitForExitCommand.ParseArguments([]).Should().BeNull();
        WaitForExitCommand.ParseArguments(["wait-for-exit", "--config-only"]).Should().NotBeNull()
            .And.NotContain("--config-only", "an argument is named by position, never echoed");
    }

    [Fact]
    public void ConfigureRecovery_rejects_an_unknown_argument()
    {
        ConfigureRecoveryCommand.ParseArguments(["--nope"]).Error.Should().NotBeNull();
    }

    /// <summary>
    /// The MSI authors these commands as literal strings in CustomAction.Target, whose ICE03 limit is 255
    /// characters. Asserted here because exceeding it is a build-time failure that only the MSI build sees.
    /// </summary>
    [Theory]
    [InlineData(@"grant-data-access --path ""[DATAFOLDER]\"" --account ""[SERVICE_ACCOUNT]""")]
    [InlineData("configure-recovery")]
    [InlineData("wait-for-exit")]
    public void Authored_custom_action_commands_fit_the_MSI_target_limit(string exeCommand)
    {
        exeCommand.Length.Should().BeLessThan(255);
    }
}
