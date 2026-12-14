// Copyright (c) 2024 All rights reserved

using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// How <c>configure-recovery</c> reads <c>Jenkins:Service</c> from the installed config: the source of truth for
/// the SCM settings it applies on install, upgrade, repair and after an operator edits the file.
/// </summary>
public sealed class ConfigureRecoveryCommandTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "JAS_CfgRec_" + Guid.NewGuid().ToString("N")[..8]);

    public ConfigureRecoveryCommandTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
            // Best-effort cleanup.
        }
    }

    [Fact]
    public void Reads_the_service_section()
    {
        WriteConfig("""{ "StopTimeoutSeconds": 45, "DelayedAutoStart": true, "Dependencies": "Tcpip; Dnscache" }""");

        var lifecycle = ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error);

        error.Should().BeNull();
        lifecycle!.StopTimeoutSeconds.Should().Be(45);
        lifecycle.DelayedAutoStart.Should().BeTrue();
        lifecycle.Dependencies.Should().Equal("Tcpip", "Dnscache");
    }

    [Fact]
    public void A_config_without_the_section_applies_the_defaults()
    {
        // An upgrade from a build that predates Jenkins:Service: the normalizer adds the section, but a manual
        // run against an old file must still mean "defaults", including clearing dependencies.
        File.WriteAllText(Path.Combine(_dir, ConfigKeys.FileName), """{ "Jenkins": { "Recovery": { "MaxRetries": 3 } } }""");

        var lifecycle = ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error);

        error.Should().BeNull();
        lifecycle!.StopTimeoutSeconds.Should().Be(ServiceLifecycle.DefaultStopTimeoutSeconds);
        lifecycle.DelayedAutoStart.Should().BeFalse();
        lifecycle.Dependencies.Should().BeEmpty();
    }

    [Fact]
    public void A_list_valued_Dependencies_is_an_error_not_a_silent_clear()
    {
        File.WriteAllText(Path.Combine(_dir, ConfigKeys.FileName), """{ "Jenkins": { "Service": { "Dependencies": ["Tcpip"] } } }""");

        ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error).Should().BeNull();

        error.Should().Contain("Service:Dependencies").And.Contain("string");
    }

    [Fact]
    public void A_string_Dependencies_is_still_accepted()
    {
        File.WriteAllText(Path.Combine(_dir, ConfigKeys.FileName), """{ "Jenkins": { "Service": { "Dependencies": "Tcpip" } } }""");

        var lifecycle = ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error);

        error.Should().BeNull();
        lifecycle!.Dependencies.Should().Equal("Tcpip");
    }

    [Fact]
    public void An_unreadable_config_applies_only_the_failure_actions_with_a_warning()
    {
        // Half-written: must not clear dependencies an operator set, so no lifecycle at all.
        File.WriteAllText(Path.Combine(_dir, ConfigKeys.FileName), """{ "Jenkins": { "Service": """);
        var log = new List<string>();

        ConfigureRecoveryCommand.ReadLifecycle(_dir, log.Add, out var error).Should().BeNull();

        error.Should().BeNull("an unreadable file is not a reason to fail the install");
        log.Should().ContainSingle().Which.Should().StartWith("Warning:").And.Contain("only the failure actions");
    }

    [Fact]
    public void A_non_numeric_timeout_is_an_error_that_does_not_echo_the_value()
    {
        WriteConfig("""{ "StopTimeoutSeconds": "ten-ish" }""");

        ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error).Should().BeNull();

        error.Should().StartWith("Error:").And.Contain("Jenkins:Service").And.NotContain("ten-ish");
    }

    [Fact]
    public void A_malformed_dependency_list_is_an_error()
    {
        WriteConfig("""{ "Dependencies": "Tcpip;not/a/service" }""");

        ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error).Should().BeNull();

        error.Should().StartWith("Error:").And.Contain("Service:Dependencies").And.NotContain("not/a/service");
    }

    [Theory]
    [InlineData("StopTimeoutSeconds", """{ "value": 60 }""")]
    [InlineData("StopTimeoutSeconds", "[60]")]
    [InlineData("DelayedAutoStart", """{ "value": true }""")]
    [InlineData("DelayedAutoStart", "[true]")]
    [InlineData("Dependencies", """["Tcpip"]""")]
    public void A_structured_value_is_an_error_naming_the_key_rather_than_being_ignored(string key, string json)
    {
        WriteConfig($$"""{ "{{key}}": {{json}} }""");

        ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error).Should().BeNull();

        error.Should().StartWith("Error:").And.Contain($"Jenkins:Service:{key}")
            .And.Contain("not a list or object").And.EndWith("Nothing was changed.");
    }

    [Theory]
    [InlineData("-5")]
    [InlineData("100000")]
    public void An_out_of_range_timeout_is_an_error_that_does_not_echo_the_value(string value)
    {
        WriteConfig($$"""{ "StopTimeoutSeconds": {{value}} }""");

        ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error).Should().BeNull();

        error.Should().StartWith("Error:").And.Contain(ConfigKeys.Service.StopTimeoutSecondsPath)
            .And.NotContain(value).And.EndWith("Nothing was changed.");
    }

    [Fact]
    public void Run_fails_and_records_the_error_when_a_dependency_does_not_exist()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var missing = "JAS_NoSuchDependency_" + Guid.NewGuid().ToString("N");
        WriteConfig($$"""{ "Dependencies": "{{missing}}" }""");
        var recorded = new List<string>();

        ConfigureRecoveryCommand.Run([ConfigureRecoveryCommand.Name], _dir, recorded.Add).Should().Be(1);

        recorded.Should().ContainSingle().Which.Should().Contain(missing, "the event log entry must say which one");
    }

    private void WriteConfig(string serviceSection) =>
        File.WriteAllText(Path.Combine(_dir, ConfigKeys.FileName), $$"""{ "Jenkins": { "Service": {{serviceSection}} } }""");
}
