// Copyright (c) 2024 All rights reserved

using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// How <c>configure-recovery</c> reads <c>Service</c> from the installed config: the source of truth for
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
    public void ReadsTheServiceSection()
    {
        WriteConfig("""{ "StopTimeout": "45s", "DelayedAutoStart": true, "Dependencies": ["Tcpip", "Dnscache"] }""");

        var lifecycle = ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error);

        error.Should().BeNull();
        lifecycle!.StopTimeoutSeconds.Should().Be(45);
        lifecycle.DelayedAutoStart.Should().BeTrue();
        lifecycle.Dependencies.Should().Equal("Tcpip", "Dnscache");
    }

    [Fact]
    public void AConfigWithoutTheSectionAppliesTheDefaults()
    {
        // A sparse file leaves Service out: a manual run must still mean "defaults", including clearing dependencies.
        File.WriteAllText(Path.Combine(_dir, ConfigKeys.FileName), """{ "Version": 2, "Recovery": { "MaxRetries": 3 } }""");

        var lifecycle = ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error);

        error.Should().BeNull();
        lifecycle!.StopTimeoutSeconds.Should().Be(ServiceLifecycle.DefaultStopTimeoutSeconds);
        lifecycle.DelayedAutoStart.Should().BeFalse();
        lifecycle.Dependencies.Should().BeEmpty();
    }

    [Theory]
    [InlineData("\"Tcpip\"")]
    [InlineData("""{ "first": "Tcpip" }""")]
    public void ADependenciesThatIsNotAListIsAnErrorNotASilentClear(string json)
    {
        WriteConfig($$"""{ "Dependencies": {{json}} }""");

        ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error).Should().BeNull();

        error.Should().Contain(ConfigKeys.Service.DependenciesPath).And.Contain("list");
    }

    [Fact]
    public void AVersion1ServiceSectionIsUpgradedOnRead()
    {
        File.WriteAllText(Path.Combine(_dir, ConfigKeys.FileName),
            """{ "Jenkins": { "Service": { "StopTimeoutSeconds": 45, "Dependencies": "Tcpip; Dnscache" } } }""");

        var lifecycle = ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error);

        error.Should().BeNull();
        lifecycle!.StopTimeoutSeconds.Should().Be(45);
        lifecycle.Dependencies.Should().Equal("Tcpip", "Dnscache");
    }

    [Fact]
    public void AnUnreadableConfigAppliesOnlyTheFailureActionsWithAWarning()
    {
        // Half-written: must not clear dependencies an operator set, so no lifecycle at all.
        File.WriteAllText(Path.Combine(_dir, ConfigKeys.FileName), """{ "Version": 2, "Service": """);
        var log = new List<string>();

        ConfigureRecoveryCommand.ReadLifecycle(_dir, log.Add, out var error).Should().BeNull();

        error.Should().BeNull("an unreadable file is not a reason to fail the install");
        log.Should().ContainSingle().Which.Should().StartWith("Warning:").And.Contain("only the failure actions");
    }

    [Fact]
    public void ANonNumericTimeoutIsAnErrorThatDoesNotEchoTheValue()
    {
        WriteConfig("""{ "StopTimeout": "ten-ish" }""");

        ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error).Should().BeNull();

        error.Should().StartWith("Error:").And.Contain(ConfigKeys.Service.Name).And.NotContain("ten-ish");
    }

    [Fact]
    public void AMalformedDependencyListIsAnError()
    {
        WriteConfig("""{ "Dependencies": ["Tcpip", "not/a/service"] }""");

        ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error).Should().BeNull();

        error.Should().StartWith("Error:").And.Contain("Service:Dependencies").And.NotContain("not/a/service");
    }

    [Theory]
    [InlineData("StopTimeout", """{ "value": "60s" }""")]
    [InlineData("StopTimeout", """["60s"]""")]
    [InlineData("DelayedAutoStart", """{ "value": true }""")]
    [InlineData("DelayedAutoStart", "[true]")]
    public void AStructuredValueIsAnErrorNamingTheKeyRatherThanBeingIgnored(string key, string json)
    {
        WriteConfig($$"""{ "{{key}}": {{json}} }""");

        ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error).Should().BeNull();

        error.Should().StartWith("Error:").And.Contain($"{ConfigKeys.Service.Name}:{key}")
            .And.Contain("not a list or object").And.EndWith("Nothing was changed.");
    }

    [Theory]
    [InlineData("11m")]
    [InlineData("100000s")]
    [InlineData("1500ms")]
    public void AnOutOfRangeTimeoutIsAnErrorThatDoesNotEchoTheValue(string value)
    {
        WriteConfig($$"""{ "StopTimeout": "{{value}}" }""");

        ConfigureRecoveryCommand.ReadLifecycle(_dir, _ => { }, out var error).Should().BeNull();

        error.Should().StartWith("Error:").And.Contain(ConfigKeys.Service.StopTimeoutPath)
            .And.NotContain(value).And.EndWith("Nothing was changed.");
    }

    [Fact]
    public void RunFailsAndRecordsTheErrorWhenADependencyDoesNotExist()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var missing = "JAS_NoSuchDependency_" + Guid.NewGuid().ToString("N");
        WriteConfig($$"""{ "Dependencies": ["{{missing}}"] }""");
        var recorded = new List<string>();

        ConfigureRecoveryCommand.Run([ConfigureRecoveryCommand.Name], _dir, recorded.Add).Should().Be(1);

        recorded.Should().ContainSingle().Which.Should().Contain(missing, "the event log entry must say which one");
    }

    private void WriteConfig(string serviceSection) =>
        File.WriteAllText(Path.Combine(_dir, ConfigKeys.FileName), $$"""{ "Version": 2, "Service": {{serviceSection}} }""");
}
