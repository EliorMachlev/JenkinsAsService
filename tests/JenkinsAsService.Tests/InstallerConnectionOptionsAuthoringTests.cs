// Copyright (c) 2024 All rights reserved
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Static checks on how the connection endpoint, agent logging, resource-limit, remoting-property and HTTP Basic
/// settings (#114, #115, #119, #121, #125, #127, #136) travel from the installer to the config: Secure properties
/// with no default, forwarded by the bundle, and applied by WriteAdvanced8-11 (before SetDataDir) and the hidden
/// WriteNetwork3. Each command line is formatted the way msiexec would and parsed by the real parser.
/// </summary>
public class InstallerConnectionOptionsAuthoringTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";
    private const string FreshInstallOnly = "NOT Installed AND NOT WIX_UPGRADE_DETECTED";

    private static readonly string[] Settings =
    [
        "JENKINS_CA_CERTIFICATE", "JENKINS_DIRECT", "JENKINS_INSTANCE_IDENTITY", "JENKINS_JNLP_URL",
        "JENKINS_REMOTING_LOG", "JENKINS_LOGGING_CONFIG", "JENKINS_PRIORITY_CLASS", "JENKINS_JOB_MEMORY_LIMIT_MB",
        "JENKINS_CPU_RATE_PERCENT", "JENKINS_SOCKET_TIMEOUT_MS", "JENKINS_FAIL_ON_SOCKET_TIMEOUT",
        "JENKINS_DISABLE_NIO_HUB", "JENKINS_BASIC_AUTH_USER",
    ];

    private const string Password = "JENKINS_BASIC_AUTH_PASSWORD";

    private static readonly string[] Actions = ["WriteAdvanced8", "WriteAdvanced9", "WriteAdvanced10", "WriteAdvanced11"];

    private static XDocument Package() => RepoFiles.Installer("Package.wxs");
    private static string? Id(XElement e) => (string?)e.Attribute("Id");

    private static UpdateSecretOptions.ParseState Parse(string action, IReadOnlyDictionary<string, string> values)
    {
        var state = UpdateSecretOptions.ParseArgs(InstallerVerificationAuthoringTests.Split(InstallerVerificationAuthoringTests.Format(
            InstallerVerificationAuthoringTests.Command(action), p => values.GetValueOrDefault(p, ""))));
        state.Should().NotBeNull(action);
        state!.Failed.Should().BeFalse(action);
        state.Merge.Should().BeTrue(action);
        return state;
    }

    private static List<string> Forwarded(string define) =>
        RepoFiles.Installer(Path.Combine("..", "JenkinsAsService.Bundle", "Bundle.wxs"))
            .DescendantNodes().OfType<XProcessingInstruction>()
            .Single(pi => pi.Target == "define" && pi.Data.TrimStart().StartsWith(define, StringComparison.Ordinal))
            .Data.Split('=', 2)[1].Split(';').Select(s => s.Trim()).ToList();

    [Fact]
    public void The_properties_are_secure_only_the_switches_have_a_default_and_the_password_is_hidden()
    {
        var package = Package();
        foreach (var name in Settings.Append(Password))
        {
            if (WizardChoices.Switches.Contains(name))
            {
                WizardChoices.ShouldStartAsDefault(package, name);
                continue;
            }

            var property = package.Descendants(Wix + "Property").Single(p => Id(p) == name);
            ((string?)property.Attribute("Secure")).Should().Be("yes", $"{name} must survive the UI-to-execute handoff");
            property.Attribute("Value").Should().BeNull($"{name}: empty means not specified");
            package.Descendants(Wix + "SetProperty").Should().NotContain(s => Id(s) == name);
            ((string?)property.Attribute("Hidden")).Should().Be(name == Password ? "yes" : null, name);
        }
    }

    [Fact]
    public void The_merges_run_on_a_fresh_install_in_one_chain_before_SetDataDir()
    {
        var rows = Package().Descendants(Wix + "Custom").ToList();
        XElement Row(string action) => rows.Single(c => (string?)c.Attribute("Action") == action);

        ((string?)Row("WriteAdvanced8").Attribute("After")).Should().Be("WriteAdvanced7");
        ((string?)Row("WriteAdvanced9").Attribute("After")).Should().Be("WriteAdvanced8");
        ((string?)Row("WriteAdvanced10").Attribute("After")).Should().Be("WriteAdvanced9");
        ((string?)Row("WriteAdvanced11").Attribute("After")).Should().Be("WriteAdvanced10");
        ((string?)Row("SetDataDir").Attribute("After")).Should().Be("WriteAdvanced11");
        ((string?)Row("WriteNetwork3").Attribute("After")).Should().Be("WriteNetwork2");
        foreach (var action in Actions.Append("WriteNetwork3"))
        {
            ((string?)Row(action).Attribute("Condition")).Should().Be(FreshInstallOnly, "an upgrade keeps the existing config");
        }
    }

    [Fact]
    public void Every_property_is_quoted_and_only_the_password_action_hides_its_target()
    {
        var commands = string.Join(" ", Actions.Append("WriteNetwork3").Select(InstallerVerificationAuthoringTests.Command));
        foreach (var name in Settings.Append(Password))
        {
            commands.Should().Contain($"\"[{name}]\"", "an unquoted empty property swallows the next flag");
        }

        var package = Package();
        string? HideTarget(string action) =>
            (string?)package.Descendants(Wix + "CustomAction").Single(c => Id(c) == action).Attribute("HideTarget");
        HideTarget("WriteNetwork3").Should().Be("yes", "the formatted target carries the password");
        foreach (var action in Actions)
        {
            HideTarget(action).Should().BeNull(action);
        }
    }

    [Fact]
    public void Direct_and_its_identity_travel_on_the_same_merge()
    {
        // update-secret refuses one without the other, so splitting them would fail every direct install.
        var command = InstallerVerificationAuthoringTests.Command("WriteAdvanced8");
        command.Should().Contain("[JENKINS_DIRECT]").And.Contain("[JENKINS_INSTANCE_IDENTITY]");
    }

    [Fact]
    public void The_command_lines_map_the_properties_to_the_settings()
    {
        var identity = AgentConnectionOptionsTests.RsaIdentity();
        var values = new Dictionary<string, string>
        {
            ["JENKINS_CA_CERTIFICATE"] = "controller-ca.pem", ["JENKINS_DIRECT"] = "ci.example:50000",
            ["JENKINS_INSTANCE_IDENTITY"] = identity, ["JENKINS_JNLP_URL"] = "",
            ["JENKINS_REMOTING_LOG"] = "logs\\remoting.log", ["JENKINS_LOGGING_CONFIG"] = "logging.properties",
            ["JENKINS_PRIORITY_CLASS"] = "BelowNormal", ["JENKINS_JOB_MEMORY_LIMIT_MB"] = "4096",
            ["JENKINS_CPU_RATE_PERCENT"] = "50", ["JENKINS_SOCKET_TIMEOUT_MS"] = "600000",
            ["JENKINS_FAIL_ON_SOCKET_TIMEOUT"] = "true", ["JENKINS_DISABLE_NIO_HUB"] = "true",
            ["JENKINS_BASIC_AUTH_USER"] = "agent", [Password] = "s3cret-value",
        };

        var eight = Parse("WriteAdvanced8", values);
        eight.Fields.CaCertificate.Should().Be("controller-ca.pem");
        eight.Fields.Direct.Should().Be("ci.example:50000");
        eight.Fields.InstanceIdentity.Should().Be(identity);
        eight.Fields.JnlpUrl.Should().BeNull();

        var nine = Parse("WriteAdvanced9", values);
        nine.Fields.RemotingLogFile.Should().Be("logs\\remoting.log");
        nine.Fields.LoggingConfig.Should().Be("logging.properties");
        nine.Fields.PriorityClass.Should().Be(AgentPriority.BelowNormal);

        var ten = Parse("WriteAdvanced10", values);
        ten.Fields.JobMemoryLimitMb.Should().Be(4096);
        ten.Fields.CpuRatePercent.Should().Be(50);

        var eleven = Parse("WriteAdvanced11", values);
        eleven.Fields.SocketTimeoutMs.Should().Be(600000);
        eleven.Fields.FailOnSocketTimeout.Should().BeTrue();
        eleven.Fields.DisableNioChannelHub.Should().BeTrue();

        var network = Parse("WriteNetwork3", values);
        network.Fields.HttpUsername.Should().Be("agent");
        network.HttpPasswordArg.Should().Be("s3cret-value");
    }

    [Fact]
    public void A_jnlp_url_reaches_the_config_on_its_own()
    {
        var eight = Parse("WriteAdvanced8", new Dictionary<string, string>
        {
            ["JENKINS_JNLP_URL"] = "https://ci.example/computer/a/jenkins-agent.jnlp",
        });

        eight.Fields.JnlpUrl.Should().Be("https://ci.example/computer/a/jenkins-agent.jnlp");
        eight.Fields.Direct.Should().BeNull();
        eight.Fields.InstanceIdentity.Should().BeNull();
    }

    [Fact]
    public void An_untouched_install_applies_nothing_and_leaves_the_switches_off()
    {
        var empty = new Dictionary<string, string>();

        var eight = Parse("WriteAdvanced8", empty);
        eight.Fields.CaCertificate.Should().BeNull();
        eight.Fields.Direct.Should().BeNull();
        eight.Fields.InstanceIdentity.Should().BeNull();
        eight.Fields.JnlpUrl.Should().BeNull();

        var nine = Parse("WriteAdvanced9", empty);
        nine.Fields.RemotingLogFile.Should().BeNull();
        nine.Fields.LoggingConfig.Should().BeNull();
        nine.Fields.PriorityClass.Should().BeNull();

        var ten = Parse("WriteAdvanced10", empty);
        ten.Fields.JobMemoryLimitMb.Should().BeNull();
        ten.Fields.CpuRatePercent.Should().BeNull();

        var eleven = Parse("WriteAdvanced11", empty);
        eleven.Fields.SocketTimeoutMs.Should().BeNull();
        eleven.Fields.FailOnSocketTimeout.Should().BeFalse("empty is an off switch, which is the default");
        eleven.Fields.DisableNioChannelHub.Should().BeFalse();

        var network = Parse("WriteNetwork3", empty);
        network.Fields.HttpUsername.Should().BeNull();
        network.HttpPasswordArg.Should().BeNull();
    }

    [Theory]
    [InlineData("JENKINS_CA_CERTIFICATE")]
    [InlineData("JENKINS_REMOTING_LOG")]
    [InlineData("JENKINS_LOGGING_CONFIG")]
    [InlineData("JENKINS_BASIC_AUTH_USER")]
    [InlineData(Password)]
    public void A_quote_or_a_trailing_backslash_is_refused_at_launch(string property)
    {
        Package().Descendants(Wix + "Launch").Select(l => (string)l.Attribute("Condition")!)
            .Should().Contain(c => c.StartsWith("Installed OR NOT (", StringComparison.Ordinal)
                                   && c.Contains($"{property} >< JAS_DOUBLE_QUOTE", StringComparison.Ordinal)
                                   && c.Contains($"{property} >> \"\\\"", StringComparison.Ordinal));
    }

    [Fact]
    public void The_bundle_forwards_the_settings_and_keeps_the_password_secret()
    {
        Forwarded("JasForwardedSettings").Should().Contain(Settings).And.NotContain(Password);
        Forwarded("JasForwardedSecrets").Should().Contain(Password);
    }
}
