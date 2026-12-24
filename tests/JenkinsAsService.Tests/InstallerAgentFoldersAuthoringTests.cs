// Copyright (c) 2024 All rights reserved
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Static checks on how the agent folder and remoting settings (#116, #117, #118, #123, #124, #132) travel from
/// the installer to the config: seven Secure properties with no default, collected on the Agent Folders page,
/// forwarded by the bundle, and applied by WriteAdvanced6/7 between WriteAdvanced5 and SetDataDir. Each command
/// line is formatted the way msiexec would and parsed by the real parser.
/// </summary>
public class InstallerAgentFoldersAuthoringTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";
    private const string Page = "AgentFoldersDlg";

    private static readonly string[] Properties =
    [
        "JENKINS_INTERNAL_DIR", "JENKINS_FAIL_IF_WORKDIR_MISSING", "JENKINS_NO_RECONNECT_AFTER", "JENKINS_TUNNEL",
        "JENKINS_JAR_CACHE", "JENKINS_TEMP_DIR", "JENKINS_HOME_DIR",
    ];

    private static readonly string[] Folders = ["JENKINS_JAR_CACHE", "JENKINS_TEMP_DIR", "JENKINS_HOME_DIR"];

    private static XDocument Package() => RepoFiles.Installer("Package.wxs");
    private static XDocument Dialogs() => RepoFiles.Installer("ConfigDialog.wxs");
    private static string? Id(XElement e) => (string?)e.Attribute("Id");

    private static UpdateSecretOptions.ParseState? Parse(string action, IReadOnlyDictionary<string, string> values) =>
        UpdateSecretOptions.ParseArgs(InstallerVerificationAuthoringTests.Split(InstallerVerificationAuthoringTests.Format(
            InstallerVerificationAuthoringTests.Command(action), p => values.GetValueOrDefault(p, ""))));

    private static List<XElement> PageControls() =>
        Dialogs().Descendants(Wix + "Dialog").Single(d => Id(d) == Page).Elements(Wix + "Control").ToList();

    [Fact]
    public void The_properties_are_secure_and_only_the_switch_has_a_default()
    {
        var package = Package();
        foreach (var name in Properties)
        {
            if (WizardChoices.Switches.Contains(name))
            {
                WizardChoices.ShouldStartAsDefault(package, name);
                continue;
            }

            var property = package.Descendants(Wix + "Property").Single(p => Id(p) == name);
            ((string?)property.Attribute("Secure")).Should().Be("yes", $"{name} must survive the UI-to-execute handoff");
            property.Attribute("Value").Should().BeNull($"{name}: empty is remoting's or the JVM's own default");
            package.Descendants(Wix + "SetProperty").Should().NotContain(s => Id(s) == name);
        }
    }

    [Fact]
    public void WriteAdvanced6_and_7_run_on_a_fresh_install_in_the_merge_chain()
    {
        var rows = Package().Descendants(Wix + "Custom").ToList();
        string? After(string action) => (string?)rows.Single(c => (string?)c.Attribute("Action") == action).Attribute("After");

        After("WriteAdvanced6").Should().Be("WriteAdvanced5");
        After("WriteAdvanced7").Should().Be("WriteAdvanced6");
        After("WriteAdvanced8").Should().Be("WriteAdvanced7", "the connection and resource merges continue the chain");
        foreach (var action in new[] { "WriteAdvanced6", "WriteAdvanced7" })
        {
            ((string?)rows.Single(c => (string?)c.Attribute("Action") == action).Attribute("Condition"))
                .Should().Be("NOT Installed AND NOT WIX_UPGRADE_DETECTED", "an upgrade keeps the existing config");
        }
    }

    [Fact]
    public void Every_property_is_quoted_on_its_command_line()
    {
        var commands = InstallerVerificationAuthoringTests.Command("WriteAdvanced6") + " " +
                       InstallerVerificationAuthoringTests.Command("WriteAdvanced7");
        foreach (var name in Properties)
        {
            commands.Should().Contain($"\"[{name}]\"", "an unquoted empty property swallows the next flag");
        }
    }

    [Fact]
    public void The_command_lines_map_the_properties_to_the_settings()
    {
        var values = new Dictionary<string, string>
        {
            ["JENKINS_INTERNAL_DIR"] = "remoting-int", ["JENKINS_FAIL_IF_WORKDIR_MISSING"] = "true",
            ["JENKINS_NO_RECONNECT_AFTER"] = "12h", ["JENKINS_TUNNEL"] = "tunnel.example:50000",
            ["JENKINS_JAR_CACHE"] = "jar-cache", ["JENKINS_TEMP_DIR"] = "temp", ["JENKINS_HOME_DIR"] = "home",
        };

        var six = Parse("WriteAdvanced6", values);
        six.Should().NotBeNull();
        six!.Failed.Should().BeFalse();
        six.Merge.Should().BeTrue();
        six.Fields.InternalDir.Should().Be("remoting-int");
        six.Fields.FailIfWorkDirIsMissing.Should().BeTrue();
        six.Fields.NoReconnectAfter.Should().Be("12h");
        six.Fields.Tunnel.Should().Be("tunnel.example:50000");

        var seven = Parse("WriteAdvanced7", values);
        seven.Should().NotBeNull();
        seven!.Failed.Should().BeFalse();
        seven.Merge.Should().BeTrue();
        seven.Fields.JarCacheDirectory.Should().Be("jar-cache");
        seven.Fields.TempDirectory.Should().Be("temp");
        seven.Fields.HomeDirectory.Should().Be("home");
    }

    [Fact]
    public void An_untouched_wizard_applies_nothing_and_leaves_the_box_off()
    {
        var six = Parse("WriteAdvanced6", new Dictionary<string, string>());
        six.Should().NotBeNull();
        six!.Fields.InternalDir.Should().BeNull();
        six.Fields.NoReconnectAfter.Should().BeNull();
        six.Fields.Tunnel.Should().BeNull();
        six.Fields.FailIfWorkDirIsMissing.Should().BeFalse();

        var seven = Parse("WriteAdvanced7", new Dictionary<string, string>());
        seven.Should().NotBeNull();
        seven!.Fields.JarCacheDirectory.Should().BeNull();
        seven.Fields.TempDirectory.Should().BeNull();
        seven.Fields.HomeDirectory.Should().BeNull();
    }

    [Theory]
    [InlineData("JENKINS_JAR_CACHE")]
    [InlineData("JENKINS_TEMP_DIR")]
    [InlineData("JENKINS_HOME_DIR")]
    public void A_folder_with_a_quote_or_a_trailing_backslash_is_refused_at_launch(string property)
    {
        Package().Descendants(Wix + "Launch").Select(l => (string)l.Attribute("Condition")!)
            .Should().Contain(c => c.StartsWith("Installed OR NOT (", StringComparison.Ordinal)
                                   && c.Contains($"{property} >< JAS_DOUBLE_QUOTE", StringComparison.Ordinal)
                                   && c.Contains($"{property} >> \"\\\"", StringComparison.Ordinal));
    }

    [Fact]
    public void The_page_collects_every_property_inside_its_bounds()
    {
        var controls = PageControls();
        foreach (var name in Properties.Where(n => n != "JENKINS_FAIL_IF_WORKDIR_MISSING"))
        {
            var control = controls.Single(c => (string?)c.Attribute("Property") == name);
            ((string?)control.Attribute("Type")).Should().Be("Edit", name);
        }

        WizardChoices.ShouldBeDefaultOnOffList(
            controls.Single(c => (string?)c.Attribute("Property") == "JAS_FAIL_IF_WORKDIR_MISSING_CHOICE"),
            "JAS_FAIL_IF_WORKDIR_MISSING_CHOICE");

        var bottom = (int)controls.Single(c => Id(c) == "BottomLine").Attribute("Y")!;
        foreach (var control in controls.Where(c => (string?)c.Attribute("Type") is "Edit" or "CheckBox" or "ComboBox" or "Text"
                                                   && Id(c) is not ("Title" or "Description")))
        {
            var y = (int)control.Attribute("Y")!;
            ((y + (int)control.Attribute("Height")!)).Should().BeLessThanOrEqualTo(bottom, Id(control));
            y.Should().BeGreaterThan(44, Id(control));
            ((int)control.Attribute("X")! + (int)control.Attribute("Width")!).Should().BeLessThanOrEqualTo(370, Id(control));
        }
    }

    [Fact]
    public void The_tunnel_greys_out_and_is_cleared_for_the_WebSocket_method()
    {
        const string webSocket = "JENKINS_METHOD = \"WebSocket\"";
        var tunnel = PageControls().Single(c => Id(c) == "TunnelEdit");
        ((string?)tunnel.Attribute("DisableCondition")).Should().Be(webSocket);
        ((string?)tunnel.Attribute("EnableCondition")).Should().Be($"NOT {webSocket}");

        var publishes = PageControls().Single(c => Id(c) == "Next").Elements(Wix + "Publish").ToList();
        var clear = publishes.Single(p => (string?)p.Attribute("Property") == "JENKINS_TUNNEL");
        ((string?)clear.Attribute("Value")).Should().Be("{}");
        ((string?)clear.Attribute("Condition")).Should().Be(webSocket);
        ((int)clear.Attribute("Order")!).Should().BeLessThan(
            (int)publishes.Single(p => (string?)p.Attribute("Event") == "NewDialog").Attribute("Order")!);
    }

    [Fact]
    public void The_page_sits_between_Agent_Network_and_the_confirm_page_on_a_fresh_install_only()
    {
        var ui = Dialogs();
        string?[] NextTargets(string dialog) => ui.Descendants(Wix + "Dialog").Single(d => Id(d) == dialog)
            .Elements(Wix + "Control").Single(c => Id(c) == "Next").Elements(Wix + "Publish")
            .Where(p => (string?)p.Attribute("Event") == "NewDialog").Select(p => (string?)p.Attribute("Value")).ToArray();

        NextTargets("NetworkOptionsDlg").Should().Equal(Page);
        NextTargets(Page).Should().Equal("BeforeStartDlg");

        var pageBack = PageControls().Single(c => Id(c) == "Back").Elements(Wix + "Publish").Single();
        ((string?)pageBack.Attribute("Value")).Should().Be("NetworkOptionsDlg");

        // The confirm page is reached through BeforeStartDlg, whose Back returns here on a fresh Inbound install only.
        var back = ui.Descendants(Wix + "Dialog").Single(d => Id(d) == "BeforeStartDlg")
            .Elements(Wix + "Control").Single(c => Id(c) == "Back").Elements(Wix + "Publish")
            .Single(p => (string?)p.Attribute("Value") == Page);
        ((string?)back.Attribute("Condition")).Should().Be(
            "NOT Installed AND NOT WIX_UPGRADE_DETECTED AND NOT (JENKINS_CONNECTION_MODE ~= \"Ssh\")");
    }

    [Fact]
    public void The_bundle_forwards_all_seven()
    {
        var forwarded = RepoFiles.Installer(Path.Combine("..", "JenkinsAsService.Bundle", "Bundle.wxs"))
            .DescendantNodes().OfType<XProcessingInstruction>()
            .Single(pi => pi.Target == "define" && pi.Data.TrimStart().StartsWith("JasForwardedSettings", StringComparison.Ordinal))
            .Data.Split('=', 2)[1].Split(';').Select(s => s.Trim());

        forwarded.Should().Contain(Properties);
    }
}
