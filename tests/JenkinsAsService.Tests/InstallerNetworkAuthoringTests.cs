// Copyright (c) 2024 All rights reserved
using System.Text.RegularExpressions;
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Static checks on how the agent network settings (#128, #129, #122) travel from the MSI to update-secret: the
/// properties, the two merge custom actions, the Network Options page (its seeding rows and Next publishes,
/// evaluated by a small MSI-condition evaluator) and the bundle's forwarding.
/// </summary>
public class InstallerNetworkAuthoringTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";
    private const string Sentinel = "S3ntinel-Pr0xy-Pa55";

    private static XDocument Package() => RepoFiles.Installer("Package.wxs");
    private static XDocument Dialogs() => RepoFiles.Installer("ConfigDialog.wxs");
    private static string? Id(XElement e) => (string?)e.Attribute("Id");

    private static string Command(string action) =>
        (string)Package().Descendants(Wix + "CustomAction").Single(c => Id(c) == action).Attribute("ExeCommand")!;

    private static UpdateSecretOptions.ParseState? Parse(string action, IReadOnlyDictionary<string, string> values) =>
        UpdateSecretOptions.ParseArgs(InstallerVerificationAuthoringTests.Split(
            InstallerVerificationAuthoringTests.Format(Command(action), p => values.GetValueOrDefault(p, ""))));

    // ─── Properties ─────────────────────────────────────────────────────

    [Fact]
    public void The_proxy_password_is_a_secure_hidden_property()
    {
        var property = Package().Descendants(Wix + "Property").Single(p => Id(p) == "JENKINS_PROXY_PASSWORD");
        ((string?)property.Attribute("Secure")).Should().Be("yes");
        ((string?)property.Attribute("Hidden")).Should().Be("yes");
    }

    [Theory]
    [InlineData("JENKINS_PROXY")]
    [InlineData("JENKINS_PROXY_BYPASS")]
    [InlineData("JENKINS_PROXY_USERNAME")]
    [InlineData("JENKINS_TRUST_STORE")]
    [InlineData("JENKINS_USE_CONNECTION_PROXY")]
    [InlineData("JENKINS_PASS_PROXY_CREDENTIALS")]
    public void Network_properties_are_secure_with_no_default_and_no_empty_value_restore(string name)
    {
        var package = Package();
        var property = package.Descendants(Wix + "Property").Single(p => Id(p) == name);
        ((string?)property.Attribute("Secure")).Should().Be("yes", "the wizard sets them in the UI sequence");
        property.Attribute("Value").Should().BeNull("empty means 'not specified' or 'off'");
        package.Descendants(Wix + "SetProperty").Should().NotContain(s => Id(s) == name);
    }

    // ─── Custom actions ─────────────────────────────────────────────────

    [Fact]
    public void WriteNetwork1_then_WriteNetwork2_run_on_a_fresh_install_only()
    {
        var rows = Package().Descendants(Wix + "InstallExecuteSequence").Single().Elements(Wix + "Custom").ToList();
        var first = rows.Single(c => (string?)c.Attribute("Action") == "WriteNetwork1");
        var second = rows.Single(c => (string?)c.Attribute("Action") == "WriteNetwork2");

        ((string?)first.Attribute("After")).Should().Be("SetDataDir");
        ((string?)second.Attribute("After")).Should().Be("WriteNetwork1", "the proxy must be in the file before credentials are checked");
        foreach (var row in new[] { first, second })
        {
            ((string?)row.Attribute("Condition")).Should().Be("NOT Installed AND NOT WIX_UPGRADE_DETECTED");
        }
    }

    [Fact]
    public void The_password_carrying_action_hides_its_target_from_the_log()
    {
        var action = Package().Descendants(Wix + "CustomAction").Single(c => Id(c) == "WriteNetwork2");
        ((string?)action.Attribute("HideTarget")).Should().Be("yes");
        ((string?)action.Attribute("Impersonate")).Should().Be("no");
        Command("WriteNetwork1").Should().NotContain("PASSWORD");
    }

    [Theory]
    [InlineData("WriteNetwork1")]
    [InlineData("WriteNetwork2")]
    public void Every_property_in_the_network_actions_is_quoted(string action)
    {
        var command = Command(action);
        foreach (Match m in Regex.Matches(command, @"\[[A-Za-z_][A-Za-z0-9_.]*\]"))
        {
            command.Should().Contain($"\"{m.Value}\"");
        }
    }

    [Fact]
    public void With_every_property_set_the_network_actions_carry_each_setting()
    {
        var values = new Dictionary<string, string>
        {
            ["JENKINS_PROXY"] = "proxy.corp:3128",
            ["JENKINS_PROXY_BYPASS"] = "*.corp.local",
            ["JENKINS_USE_CONNECTION_PROXY"] = "1",
            ["JENKINS_TRUST_STORE"] = "Off",
            ["JENKINS_PROXY_USERNAME"] = @"CORP\svc",
            ["JENKINS_PROXY_PASSWORD"] = Sentinel,
            ["JENKINS_PASS_PROXY_CREDENTIALS"] = "1",
        };

        var first = Parse("WriteNetwork1", values)!;
        first.Merge.Should().BeTrue();
        first.Fields.Proxy.Should().Be("proxy.corp:3128");
        first.Fields.ProxyBypass.Should().Be("*.corp.local");
        first.Fields.UseConnectionProxy.Should().BeTrue();
        first.Fields.TrustStoreType.Should().Be("Off");

        var second = Parse("WriteNetwork2", values)!;
        second.Merge.Should().BeTrue();
        second.Fields.ProxyUsername.Should().Be(@"CORP\svc");
        second.ProxyPasswordArg.Should().Be(Sentinel);
        second.Fields.PassProxyCredentials.Should().BeTrue();
    }

    [Fact]
    public void Unset_network_properties_change_nothing()
    {
        var first = Parse("WriteNetwork1", new Dictionary<string, string>())!;
        first.Fields.Proxy.Should().BeNull();
        first.Fields.UseConnectionProxy.Should().BeNull("empty keeps the fresh-install default instead of writing false");
        first.Fields.TrustStoreType.Should().BeNull("empty keeps the release default");

        var second = Parse("WriteNetwork2", new Dictionary<string, string>())!;
        second.Fields.ProxyUsername.Should().BeNull();
        second.ProxyPasswordArg.Should().BeNull();
        second.Fields.PassProxyCredentials.Should().BeFalse("an unticked opt-in is off");
    }

    // ─── Network Options page ───────────────────────────────────────────

    [Theory]
    [InlineData(null, true)]
    [InlineData("", true)]
    [InlineData("1", true)]
    [InlineData("true", true)]
    [InlineData("0", false)]
    [InlineData("false", false)]
    [InlineData("FALSE", false)]
    [InlineData("No", false)]
    [InlineData("off", false)]
    public void The_agent_proxy_box_is_ticked_unless_the_incoming_property_says_off(string? incoming, bool ticked) =>
        Seed("JAS_AGENT_PROXY_BOX", "JENKINS_USE_CONNECTION_PROXY", incoming).Should().Be(ticked);

    [Theory]
    [InlineData(null, true)]
    [InlineData("", true)]
    [InlineData("Windows-ROOT", true)]
    [InlineData("PKCS12", true)]
    [InlineData("Off", false)]
    [InlineData("OFF", false)]
    public void The_trust_store_box_is_ticked_unless_the_incoming_type_is_Off(string? incoming, bool ticked) =>
        Seed("JAS_TRUST_STORE_BOX", "JENKINS_TRUST_STORE", incoming).Should().Be(ticked);

    private static bool Seed(string box, string property, string? incoming)
    {
        var seed = Package().Descendants(Wix + "SetProperty").Single(s => Id(s) == box);
        ((string?)seed.Attribute("Sequence")).Should().Be("ui");
        return Evaluate((string)seed.Attribute("Condition")!, new Dictionary<string, string?> { [property] = incoming });
    }

    [Theory]
    [InlineData(null, null, null, null, true)]
    [InlineData(null, "Windows-ROOT", null, null, true)]
    [InlineData("ca.pem", null, null, null, true)] // unset reads as Off next to a CA certificate
    [InlineData("ca.pem", "", null, null, true)]
    [InlineData("ca.pem", "default", null, null, true)] // the wizard's ticked box
    [InlineData("ca.pem", "Windows-ROOT", null, null, false)]
    [InlineData("ca.pem", "Windows-ROOT-Auto", null, null, false)]
    [InlineData("ca.pem", "Windows-ROOT-LOCALMACHINE", null, null, false)]
    [InlineData("ca.pem", "Off", null, null, true)]
    [InlineData("ca.pem", "OFF", null, null, true)]
    [InlineData("ca.pem", "PKCS12", null, null, true)] // a file type takes the CA beside it
    [InlineData("ca.pem", "jks", null, null, true)]
    [InlineData("ca.pem", "BCFKS", null, null, true)]
    [InlineData("ca.pem", "PKCS11", null, null, false)] // a token: a system store, refused by update-secret
    [InlineData("ca.pem", "Windows-MY", null, null, false)]
    [InlineData("ca.pem", "windows-root", null, null, false)]
    [InlineData("ca.pem", "Typo", null, null, true)] // not a type: update-secret refuses it
    [InlineData("ca.pem", "Windows-ROOT", "{GUID}", null, true)]
    [InlineData("ca.pem", "Windows-ROOT", null, "00:00:00", true)]
    public void A_ca_certificate_with_an_explicit_Windows_trust_store_is_refused_at_launch(
        string? caCertificate, string? trustStore, string? upgrade, string? installed, bool allowed)
    {
        // update-secret refuses a CA certificate with an explicit Windows type, which would fail WriteAdvanced8 and roll
        // the install back; an unset type reads as Off next to the CA. An upgrade does not run WriteAdvanced8.
        var props = new Dictionary<string, string?>
        {
            ["JENKINS_CA_CERTIFICATE"] = caCertificate, ["JENKINS_TRUST_STORE"] = trustStore,
            ["WIX_UPGRADE_DETECTED"] = upgrade, ["Installed"] = installed,
        };

        Evaluate(CaLaunchCondition(), props).Should().Be(allowed);
    }

    private static string CaLaunchCondition() =>
        Package().Descendants(Wix + "Launch").Select(l => (string)l.Attribute("Condition")!)
            .Single(c => c.Contains("NOT JENKINS_CA_CERTIFICATE", StringComparison.Ordinal));

    [Fact]
    public void The_launch_condition_refuses_a_ca_certificate_with_exactly_the_system_trust_stores()
    {
        // The condition names the system stores by prefix; a type added to TrustStoreSettings must still land on the
        // side update-secret puts it (CaCertificateTrustConflict).
        foreach (var type in TrustStoreSettings.AllTypes)
        {
            var store = new TrustStoreSettings { Type = type };
            Evaluate(CaLaunchCondition(), new Dictionary<string, string?>
            {
                ["JENKINS_CA_CERTIFICATE"] = "ca.pem", ["JENKINS_TRUST_STORE"] = type,
            }).Should().Be(ServiceSettingsValidator.CaCertificateTrustConflict("ca.pem", store) is null, type);
        }
    }

    [Theory]
    [InlineData("Off")]
    [InlineData("off")]
    public void The_value_the_launch_condition_accepts_is_one_the_wizard_and_update_secret_read_as_off(string off)
    {
        Evaluate(CaLaunchCondition(), new Dictionary<string, string?>
        {
            ["JENKINS_CA_CERTIFICATE"] = "ca.pem", ["JENKINS_TRUST_STORE"] = off,
        }).Should().BeTrue();
        Seed("JAS_TRUST_STORE_BOX", "JENKINS_TRUST_STORE", off).Should().BeFalse("the box starts unticked");
        var eight = Parse("WriteAdvanced8", new Dictionary<string, string>
        {
            ["JENKINS_CA_CERTIFICATE"] = "ca.pem", ["JENKINS_TRUST_STORE"] = off,
        });
        eight!.Failed.Should().BeFalse();
        new TrustStoreSettings { Type = eight.Fields.TrustStoreType! }.IsOff.Should().BeTrue();
    }

    [Theory]
    [InlineData(true, null, "default")]
    [InlineData(true, "Off", "default")]
    [InlineData(true, "Windows-MY", "Windows-MY")]
    [InlineData(true, "pkcs11", "pkcs11")]
    [InlineData(true, "PKCS12", "PKCS12")]
    [InlineData(true, "JKS", "JKS")]
    [InlineData(true, "Windows-ROOT-Auto", "Windows-ROOT-Auto")]
    [InlineData(false, null, "Off")]
    [InlineData(false, "Windows-ROOT", "Off")]
    public void Next_writes_the_trust_store_type_which_update_secret_reads_back(bool ticked, string? incoming,
        string expected)
    {
        var props = new Dictionary<string, string?>
        {
            ["JAS_TRUST_STORE_BOX"] = ticked ? "1" : null,
            ["JENKINS_TRUST_STORE"] = incoming,
        };

        RunNext(props);

        props["JENKINS_TRUST_STORE"].Should().Be(expected);
        var parsed = Parse("WriteNetwork1", new Dictionary<string, string> { ["JENKINS_TRUST_STORE"] = expected });
        parsed!.Failed.Should().BeFalse();
        parsed.Fields.TrustStoreType.Should().Be(expected == "default" ? "" : expected,
            "default clears the key, so the release default applies");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Next_writes_1_or_0_which_update_secret_reads_back(bool ticked)
    {
        var props = new Dictionary<string, string?>
        {
            ["JAS_AGENT_PROXY_BOX"] = ticked ? "1" : null,
            ["JENKINS_PROXY"] = "proxy:3128",
            ["JENKINS_PROXY_USERNAME"] = "svc",
        };

        RunNext(props);

        UpdateSecretOptions.ParseOptionalBool(props["JENKINS_USE_CONNECTION_PROXY"]).Should().Be(ticked);
        props["JENKINS_PROXY_USERNAME"].Should().Be("svc", "credentials stay with an explicit proxy");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("direct")]
    [InlineData("System")]
    public void Next_clears_credentials_typed_before_the_proxy_was_cleared(string? proxy)
    {
        var props = new Dictionary<string, string?>
        {
            ["JENKINS_PROXY"] = proxy, ["JENKINS_PROXY_USERNAME"] = "svc", ["JENKINS_PROXY_PASSWORD"] = Sentinel,
            ["JENKINS_PASS_PROXY_CREDENTIALS"] = "1",
        };

        RunNext(props);

        props["JENKINS_PROXY_USERNAME"].Should().BeEmpty("update-secret would refuse them and fail the install");
        props["JENKINS_PROXY_PASSWORD"].Should().BeEmpty();
        UpdateSecretOptions.ParseBool(props["JENKINS_PASS_PROXY_CREDENTIALS"]).Should().BeFalse(
            "the opt-in ends with the credentials, or it re-arms for a later explicit proxy");
    }

    [Fact]
    public void Next_keeps_the_opt_in_with_an_explicit_proxy()
    {
        var props = new Dictionary<string, string?>
        {
            ["JENKINS_PROXY"] = "proxy:3128", ["JENKINS_PROXY_USERNAME"] = "svc", ["JENKINS_PASS_PROXY_CREDENTIALS"] = "1",
        };

        RunNext(props);

        props["JENKINS_PASS_PROXY_CREDENTIALS"].Should().Be("1");
    }

    [Theory]
    [InlineData("JENKINS_PROXY_USERNAME")]
    [InlineData("JENKINS_PROXY_PASSWORD")]
    public void Credentials_the_command_line_would_mangle_are_refused_up_front(string property)
    {
        // A '"' ends the quoted argument and a trailing '\' escapes the closing quote, so either would store
        // a different value than the one typed.
        Package().Descendants(Wix + "Launch").Select(l => (string)l.Attribute("Condition")!)
            .Should().Contain(c => c.Contains($"{property} >< JAS_DOUBLE_QUOTE", StringComparison.Ordinal)
                                   && c.Contains($"{property} >> \"\\\"", StringComparison.Ordinal));
    }

    [Fact]
    public void The_page_sits_between_Advanced_Options_and_the_Agent_Folders_page()
    {
        string?[] NextTargets(string dialog) => Dialogs().Descendants(Wix + "Dialog").Single(d => Id(d) == dialog)
            .Elements(Wix + "Control").Single(c => Id(c) == "Next").Elements(Wix + "Publish")
            .Where(p => (string?)p.Attribute("Event") == "NewDialog").Select(p => (string?)p.Attribute("Value")).ToArray();

        NextTargets("AdvancedOptionsDlg").Should().Equal("NetworkOptionsDlg");
        NextTargets("NetworkOptionsDlg").Should().Equal("AgentFoldersDlg");
    }

    [Fact]
    public void The_password_field_is_masked_and_the_opt_in_is_a_plain_checkbox()
    {
        var controls = Dialogs().Descendants(Wix + "Dialog").Single(d => Id(d) == "NetworkOptionsDlg").Elements(Wix + "Control").ToList();

        var password = controls.Single(c => (string?)c.Attribute("Property") == "JENKINS_PROXY_PASSWORD");
        ((string?)password.Attribute("Password")).Should().Be("yes");

        var optIn = controls.Single(c => (string?)c.Attribute("Property") == "JENKINS_PASS_PROXY_CREDENTIALS");
        ((string?)optIn.Attribute("Type")).Should().Be("CheckBox");
        ((string?)optIn.Attribute("CheckBoxValue")).Should().Be("1");
    }

    // ─── Bundle ─────────────────────────────────────────────────────────

    [Fact]
    public void The_bundle_forwards_the_settings_and_hides_the_password()
    {
        var bundle = RepoFiles.Installer(Path.Combine("..", "JenkinsAsService.Bundle", "Bundle.wxs"));
        string[] List(string name) => bundle.DescendantNodes().OfType<XProcessingInstruction>()
            .Single(pi => pi.Target == "define" && pi.Data.TrimStart().StartsWith(name, StringComparison.Ordinal))
            .Data.Split('=', 2)[1].Split(';').Select(s => s.Trim()).ToArray();

        List("JasForwardedSettings").Should().Contain(
        [
            "JENKINS_PROXY", "JENKINS_PROXY_BYPASS", "JENKINS_PROXY_USERNAME", "JENKINS_TRUST_STORE",
            "JENKINS_USE_CONNECTION_PROXY", "JENKINS_PASS_PROXY_CREDENTIALS",
        ]).And.NotContain("JENKINS_PROXY_PASSWORD");
        List("JasForwardedSecrets").Should().Contain("JENKINS_PROXY_PASSWORD");
    }

    // ─── Helpers ────────────────────────────────────────────────────────

    // Applies the Network Options Next publishes in order, as the dialog would on the click.
    private static void RunNext(Dictionary<string, string?> props)
    {
        var publishes = Dialogs().Descendants(Wix + "Dialog").Single(d => Id(d) == "NetworkOptionsDlg")
            .Elements(Wix + "Control").Single(c => Id(c) == "Next").Elements(Wix + "Publish")
            .Where(p => p.Attribute("Property") is not null)
            .OrderBy(p => (int)p.Attribute("Order")!);

        foreach (var publish in publishes)
        {
            var condition = (string?)publish.Attribute("Condition");
            if (condition is null || Evaluate(condition, props))
            {
                var value = (string)publish.Attribute("Value")!;
                props[(string)publish.Attribute("Property")!] = value == "{}" ? "" : value;
            }
        }
    }

    // The network rows' properties may be unset (null), which the shared evaluator reads as empty, as msiexec does.
    private static bool Evaluate(string condition, IReadOnlyDictionary<string, string?> props) =>
        MsiCondition.Evaluate(condition, name => props.GetValueOrDefault(name));
}
