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
    [InlineData("JENKINS_TRUST_STORE_PATH")]
    [InlineData("JENKINS_USE_CONNECTION_PROXY")]
    public void Network_properties_are_secure_with_no_default_and_no_empty_value_restore(string name)
    {
        var package = Package();
        var property = package.Descendants(Wix + "Property").Single(p => Id(p) == name);
        ((string?)property.Attribute("Secure")).Should().Be("yes", "the wizard sets them in the UI sequence");
        property.Attribute("Value").Should().BeNull("empty means 'not specified'");
        package.Descendants(Wix + "SetProperty").Should().NotContain(s => Id(s) == name);
    }

    [Fact]
    public void Pass_proxy_credentials_starts_as_default() =>
        WizardChoices.ShouldStartAsDefault(Package(), "JENKINS_PASS_PROXY_CREDENTIALS");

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
    [InlineData(null, "Default")]
    [InlineData("", "Default")]
    [InlineData("default", "Default")]
    [InlineData("1", "On")]
    [InlineData("true", "On")]
    [InlineData("YES", "On")]
    [InlineData("0", "Off")]
    [InlineData("false", "Off")]
    [InlineData("FALSE", "Off")]
    [InlineData("No", "Off")]
    [InlineData("off", "Off")]
    public void The_on_off_lists_start_from_the_incoming_property(string? incoming, string choice)
    {
        WizardChoices.Seed("JAS_AGENT_PROXY_CHOICE", new Dictionary<string, string?> { ["JENKINS_USE_CONNECTION_PROXY"] = incoming })
            .Should().Be(choice);
        WizardChoices.Seed("JAS_PASS_PROXY_CREDENTIALS_CHOICE", new Dictionary<string, string?> { ["JENKINS_PASS_PROXY_CREDENTIALS"] = incoming })
            .Should().Be(choice);
    }

    // Default, every KeyStore type update-secret accepts, and Off, in that order.
    private static readonly string[] TrustStoreList = ["Default", .. TrustStoreSettings.AllTypes, "Off"];

    public static TheoryData<string> TrustStoreTypes() => [.. TrustStoreSettings.AllTypes];

    public static TheoryData<string> TrustStoreChoices() => [.. TrustStoreList];

    [Theory]
    [InlineData(null, "Default")]
    [InlineData("", "Default")]
    [InlineData("default", "Default")]
    [InlineData("DEFAULT", "Default")]
    [InlineData("Typo", "Default")] // not a type: the page shows Default, and Next writes it
    [InlineData("Off", "Off")]
    [InlineData("OFF", "Off")]
    [InlineData("windows-root-auto", "Windows-ROOT-Auto")]
    [InlineData("windows-root", "Windows-ROOT")]
    [InlineData("pkcs12", "PKCS12")]
    [InlineData("caseexactjks", "CaseExactJKS")]
    [InlineData("jks", "JKS")]
    public void The_trust_store_list_starts_from_the_incoming_type(string? incoming, string choice) =>
        TrustStoreSeed(incoming).Should().Be(choice);

    [Theory]
    [MemberData(nameof(TrustStoreTypes))]
    public void Every_type_selects_its_own_entry_in_any_case(string type)
    {
        TrustStoreSeed(type).Should().Be(type);
        TrustStoreSeed(type.ToUpperInvariant()).Should().Be(type, "update-secret reads any case");
        TrustStoreSeed(type.ToLowerInvariant()).Should().Be(type);
    }

    private static string? TrustStoreSeed(string? incoming) =>
        WizardChoices.Seed("JAS_TRUST_STORE_CHOICE", new Dictionary<string, string?> { ["JENKINS_TRUST_STORE"] = incoming });

    [Fact]
    public void The_trust_store_list_offers_Default_every_type_and_Off()
    {
        var control = NetworkControls().Single(c => Id(c) == "TrustStoreChoice");
        ((string?)control.Attribute("Type")).Should().Be("ComboBox");
        ((string?)control.Attribute("ComboList")).Should().Be("yes", "a list, so nothing but its values can be chosen");
        ((string?)control.Attribute("Property")).Should().Be("JAS_TRUST_STORE_CHOICE");
        var list = control.Elements(Wix + "ComboBox").Single();
        ((string?)list.Attribute("Property")).Should().Be("JAS_TRUST_STORE_CHOICE");
        list.Elements(Wix + "ListItem").Select(i => (string?)i.Attribute("Value")).Should().Equal(TrustStoreList);
        ((int)control.Attribute("Width")!).Should().BeGreaterThanOrEqualTo(150, "the longest type name must fit");
    }

    [Theory]
    [InlineData("AgentProxyChoice", "JAS_AGENT_PROXY_CHOICE")]
    [InlineData("PassCredentialsChoice", "JAS_PASS_PROXY_CREDENTIALS_CHOICE")]
    public void Each_switch_is_a_Default_On_Off_list(string control, string choice) =>
        WizardChoices.ShouldBeDefaultOnOffList(NetworkControls().Single(c => Id(c) == control), choice);

    [Theory]
    [MemberData(nameof(TrustStoreChoices))]
    public void The_trust_store_file_is_editable_for_a_file_type_only(string choice)
    {
        var file = TrustStoreSettings.FileTypes.Contains(choice);
        var props = new Dictionary<string, string?> { ["JAS_TRUST_STORE_CHOICE"] = choice };
        foreach (var id in new[] { "TrustStorePathLabel", "TrustStorePathEdit" })
        {
            var control = NetworkControls().Single(c => Id(c) == id);
            Evaluate((string)control.Attribute("EnableCondition")!, props).Should().Be(file, $"{id} {choice}");
            Evaluate((string)control.Attribute("DisableCondition")!, props).Should().Be(!file, $"{id} {choice}");
        }

        ((string?)NetworkControls().Single(c => Id(c) == "TrustStorePathEdit").Attribute("Property"))
            .Should().Be("JENKINS_TRUST_STORE_PATH");
    }

    [Theory]
    [InlineData(null, null, null, null, true)]
    [InlineData(null, "Windows-ROOT", null, null, true)]
    [InlineData("ca.pem", null, null, null, true)] // unset reads as Off next to a CA certificate
    [InlineData("ca.pem", "", null, null, true)]
    [InlineData("ca.pem", "default", null, null, true)] // the wizard's Default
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
        TrustStoreSeed(off).Should().Be("Off", "the list starts at Off");
        var eight = Parse("WriteAdvanced8", new Dictionary<string, string>
        {
            ["JENKINS_CA_CERTIFICATE"] = "ca.pem", ["JENKINS_TRUST_STORE"] = off,
        });
        eight!.Failed.Should().BeFalse();
        new TrustStoreSettings { Type = eight.Fields.TrustStoreType! }.IsOff.Should().BeTrue();
    }

    [Theory]
    [MemberData(nameof(TrustStoreChoices))]
    public void Next_writes_the_chosen_trust_store_which_update_secret_reads_back(string choice)
    {
        var file = TrustStoreSettings.FileTypes.Contains(choice);
        var props = new Dictionary<string, string?>
        {
            ["JAS_TRUST_STORE_CHOICE"] = choice,
            ["JENKINS_TRUST_STORE"] = "Windows-MY", // an incoming type the operator changed on the page
            ["JENKINS_TRUST_STORE_PATH"] = @"ca\truststore.p12",
        };

        RunNext(props).Should().Be("AgentFoldersDlg");

        var expected = choice == "Default" ? "default" : choice;
        props["JENKINS_TRUST_STORE"].Should().Be(expected);
        props["JENKINS_TRUST_STORE_PATH"].Should().Be(file ? @"ca\truststore.p12" : "",
            "update-secret refuses a path beside a type that reads none");

        var values = props.Where(kv => kv.Value is not null).ToDictionary(kv => kv.Key, kv => kv.Value!);
        var eight = Parse("WriteAdvanced8", values);
        eight.Should().NotBeNull();
        eight!.Fields.TrustStoreType.Should().Be(expected == "default" ? "" : expected,
            "default clears the key, so the release default applies");
        eight.Fields.TrustStorePath.Should().Be(file ? @"ca\truststore.p12" : null);
        ServiceSettingsValidator.TrustStoreProblem(new TrustStoreSettings
        {
            Type = eight.Fields.TrustStoreType, Path = eight.Fields.TrustStorePath ?? "",
        }).Should().BeNull("update-secret writes what the page chose");
        Parse("WriteNetwork1", values)!.Fields.TrustStoreType.Should().Be(eight.Fields.TrustStoreType);
    }

    [Fact]
    public void An_unset_choice_writes_default()
    {
        var props = new Dictionary<string, string?> { ["JENKINS_TRUST_STORE"] = "Windows-MY" };
        RunNext(props);
        props["JENKINS_TRUST_STORE"].Should().Be("default", "never drawn: the Property row says Default");
    }

    [Theory]
    [InlineData("PKCS12", null)]
    [InlineData("JKS", "")]
    [InlineData("BCFKS", null)]
    public void Next_refuses_a_file_type_without_a_file(string choice, string? path)
    {
        var props = new Dictionary<string, string?>
        {
            ["JAS_TRUST_STORE_CHOICE"] = choice, ["JENKINS_TRUST_STORE_PATH"] = path,
        };

        RunNext(props).Should().Be("TrustStorePathRequiredDlg", "update-secret would refuse it and fail the install");
        RunNext(props).Should().Be("TrustStorePathRequiredDlg", "a second click must decide the same");

        props["JENKINS_TRUST_STORE_PATH"] = "ca.p12";
        RunNext(props).Should().Be("AgentFoldersDlg");
    }

    [Fact]
    public void WriteAdvanced8_carries_the_type_with_its_file()
    {
        // update-secret refuses a file type without its file and a file beside another type: one write, or the
        // first of two would fail the install.
        var command = Command("WriteAdvanced8");
        command.Should().Contain("\"[JENKINS_TRUST_STORE]\"").And.Contain("\"[JENKINS_TRUST_STORE_PATH]\"");
        command.Length.Should().BeLessThanOrEqualTo(255, "CustomAction.Target holds 255 characters (ICE03)");
    }

    [Fact]
    public void The_page_conditions_fit_their_columns()
    {
        // ControlEvent.Condition and ControlCondition.Condition hold 255 characters (ICE03).
        foreach (var element in Dialogs().Descendants(Wix + "Dialog").Single(d => Id(d) == "NetworkOptionsDlg").Descendants())
        {
            foreach (var name in new[] { "Condition", "EnableCondition", "DisableCondition" })
            {
                (((string?)element.Attribute(name))?.Length ?? 0).Should().BeLessThanOrEqualTo(255, $"{Id(element)} {name}");
            }
        }
    }

    [Theory]
    [InlineData("Default", "default", null, true)]
    [InlineData(null, "default", null, true)] // never drawn: the Property row says Default
    [InlineData("On", "1", true, false)]
    [InlineData("Off", "0", false, false)]
    public void Next_writes_default_1_or_0_which_update_secret_reads_back(string? choice, string written, bool? value,
        bool defaulted)
    {
        var props = new Dictionary<string, string?>
        {
            ["JAS_AGENT_PROXY_CHOICE"] = choice,
            ["JAS_PASS_PROXY_CREDENTIALS_CHOICE"] = choice,
            ["JENKINS_PROXY"] = "proxy:3128",
            ["JENKINS_PROXY_USERNAME"] = "svc",
        };

        RunNext(props);

        props["JENKINS_USE_CONNECTION_PROXY"].Should().Be(written);
        props["JENKINS_PASS_PROXY_CREDENTIALS"].Should().Be(written);
        props["JENKINS_PROXY_USERNAME"].Should().Be("svc", "credentials stay with an explicit proxy");

        var values = props.Where(kv => kv.Value is not null).ToDictionary(kv => kv.Key, kv => kv.Value!);
        var first = Parse("WriteNetwork1", values)!;
        var second = Parse("WriteNetwork2", values)!;
        first.Failed.Should().BeFalse();
        second.Failed.Should().BeFalse();
        first.Fields.UseConnectionProxy.Should().Be(value);
        second.Fields.PassProxyCredentials.Should().Be(value);
        first.Fields.Defaulted.Contains(nameof(ConfigMergeFields.UseConnectionProxy)).Should().Be(defaulted);
        second.Fields.Defaulted.Contains(nameof(ConfigMergeFields.PassProxyCredentials)).Should().Be(defaulted);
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
            ["JAS_PASS_PROXY_CREDENTIALS_CHOICE"] = "On",
        };

        RunNext(props);

        props["JENKINS_PROXY_USERNAME"].Should().BeEmpty("update-secret would refuse them and fail the install");
        props["JENKINS_PROXY_PASSWORD"].Should().BeEmpty();
        props["JENKINS_PASS_PROXY_CREDENTIALS"].Should().Be("default",
            "the opt-in ends with the credentials, or it re-arms for a later explicit proxy; its default is off");
    }

    [Fact]
    public void Next_keeps_the_opt_in_with_an_explicit_proxy()
    {
        var props = new Dictionary<string, string?>
        {
            ["JENKINS_PROXY"] = "proxy:3128", ["JENKINS_PROXY_USERNAME"] = "svc", ["JAS_PASS_PROXY_CREDENTIALS_CHOICE"] = "On",
        };

        RunNext(props);

        props["JENKINS_PASS_PROXY_CREDENTIALS"].Should().Be("1");
    }

    [Theory]
    [InlineData("JENKINS_PROXY_USERNAME")]
    [InlineData("JENKINS_PROXY_PASSWORD")]
    [InlineData("JENKINS_TRUST_STORE_PATH")]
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
    public void The_password_field_is_masked()
    {
        var password = NetworkControls().Single(c => (string?)c.Attribute("Property") == "JENKINS_PROXY_PASSWORD");
        ((string?)password.Attribute("Password")).Should().Be("yes");
    }

    private static List<XElement> NetworkControls() =>
        Dialogs().Descendants(Wix + "Dialog").Single(d => Id(d) == "NetworkOptionsDlg").Elements(Wix + "Control").ToList();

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
            "JENKINS_PROXY", "JENKINS_PROXY_BYPASS", "JENKINS_PROXY_USERNAME", "JENKINS_TRUST_STORE", "JENKINS_TRUST_STORE_PATH",
            "JENKINS_USE_CONNECTION_PROXY", "JENKINS_PASS_PROXY_CREDENTIALS",
        ]).And.NotContain("JENKINS_PROXY_PASSWORD");
        List("JasForwardedSecrets").Should().Contain("JENKINS_PROXY_PASSWORD");
    }

    // ─── Helpers ────────────────────────────────────────────────────────

    [Theory]
    [InlineData("Windows-ROOT-Auto", "ca.pem", "CaTrustStoreConflictDlg")]
    [InlineData("Windows-MY", "ca.pem", "CaTrustStoreConflictDlg")]
    [InlineData("PKCS11", "ca.pem", "CaTrustStoreConflictDlg")] // a token: a system store
    [InlineData("PKCS12", "ca.pem", "AgentFoldersDlg")] // a file type takes the CA
    [InlineData("Default", "ca.pem", "AgentFoldersDlg")] // unset beside a CA is Off, with a warning
    [InlineData("Off", "ca.pem", "AgentFoldersDlg")]
    [InlineData("Windows-ROOT-Auto", null, "AgentFoldersDlg")]
    public void Next_refuses_a_system_trust_store_beside_a_ca_certificate(string choice, string? ca, string dialog)
    {
        var props = new Dictionary<string, string?>
        {
            ["JAS_TRUST_STORE_CHOICE"] = choice, ["JENKINS_CA_CERTIFICATE"] = ca, ["JENKINS_TRUST_STORE_PATH"] = "ca.p12",
        };

        RunNext(props).Should().Be(dialog);
        RunNext(props).Should().Be(dialog, "a second click must decide the same");
    }

    [Theory]
    [MemberData(nameof(TrustStoreTypes))]
    public void Next_refuses_a_ca_certificate_exactly_where_update_secret_does(string type)
    {
        // The publish names the system stores by prefix; a type added to TrustStoreSettings must still land on the
        // side update-secret puts it (CaCertificateTrustConflict).
        var props = new Dictionary<string, string?>
        {
            ["JAS_TRUST_STORE_CHOICE"] = type, ["JENKINS_CA_CERTIFICATE"] = "ca.pem", ["JENKINS_TRUST_STORE_PATH"] = "ca.p12",
        };

        var refused = ServiceSettingsValidator.CaCertificateTrustConflict("ca.pem", new TrustStoreSettings { Type = type }) is not null;
        RunNext(props).Should().Be(refused ? "CaTrustStoreConflictDlg" : "AgentFoldersDlg");
    }

    [Theory]
    [InlineData("Off", "Off")]
    [InlineData("Default", "default")]
    [InlineData("JKS", "JKS")]
    public void Choosing_Off_Default_or_a_file_type_after_the_refusal_lets_the_ca_certificate_through(string choice,
        string written)
    {
        var props = new Dictionary<string, string?>
        {
            ["JAS_TRUST_STORE_CHOICE"] = "Windows-ROOT-Auto", ["JENKINS_CA_CERTIFICATE"] = "ca.pem",
            ["JENKINS_TRUST_STORE_PATH"] = "ca.jks",
        };
        RunNext(props).Should().Be("CaTrustStoreConflictDlg");

        props["JENKINS_TRUST_STORE_PATH"] = "ca.jks"; // the field keeps what was typed; Next cleared the property
        props["JAS_TRUST_STORE_CHOICE"] = choice;
        RunNext(props).Should().Be("AgentFoldersDlg");
        props["JENKINS_TRUST_STORE"].Should().Be(written);
    }

    // Applies the Network Options Next publishes in order, as the dialog would on the click, and returns the dialog
    // the click opens (SpawnDialog or NewDialog).
    private static string? RunNext(Dictionary<string, string?> props)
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
                // The argument is formatted text: {} sets the property empty, [NAME] is another property's value.
                var value = (string)publish.Attribute("Value")!;
                props[(string)publish.Attribute("Property")!] = value == "{}"
                    ? ""
                    : InstallerVerificationAuthoringTests.Format(value, name => props.GetValueOrDefault(name) ?? "");
            }
        }

        return Dialogs().Descendants(Wix + "Dialog").Single(d => Id(d) == "NetworkOptionsDlg")
            .Elements(Wix + "Control").Single(c => Id(c) == "Next").Elements(Wix + "Publish")
            .Where(p => (string?)p.Attribute("Event") is "SpawnDialog" or "NewDialog")
            .OrderBy(p => (int)p.Attribute("Order")!)
            .Where(p => (string?)p.Attribute("Condition") is not { } c || Evaluate(c, props))
            .Select(p => (string?)p.Attribute("Value")).FirstOrDefault();
    }

    // The network rows' properties may be unset (null), which the shared evaluator reads as empty, as msiexec does.
    private static bool Evaluate(string condition, IReadOnlyDictionary<string, string?> props) =>
        MsiCondition.Evaluate(condition, name => props.GetValueOrDefault(name));
}
