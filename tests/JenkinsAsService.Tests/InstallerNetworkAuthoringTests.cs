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

    private static XDocument Package() => InstallerVerificationAuthoringTests.Load("Package.wxs");
    private static XDocument Dialogs() => InstallerVerificationAuthoringTests.Load("ConfigDialog.wxs");
    private static string? Id(XElement e) => (string?)e.Attribute("Id");

    private static string Command(string action) =>
        (string)Package().Descendants(Wix + "CustomAction").Single(c => Id(c) == action).Attribute("ExeCommand")!;

    private static UpdateSecretCommand.ParseState? Parse(string action, IReadOnlyDictionary<string, string> values) =>
        UpdateSecretCommand.ParseArgs(InstallerVerificationAuthoringTests.Split(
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
    [InlineData("JENKINS_WINDOWS_TRUST_STORE")]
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
            ["JENKINS_WINDOWS_TRUST_STORE"] = "0",
            ["JENKINS_PROXY_USERNAME"] = @"CORP\svc",
            ["JENKINS_PROXY_PASSWORD"] = Sentinel,
            ["JENKINS_PASS_PROXY_CREDENTIALS"] = "1",
        };

        var first = Parse("WriteNetwork1", values)!;
        first.Merge.Should().BeTrue();
        first.Proxy.Should().Be("proxy.corp:3128");
        first.ProxyBypass.Should().Be("*.corp.local");
        first.UseConnectionProxy.Should().BeTrue();
        first.UseWindowsTrustStore.Should().BeFalse();

        var second = Parse("WriteNetwork2", values)!;
        second.Merge.Should().BeTrue();
        second.ProxyUsername.Should().Be(@"CORP\svc");
        second.ProxyPasswordArg.Should().Be(Sentinel);
        second.PassProxyCredentials.Should().BeTrue();
    }

    [Fact]
    public void Unset_network_properties_change_nothing()
    {
        var first = Parse("WriteNetwork1", new Dictionary<string, string>())!;
        first.Proxy.Should().BeNull();
        first.UseConnectionProxy.Should().BeNull("empty keeps the fresh-install default instead of writing false");
        first.UseWindowsTrustStore.Should().BeNull();

        var second = Parse("WriteNetwork2", new Dictionary<string, string>())!;
        second.ProxyUsername.Should().BeNull();
        second.ProxyPasswordArg.Should().BeNull();
        second.PassProxyCredentials.Should().BeFalse("an unticked opt-in is off");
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
    public void The_boxes_are_ticked_unless_the_incoming_property_says_off(string? incoming, bool ticked)
    {
        foreach (var (box, property) in new[]
                 {
                     ("JAS_TRUST_STORE_BOX", "JENKINS_WINDOWS_TRUST_STORE"),
                     ("JAS_AGENT_PROXY_BOX", "JENKINS_USE_CONNECTION_PROXY"),
                 })
        {
            var seed = Package().Descendants(Wix + "SetProperty").Single(s => Id(s) == box);
            ((string?)seed.Attribute("Sequence")).Should().Be("ui");
            var props = new Dictionary<string, string?> { [property] = incoming };

            MsiCondition.Evaluate((string)seed.Attribute("Condition")!, props).Should().Be(ticked, $"{property}='{incoming}'");
        }
    }

    [Theory]
    [InlineData(null, null, null, null, true)]
    [InlineData("ca.pem", null, null, null, false)]
    [InlineData("ca.pem", "", null, null, false)]
    [InlineData("ca.pem", "1", null, null, false)]
    [InlineData("ca.pem", "0", null, null, true)]
    [InlineData("ca.pem", "False", null, null, true)]
    [InlineData("ca.pem", "no", null, null, true)]
    [InlineData("ca.pem", "OFF", null, null, true)]
    [InlineData("ca.pem", null, "{GUID}", null, true)]
    [InlineData("ca.pem", null, null, "00:00:00", true)]
    public void A_ca_certificate_with_the_trust_store_left_on_is_refused_at_launch(
        string? caCertificate, string? trustStore, string? upgrade, string? installed, bool allowed)
    {
        // A fresh install writes the trust store on and update-secret refuses the pair, which failed WriteAdvanced8
        // and rolled the install back; an upgrade does not run WriteAdvanced8, so it is not refused there.
        var condition = Package().Descendants(Wix + "Launch").Select(l => (string)l.Attribute("Condition")!)
            .Single(c => c.Contains("NOT JENKINS_CA_CERTIFICATE", StringComparison.Ordinal));
        var props = new Dictionary<string, string?>
        {
            ["JENKINS_CA_CERTIFICATE"] = caCertificate, ["JENKINS_WINDOWS_TRUST_STORE"] = trustStore,
            ["WIX_UPGRADE_DETECTED"] = upgrade, ["Installed"] = installed,
        };

        MsiCondition.Evaluate(condition, props).Should().Be(allowed);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("false")]
    [InlineData("no")]
    [InlineData("off")]
    public void Every_value_the_launch_condition_accepts_is_one_the_wizard_and_update_secret_read_as_off(string off)
    {
        var condition = Package().Descendants(Wix + "Launch").Select(l => (string)l.Attribute("Condition")!)
            .Single(c => c.Contains("NOT JENKINS_CA_CERTIFICATE", StringComparison.Ordinal));
        condition.Should().Contain($"JENKINS_WINDOWS_TRUST_STORE ~= \"{off}\"");

        var seed = Package().Descendants(Wix + "SetProperty").Single(s => Id(s) == "JAS_TRUST_STORE_BOX");
        MsiCondition.Evaluate((string)seed.Attribute("Condition")!,
            new Dictionary<string, string?> { ["JENKINS_WINDOWS_TRUST_STORE"] = off }).Should().BeFalse("the box starts unticked");
        var eight = Parse("WriteAdvanced8", new Dictionary<string, string>
        {
            ["JENKINS_CA_CERTIFICATE"] = "ca.pem", ["JENKINS_WINDOWS_TRUST_STORE"] = off,
        });
        eight!.Failed.Should().BeFalse();
        eight.UseWindowsTrustStore.Should().BeFalse();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Next_writes_1_or_0_which_update_secret_reads_back(bool ticked)
    {
        var props = new Dictionary<string, string?>
        {
            ["JAS_TRUST_STORE_BOX"] = ticked ? "1" : null,
            ["JAS_AGENT_PROXY_BOX"] = ticked ? "1" : null,
            ["JENKINS_PROXY"] = "proxy:3128",
            ["JENKINS_PROXY_USERNAME"] = "svc",
        };

        RunNext(props);

        UpdateSecretCommand.ParseOptionalBool(props["JENKINS_WINDOWS_TRUST_STORE"]).Should().Be(ticked);
        UpdateSecretCommand.ParseOptionalBool(props["JENKINS_USE_CONNECTION_PROXY"]).Should().Be(ticked);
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
        UpdateSecretCommand.ParseBool(props["JENKINS_PASS_PROXY_CREDENTIALS"]).Should().BeFalse(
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
        var bundle = InstallerVerificationAuthoringTests.Load(Path.Combine("..", "JenkinsAsService.Bundle", "Bundle.wxs"));
        string[] List(string name) => bundle.DescendantNodes().OfType<XProcessingInstruction>()
            .Single(pi => pi.Target == "define" && pi.Data.TrimStart().StartsWith(name, StringComparison.Ordinal))
            .Data.Split('=', 2)[1].Split(';').Select(s => s.Trim()).ToArray();

        List("JasForwardedSettings").Should().Contain(
        [
            "JENKINS_PROXY", "JENKINS_PROXY_BYPASS", "JENKINS_PROXY_USERNAME", "JENKINS_WINDOWS_TRUST_STORE",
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
            if (condition is null || MsiCondition.Evaluate(condition, props))
            {
                var value = (string)publish.Attribute("Value")!;
                props[(string)publish.Attribute("Property")!] = value == "{}" ? "" : value;
            }
        }
    }

    /// <summary>
    /// The subset of MSI condition syntax these rows use: NOT / AND / OR, parentheses, a bare property (true when
    /// non-empty), and <c>=</c> / <c>~=</c> (case-insensitive) against a quoted string.
    /// </summary>
    private sealed class MsiCondition
    {
        private readonly List<string> _tokens;
        private readonly IReadOnlyDictionary<string, string?> _props;
        private int _pos;

        private MsiCondition(string text, IReadOnlyDictionary<string, string?> props)
        {
            _tokens = [.. Regex.Matches(text, "~=|=|\\(|\\)|\"[^\"]*\"|[A-Za-z_%][A-Za-z0-9_.]*").Select(m => m.Value)];
            _props = props;
        }

        internal static bool Evaluate(string text, IReadOnlyDictionary<string, string?> props)
        {
            var parser = new MsiCondition(text, props);
            var result = parser.Or();
            parser._pos.Should().Be(parser._tokens.Count, $"the whole condition '{text}' must be understood");
            return result;
        }

        private string? Peek => _pos < _tokens.Count ? _tokens[_pos] : null;

        private bool Or()
        {
            var value = And();
            while (Peek == "OR") { _pos++; value = And() | value; }
            return value;
        }

        private bool And()
        {
            var value = Unary();
            while (Peek == "AND") { _pos++; value = Unary() & value; }
            return value;
        }

        private bool Unary()
        {
            if (Peek == "NOT") { _pos++; return !Unary(); }
            if (Peek == "(") { _pos++; var inner = Or(); _pos++; return inner; }

            var name = _tokens[_pos++];
            var actual = _props.GetValueOrDefault(name) ?? "";
            if (Peek is "=" or "~=")
            {
                var comparison = _tokens[_pos++] == "~=" ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                var literal = _tokens[_pos++].Trim('"');
                return actual.Equals(literal, comparison);
            }

            return actual.Length > 0;
        }
    }
}
