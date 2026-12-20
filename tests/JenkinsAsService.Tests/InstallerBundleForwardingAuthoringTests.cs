// Copyright (c) 2024 All rights reserved
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// The bundle (.exe) forwards every installer setting, and each forwarded setting survives arriving EMPTY,
/// which is how the bundle passes one the operator did not set. Until 2026-12 the Security / Advanced Options
/// properties (JENKINS_EDEP among them) were not forwarded at all, so the .exe dropped them silently; forwarding
/// them as they were would have switched JENKINS_VIA_FILE and JENKINS_SANITIZE_ENV off, because both were
/// checkbox properties with a default of 1 and an empty checkbox property is "unchecked".
/// </summary>
public class InstallerBundleForwardingAuthoringTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";
    private static readonly string[] InstallerFiles =
        ["Package.wxs", "ConfigDialog.wxs", "Folders.wxs", "InstallLocation.wxs", "Service.wxs"];

    // Secure but deliberately not forwarded: the AppSearch results InstallLocation.wxs recovers from (internal),
    // and FORCE_UPGRADE, which the bundle sets itself as its architecture policy.
    private static bool NotAnOperatorSetting(string name) =>
        name.StartsWith("JAS_", StringComparison.Ordinal) || name == "FORCE_UPGRADE";

    private static XDocument Package() => RepoFiles.Installer("Package.wxs");
    private static XDocument Dialogs() => RepoFiles.Installer("ConfigDialog.wxs");
    private static string? Id(XElement e) => (string?)e.Attribute("Id");

    private static string[] Forwarded(string define) =>
        RepoFiles.Installer(Path.Combine("..", "JenkinsAsService.Bundle", "Bundle.wxs"))
            .DescendantNodes().OfType<XProcessingInstruction>()
            .Single(pi => pi.Target == "define" && pi.Data.TrimStart().StartsWith(define, StringComparison.Ordinal))
            .Data.Split('=', 2)[1].Split(';').Select(s => s.Trim()).ToArray();

    private static IEnumerable<XElement> All(string element) =>
        InstallerFiles.SelectMany(f => RepoFiles.Installer(f).Descendants(Wix + element));

    [Fact]
    public void Every_secure_property_is_forwarded_by_the_bundle()
    {
        var forwarded = Forwarded("JasForwardedSettings").Concat(Forwarded("JasForwardedSecrets")).ToHashSet();
        var secure = All("Property").Where(p => (string?)p.Attribute("Secure") == "yes").Select(p => Id(p)!)
            .Where(n => !NotAnOperatorSetting(n));

        secure.Should().OnlyContain(n => forwarded.Contains(n),
            "a setting the MSI takes but the .exe does not forward is silently ignored by every .exe install");
    }

    [Fact]
    public void Every_hidden_property_and_only_those_is_forwarded_as_a_secret()
    {
        // A Hidden property forwarded as a plain setting would be written to the bundle log and its registry-backed
        // variable store; JENKINS_SSH_KEY (#113) is a public key, but is handled as a secret like the rest.
        var hidden = All("Property").Where(p => (string?)p.Attribute("Hidden") == "yes").Select(p => Id(p)!).ToHashSet();

        Forwarded("JasForwardedSecrets").Should().BeEquivalentTo(hidden);
        Forwarded("JasForwardedSettings").Should().NotIntersectWith(hidden);
        hidden.Should().Contain("JENKINS_SSH_KEY");
    }

    [Fact]
    public void Every_forwarded_name_is_an_installer_property_or_folder()
    {
        var known = All("Property").Concat(All("Directory")).Select(Id).ToHashSet();

        Forwarded("JasForwardedSettings").Concat(Forwarded("JasForwardedSecrets"))
            .Should().OnlyContain(n => known.Contains(n), "a misspelt name would be forwarded to nothing");
    }

    [Fact]
    public void Every_forwarded_setting_keeps_its_default_when_it_arrives_empty()
    {
        var properties = Package().Descendants(Wix + "Property").ToDictionary(p => Id(p)!);
        var restores = Package().Descendants(Wix + "SetProperty").Where(s => (string?)s.Attribute("Action") is null)
            .ToLookup(s => Id(s)!);

        foreach (var name in Forwarded("JasForwardedSettings").Where(properties.ContainsKey))
        {
            var value = (string?)properties[name].Attribute("Value");
            if (value is null)
            {
                continue; // empty IS the default
            }

            restores[name].Should().ContainSingle(s =>
                    (string?)s.Attribute("Value") == value &&
                    (string?)s.Attribute("Sequence") == "both" &&
                    (string?)s.Attribute("Before") == "CostFinalize" &&
                    (string?)s.Attribute("Condition") == $"NOT {name}",
                $"{name} defaults to '{value}', and the bundle forwards an unset one as empty, which overrides it");
        }
    }

    [Theory]
    [InlineData("JENKINS_VIA_FILE")]
    [InlineData("JENKINS_SANITIZE_ENV")]
    public void A_default_on_protection_forwarded_empty_is_written_on(string name)
    {
        var restore = Package().Descendants(Wix + "SetProperty").Single(s => Id(s) == name);
        var props = new Dictionary<string, string?> { [name] = "" };
        if (MsiCondition.Evaluate((string)restore.Attribute("Condition")!, n => props.GetValueOrDefault(n)))
        {
            props[name] = (string)restore.Attribute("Value")!;
        }

        var parsed = Parse(name == "JENKINS_VIA_FILE" ? "WriteAdvanced1" : "WriteAdvanced2", props);

        parsed.Failed.Should().BeFalse();
        (name == "JENKINS_VIA_FILE" ? parsed.Fields.ViaFile : parsed.Fields.SanitizeEnvironment).Should().BeTrue();
    }

    [Theory]
    [InlineData("JENKINS_VIA_FILE")]
    [InlineData("JENKINS_SANITIZE_ENV")]
    public void A_default_on_protection_is_not_a_checkbox_property(string name)
    {
        Dialogs().Descendants(Wix + "Control").Where(c => (string?)c.Attribute("Type") == "CheckBox")
            .Should().NotContain(c => (string?)c.Attribute("Property") == name,
                "an empty checkbox property is 'unchecked', so an unset forwarded value would turn it off");
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("", true)]
    [InlineData("1", true)]
    [InlineData("true", true)]
    [InlineData("0", false)]
    [InlineData("false", false)]
    [InlineData("No", false)]
    [InlineData("OFF", false)]
    public void The_boxes_are_ticked_unless_the_incoming_property_says_off(string? incoming, bool ticked)
    {
        foreach (var (box, property) in Boxes)
        {
            var seed = Package().Descendants(Wix + "SetProperty").Single(s => Id(s) == box);
            ((string?)seed.Attribute("Sequence")).Should().Be("ui");
            var props = new Dictionary<string, string?> { [property] = incoming };

            MsiCondition.Evaluate((string)seed.Attribute("Condition")!, n => props.GetValueOrDefault(n))
                .Should().Be(ticked, $"{property}='{incoming}'");
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Next_writes_1_or_0_which_update_secret_reads_back(bool ticked)
    {
        var props = new Dictionary<string, string?>
        {
            ["JAS_VIA_FILE_BOX"] = ticked ? "1" : null,
            ["JAS_SANITIZE_ENV_BOX"] = ticked ? "1" : null,
        };

        RunNext("SecurityOptionsDlg", props);
        RunNext("AdvancedOptionsDlg", props);

        var one = Parse("WriteAdvanced1", props);
        var two = Parse("WriteAdvanced2", props);
        one.Failed.Should().BeFalse();
        two.Failed.Should().BeFalse();
        one.Fields.ViaFile.Should().Be(ticked);
        two.Fields.SanitizeEnvironment.Should().Be(ticked);
    }

    [Theory]
    [InlineData("SecurityOptionsDlg", "JENKINS_VIA_FILE")]
    [InlineData("AdvancedOptionsDlg", "JENKINS_SANITIZE_ENV")]
    public void Next_writes_the_property_before_it_leaves_the_page(string dialog, string property)
    {
        var publishes = Next(dialog).ToList();
        var leave = publishes.Single(p => (string?)p.Attribute("Event") == "NewDialog");

        publishes.Where(p => (string?)p.Attribute("Property") == property)
            .Should().HaveCount(2).And.OnlyContain(p => (int)p.Attribute("Order")! < (int)leave.Attribute("Order")!);
    }

    [Fact]
    public void The_allowed_env_field_follows_the_sanitize_box()
    {
        var page = Dialogs().Descendants(Wix + "Dialog").Single(d => Id(d) == "AdvancedOptionsDlg");
        foreach (var id in new[] { "EnvLabel", "EnvEdit" })
        {
            var control = page.Elements(Wix + "Control").Single(c => Id(c) == id);
            ((string?)control.Attribute("EnableCondition")).Should().Be("JAS_SANITIZE_ENV_BOX");
            ((string?)control.Attribute("DisableCondition")).Should().Be("NOT JAS_SANITIZE_ENV_BOX");
        }
    }

    // ─── Helpers ────────────────────────────────────────────────────────

    private static readonly (string Box, string Property)[] Boxes =
    [
        ("JAS_VIA_FILE_BOX", "JENKINS_VIA_FILE"),
        ("JAS_SANITIZE_ENV_BOX", "JENKINS_SANITIZE_ENV"),
    ];

    private static IEnumerable<XElement> Next(string dialog) =>
        Dialogs().Descendants(Wix + "Dialog").Single(d => Id(d) == dialog)
            .Elements(Wix + "Control").Single(c => Id(c) == "Next").Elements(Wix + "Publish");

    // Applies a page's Next property publishes in order, as the dialog would on the click.
    private static void RunNext(string dialog, Dictionary<string, string?> props)
    {
        foreach (var publish in Next(dialog).Where(p => p.Attribute("Property") is not null)
                     .OrderBy(p => (int)p.Attribute("Order")!))
        {
            var condition = (string?)publish.Attribute("Condition");
            if (condition is null || MsiCondition.Evaluate(condition, n => props.GetValueOrDefault(n)))
            {
                var value = (string)publish.Attribute("Value")!;
                props[(string)publish.Attribute("Property")!] = value == "{}" ? "" : value;
            }
        }
    }

    private static UpdateSecretOptions.ParseState Parse(string action, IReadOnlyDictionary<string, string?> values)
    {
        var command = (string)Package().Descendants(Wix + "CustomAction").Single(c => Id(c) == action)
            .Attribute("ExeCommand")!;
        return UpdateSecretOptions.ParseArgs(InstallerVerificationAuthoringTests.Split(
            InstallerVerificationAuthoringTests.Format(command, p => values.GetValueOrDefault(p) ?? "")))!;
    }
}
