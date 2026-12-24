// Copyright (c) 2024 All rights reserved
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// The wizard's Default / On / Off lists: a UI-only <c>JAS_*_CHOICE</c> property per setting, seeded in
/// Package.wxs from the incoming property and written back by the page's Next button as <c>default</c>, true or false
/// (#190). Shared by the authoring tests of each page.
/// </summary>
internal static class WizardChoices
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";

    public static readonly string[] Values = ["Default", "On", "Off"];

    /// <summary>Asserts that <paramref name="control"/> is a drop-down list offering exactly Default, On and Off.</summary>
    public static void ShouldBeDefaultOnOffList(XElement control, string choice)
    {
        ((string?)control.Attribute("Type")).Should().Be("ComboBox", choice);
        ((string?)control.Attribute("ComboList")).Should().Be("yes", "a list, so nothing but the three values can be typed");
        ((string?)control.Attribute("Property")).Should().Be(choice);
        var list = control.Elements(Wix + "ComboBox").Single();
        ((string?)list.Attribute("Property")).Should().Be(choice);
        list.Elements(Wix + "ListItem").Select(i => (string?)i.Attribute("Value")).Should().Equal(Values);
    }

    /// <summary>
    /// The value the wizard shows for <paramref name="choice"/>: its Property row, then the UI-sequence seed rows that
    /// fire for <paramref name="incoming"/>.
    /// </summary>
    public static string? Seed(string choice, IReadOnlyDictionary<string, string?> incoming)
    {
        var package = RepoFiles.Installer("Package.wxs");
        var value = (string?)package.Descendants(Wix + "Property").Single(p => (string?)p.Attribute("Id") == choice)
            .Attribute("Value");
        var fired = 0;
        foreach (var seed in package.Descendants(Wix + "SetProperty").Where(s => (string?)s.Attribute("Id") == choice))
        {
            ((string?)seed.Attribute("Sequence")).Should().Be("ui", "a silent install never draws the page");
            if (MsiCondition.Evaluate((string)seed.Attribute("Condition")!, n => incoming.GetValueOrDefault(n)))
            {
                value = (string)seed.Attribute("Value")!;
                fired++;
            }
        }

        fired.Should().BeLessThanOrEqualTo(1, "the seed rows of one list are exclusive, so their order does not matter");
        return value;
    }

    /// <summary>
    /// The MSI's on/off switches. Each starts as <c>default</c> and an empty value is restored to it: update-secret reads
    /// empty as false, which would write the key on a silent install and pin today's value (#190).
    /// </summary>
    public static readonly string[] Switches =
    [
        "JENKINS_VIA_FILE", "JENKINS_SANITIZE_ENV", "JENKINS_DEBUG", "JENKINS_COMPACT_LOG", "JENKINS_DELAYED_AUTO_START",
        "JENKINS_EXIT_ON_OOM", "JENKINS_HEAP_DUMP_ON_OOM", "JENKINS_FAIL_IF_WORKDIR_MISSING",
        "JENKINS_FAIL_ON_SOCKET_TIMEOUT", "JENKINS_DISABLE_NIO_HUB", "JENKINS_PASS_PROXY_CREDENTIALS",
    ];

    /// <summary>Asserts that switch <paramref name="name"/> is Secure, starts as default and has empty restored to default.</summary>
    public static void ShouldStartAsDefault(XDocument package, string name)
    {
        var property = package.Descendants(Wix + "Property").Single(p => (string?)p.Attribute("Id") == name);
        ((string?)property.Attribute("Secure")).Should().Be("yes", $"{name} must survive the UI-to-execute handoff");
        ((string?)property.Attribute("Value")).Should().Be("default", $"{name}: the key is left out unless set");
        var restore = package.Descendants(Wix + "SetProperty").Where(s => (string?)s.Attribute("Id") == name
            && (string?)s.Attribute("Sequence") == "both").Should().ContainSingle($"{name}: the bundle forwards it empty").Subject;
        ((string?)restore.Attribute("Value")).Should().Be("default", name);
        ((string?)restore.Attribute("Condition")).Should().Be($"NOT {name}", name);
    }

    /// <summary>The value the update-secret option takes for a list's choice.</summary>
    public static string Expected(string choice) => choice switch
    {
        "On" => "true",
        "Off" => "false",
        _ => "default",
    };
}
