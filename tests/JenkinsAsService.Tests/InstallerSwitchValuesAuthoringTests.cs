// Copyright (c) 2024 All rights reserved
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// On/off MSI properties take true / false (and "default" for the config switches) only (#190). A launch condition
/// refuses anything else up front, so the wizard, whose lists seed only from true / false, cannot silently turn
/// JENKINS_DEBUG=1 into "default" while a silent install fails on it in update-secret.
/// </summary>
public class InstallerSwitchValuesAuthoringTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";

    public static TheoryData<string> ConfigSwitches() => [.. WizardChoices.Switches, "JENKINS_USE_CONNECTION_PROXY"];

    public static TheoryData<string> ActionSwitches() =>
        ["JENKINS_SKIP_VERIFICATION", "JENKINS_SSH_REMOVE_SERVER", "JENKINS_SSH_RESTORE_SHELL", "JENKINS_SSH_DELETE_ACCOUNT"];

    private static XElement Guard(string name) =>
        RepoFiles.Installer("Package.wxs").Descendants(Wix + "Launch")
            .Should().ContainSingle(l => ((string)l.Attribute("Condition")!).StartsWith($"NOT {name} OR ", StringComparison.Ordinal),
                $"{name} needs a launch condition on its value").Subject;

    private static bool Passes(XElement guard, string name, string? value) =>
        MsiCondition.Evaluate((string)guard.Attribute("Condition")!, n => n == name ? value : null);

    [Theory]
    [MemberData(nameof(ConfigSwitches))]
    public void A_config_switch_takes_true_false_or_default_only(string name)
    {
        var guard = Guard(name);

        foreach (var good in new[] { null, "", "default", "Default", "true", "TRUE", "false", "False" })
            Passes(guard, name, good).Should().BeTrue($"{name}='{good}'");
        foreach (var bad in new[] { "1", "0", "yes", "no", "on", "off", "maybe" })
            Passes(guard, name, bad).Should().BeFalse($"{name}='{bad}'");
        ((string?)guard.Attribute("Message")).Should().Contain(name).And.Contain($"[{name}]");
    }

    [Theory]
    [MemberData(nameof(ActionSwitches))]
    public void An_install_time_action_takes_true_or_false_only(string name)
    {
        var guard = Guard(name);

        ((string)guard.Attribute("Condition")!).Should().NotContain("Installed", "the SSH choices are read on uninstall");
        foreach (var good in new[] { null, "", "true", "True", "false" })
            Passes(guard, name, good).Should().BeTrue($"{name}='{good}'");
        foreach (var bad in new[] { "1", "0", "yes", "on", "default" })
            Passes(guard, name, bad).Should().BeFalse($"{name}='{bad}'");
    }
}
