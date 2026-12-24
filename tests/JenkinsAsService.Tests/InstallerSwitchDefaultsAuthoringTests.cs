// Copyright (c) 2024 All rights reserved
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// A silent install that sets none of the on/off switches leaves every one of their keys out of the config, so a
/// later release's default reaches the install (#190). Each update-secret custom action is formatted with the
/// properties as the MSI holds them before the custom actions run (the Property value, an empty one restored by its
/// Sequence="both" row) and parsed by the real parser.
/// </summary>
public class InstallerSwitchDefaultsAuthoringTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";

    [Fact]
    public void A_silent_install_without_the_switches_writes_none_of_their_keys()
    {
        var package = RepoFiles.Installer("Package.wxs");
        string Value(string name)
        {
            if (!WizardChoices.Switches.Contains(name))
                return "";
            var value = (string?)package.Descendants(Wix + "Property").SingleOrDefault(p => (string?)p.Attribute("Id") == name)
                ?.Attribute("Value");
            if (string.IsNullOrEmpty(value))
            {
                value = (string?)package.Descendants(Wix + "SetProperty").SingleOrDefault(s => (string?)s.Attribute("Id") == name
                    && (string?)s.Attribute("Sequence") == "both" && (string?)s.Attribute("Condition") == $"NOT {name}")?.Attribute("Value");
            }

            return value ?? "";
        }

        var actions = package.Descendants(Wix + "CustomAction")
            .Where(c => ((string?)c.Attribute("ExeCommand"))?.StartsWith("update-secret ", StringComparison.Ordinal) == true)
            .ToList();
        var carried = new HashSet<string>();
        foreach (var action in actions)
        {
            var command = (string)action.Attribute("ExeCommand")!;
            carried.UnionWith(WizardChoices.Switches.Where(s => command.Contains($"[{s}]", StringComparison.Ordinal)));
            var state = UpdateSecretOptions.ParseArgs(InstallerVerificationAuthoringTests.Split(
                InstallerVerificationAuthoringTests.Format(command, Value)));
            var id = (string?)action.Attribute("Id");
            state.Should().NotBeNull(id);
            var fields = state!.Fields;
            typeof(ConfigMergeFields).GetProperties().Where(p => p.PropertyType == typeof(bool?))
                .Where(p => p.GetValue(fields) is not null).Select(p => p.Name)
                .Should().BeEmpty($"{id} must write no on/off key the operator did not set");
        }

        carried.Should().BeEquivalentTo(WizardChoices.Switches, "every switch reaches update-secret");
    }
}
