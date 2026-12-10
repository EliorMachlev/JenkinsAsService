// Copyright (c) 2024 All rights reserved
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// A relative DATAFOLDER or INSTALLFOLDER from the msiexec command line (#166 B3). Windows Installer resolves the
/// directory in CostFinalize and fails there with error 1606, "Could not access network location relative\data",
/// before any custom action, so update-secret's own refusal never runs and the message misleads. A launch
/// condition runs before CostFinalize and says what is wrong; these tests evaluate the authored condition.
/// </summary>
public class InstallerFolderPathAuthoringTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";

    private static string ConditionFor(string property) =>
        RepoFiles.Installer("Package.wxs").Descendants(Wix + "Launch")
            .Select(l => (string)l.Attribute("Condition")!)
            .Single(c => c.Contains($"{property} >< \":\\\"", StringComparison.Ordinal));

    [Theory]
    [InlineData("DATAFOLDER", "relative\\data", false)]
    [InlineData("DATAFOLDER", "data", false)]
    [InlineData("DATAFOLDER", "\\rooted\\without\\drive", false)]
    [InlineData("DATAFOLDER", "D:\\Jenkins\\Data\\", true)]
    [InlineData("DATAFOLDER", "D:\\", true)]
    [InlineData("DATAFOLDER", "\\\\server\\share\\jenkins\\", true)]
    [InlineData("DATAFOLDER", null, true)]
    [InlineData("INSTALLFOLDER", "Jenkins", false)]
    [InlineData("INSTALLFOLDER", "C:\\Program Files\\Jenkins\\", true)]
    [InlineData("INSTALLFOLDER", null, true)]
    public void A_folder_must_be_a_full_path_on_a_fresh_install(string property, string? value, bool allowed)
    {
        var condition = ConditionFor(property);

        MsiCondition.Evaluate(condition, name => name == property ? value : null).Should().Be(allowed, value);
    }

    [Theory]
    [InlineData("DATAFOLDER")]
    [InlineData("INSTALLFOLDER")]
    public void A_maintenance_run_is_never_refused(string property)
    {
        var condition = ConditionFor(property);

        MsiCondition.Evaluate(condition, name => name switch
        {
            "Installed" => "1",
            _ when name == property => "relative",
            _ => null,
        }).Should().BeTrue();
    }
}
