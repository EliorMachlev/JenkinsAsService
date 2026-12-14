using System.Xml.Linq;
using FluentAssertions;
using Xunit;

namespace JenkinsAsService.Tests;

/// <summary>
/// The service account gets inheritable Modify on the data folder, so one that is, or contains, the install folder
/// would let a build replace the exe the next repair, upgrade or uninstall runs as SYSTEM.
/// </summary>
public class DataFolderOverInstallFolderTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";
    private const string Action = "BlockDataFolderOverInstallFolder";

    [Theory]
    [InlineData("/srv/jas", "/srv/jas", true)]
    [InlineData("/srv", "/srv/jas", true)]
    [InlineData("/SRV", "/srv/jas/bin", true)]
    [InlineData("/srv/jas/data", "/srv/jas", false)]   // inside the install folder: Modify reaches only the data
    [InlineData("/srv/jasdata", "/srv/jas", false)]    // a sibling sharing a prefix
    [InlineData("/data", "/srv/jas", false)]
    public void A_data_folder_at_or_above_the_install_folder_is_refused(string data, string install, bool refused)
    {
        (DataPaths.InstallFolderOverlap(data, install) is not null).Should().Be(refused);
    }

    [Theory]
    [InlineData(@"C:\Program Files\Jenkins\", @"C:\Program Files\Jenkins\", "", true)]
    [InlineData(@"D:\Jenkins\", @"D:\Jenkins\bin\", "", true)]
    [InlineData(@"d:\jenkins\", @"D:\Jenkins\bin\", "", true)]
    [InlineData(@"C:\ProgramData\JenkinsAsService\", @"C:\Program Files\JenkinsAsService\", "", false)]
    [InlineData(@"D:\Jenkins\data\", @"D:\Jenkins\", "", false)]
    [InlineData(@"D:\Jen\", @"D:\Jenkins\", "", false)]
    [InlineData(@"C:\Program Files\Jenkins\", @"C:\Program Files\Jenkins\", "ALL", false)] // uninstall
    public void The_installer_gate_fires_in_both_sequences_after_the_folders_resolve(
        string dataFolder, string installFolder, string remove, bool fires)
    {
        var location = RepoFiles.Installer("InstallLocation.wxs");
        var props = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["DATAFOLDER"] = dataFolder,
            ["INSTALLFOLDER"] = installFolder,
        };
        if (remove.Length > 0)
        {
            props["REMOVE"] = remove;
        }

        foreach (var sequence in new[] { "InstallUISequence", "InstallExecuteSequence" })
        {
            var row = location.Descendants(Wix + sequence).Elements(Wix + "Custom")
                .Single(c => (string?)c.Attribute("Action") == Action);
            ((string?)row.Attribute("After")).Should().Be("CostFinalize");
            MsiCondition.Evaluate((string)row.Attribute("Condition")!, props).Should().Be(fires);
        }

        var error = (string)location.Descendants(Wix + "CustomAction")
            .Single(c => (string?)c.Attribute("Id") == Action).Attribute("Error")!;
        error.Length.Should().BeLessThan(255, "CustomAction.Target is capped there (ICE03)");
    }
}
