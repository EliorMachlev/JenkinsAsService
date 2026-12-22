// Copyright (c) 2024 All rights reserved
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Static checks that the MSI wizard cannot be cancelled once setup has started, and that it warns before the
/// start: the stock ProgressDlg is replaced by InstallProgressDlg, whose Cancel only opens NoCancelDlg, and every
/// path to the confirm page goes through BeforeStartDlg.
/// </summary>
public class InstallerNoCancelAuthoringTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";

    private static XDocument Dialogs() => RepoFiles.Installer("ConfigDialog.wxs");
    private static string? Attr(XElement e, string name) => (string?)e.Attribute(name);

    private static XElement Dialog(XDocument ui, string id) =>
        ui.Descendants(Wix + "Dialog").Single(d => Attr(d, "Id") == id);

    private static XElement Control(XElement dialog, string id) =>
        dialog.Elements(Wix + "Control").Single(c => Attr(c, "Id") == id);

    [Fact]
    public void The_stock_progress_page_is_replaced_in_the_same_slot()
    {
        var shows = Dialogs().Descendants(Wix + "InstallUISequence").Elements(Wix + "Show").ToList();

        // Overridden, never suppressed: the stock ResumeDlg row is scheduled Before="ProgressDlg", and
        // suppressing that anchor crashes wix.exe during sequencing.
        shows.Should().NotContain(s => Attr(s, "Suppress") != null);
        var stock = shows.Single(s => Attr(s, "Dialog") == "override ProgressDlg");
        Attr(stock, "Before").Should().Be("ExecuteAction");
        Attr(stock, "Condition").Should().Be("0");

        var own = shows.Single(s => Attr(s, "Dialog") == "InstallProgressDlg");
        Attr(own, "After").Should().Be("ProgressDlg");
        Attr(own, "Condition").Should().BeNull("the page must show on every install, repair and removal");
    }

    [Fact]
    public void The_progress_page_cannot_reach_the_cancel_dialog()
    {
        var page = Dialog(Dialogs(), "InstallProgressDlg");
        Attr(page, "Modeless").Should().Be("yes");

        // The first control must take focus or the dialog fails to open (error 2811), so Cancel stays enabled.
        var first = page.Elements(Wix + "Control").First();
        Attr(first, "Id").Should().Be("Cancel");
        Attr(first, "Disabled").Should().BeNull();
        Attr(first, "Cancel").Should().Be("yes", "Esc and the title-bar close must land on it too");

        var publish = first.Elements(Wix + "Publish").Should().ContainSingle().Subject;
        Attr(publish, "Event").Should().Be("SpawnDialog");
        Attr(publish, "Value").Should().Be("NoCancelDlg");

        page.Descendants(Wix + "Publish").Should().NotContain(p => Attr(p, "Value") == "CancelDlg");
        page.Descendants(Wix + "Publish").Should().NotContain(p => Attr(p, "Value") == "Exit");
        Attr(Control(page, "Back"), "Disabled").Should().Be("yes");
        Attr(Control(page, "Next"), "Disabled").Should().Be("yes");
        Control(page, "ProgressBar").Elements(Wix + "Subscribe").Should().Contain(s => Attr(s, "Event") == "SetProgress");
        Control(page, "ActionText").Elements(Wix + "Subscribe").Should().Contain(s => Attr(s, "Event") == "ActionText");
    }

    [Fact]
    public void The_no_cancel_dialog_only_returns()
    {
        var dialog = Dialog(Dialogs(), "NoCancelDlg");
        var publishes = dialog.Descendants(Wix + "Publish").ToList();

        publishes.Should().ContainSingle();
        Attr(publishes[0], "Event").Should().Be("EndDialog");
        Attr(publishes[0], "Value").Should().Be("Return");
        dialog.Elements(Wix + "Control").Single(c => Attr(c, "Type") == "Text").Attribute("Text")!.Value
            .Should().Contain("cannot be cancelled");
    }

    [Fact]
    public void The_warning_page_says_setup_cannot_be_cancelled_and_may_leave_files_behind()
    {
        var text = string.Join(" ", Dialog(Dialogs(), "BeforeStartDlg").Elements(Wix + "Control")
            .Where(c => Attr(c, "Type") == "Text").Select(c => Attr(c, "Text")));

        text.Should().Contain("cannot be cancelled");
        text.Should().Contain("leave files");
    }

    [Fact]
    public void Every_wizard_path_to_the_confirm_page_goes_through_the_warning_page()
    {
        var ui = Dialogs();

        // Inside the authored dialogs only BeforeStartDlg moves on to the confirm page.
        ui.Descendants(Wix + "Dialog").Where(d => Attr(d, "Id") != "BeforeStartDlg")
            .SelectMany(d => d.Descendants(Wix + "Publish"))
            .Should().NotContain(p => Attr(p, "Value") == "VerifyReadyDlg");
        Control(Dialog(ui, "BeforeStartDlg"), "Next").Elements(Wix + "Publish")
            .Should().ContainSingle(p => Attr(p, "Value") == "VerifyReadyDlg");

        // The stock WixUI_InstallDir publishes into VerifyReadyDlg are outranked by a higher Order
        // (stock: InstallDirDlg Next 4, MaintenanceTypeDlg Repair/Remove 1, VerifyReadyDlg Back 1 and 2).
        var outside = ui.Descendants(Wix + "UI").Elements(Wix + "Publish").ToList();
        XElement Rule(string dialog, string control, string value) => outside.Single(p =>
            Attr(p, "Dialog") == dialog && Attr(p, "Control") == control && Attr(p, "Value") == value);

        ((int)Rule("InstallDirDlg", "Next", "BeforeStartDlg").Attribute("Order")!).Should().BeGreaterThan(4);
        Attr(Rule("InstallDirDlg", "Next", "BeforeStartDlg"), "Condition").Should().Contain("WIX_UPGRADE_DETECTED");
        ((int)Rule("MaintenanceTypeDlg", "RepairButton", "BeforeStartDlg").Attribute("Order")!).Should().BeGreaterThan(1);
        ((int)Rule("MaintenanceTypeDlg", "RemoveButton", "BeforeStartDlg").Attribute("Order")!).Should().BeGreaterThan(1);
        ((int)Rule("VerifyReadyDlg", "Back", "BeforeStartDlg").Attribute("Order")!).Should().BeGreaterThan(2);
        outside.Should().NotContain(p => Attr(p, "Value") == "VerifyReadyDlg");
    }

    [Fact]
    public void The_bundle_progress_page_has_no_cancel_button()
    {
        XNamespace bal = "http://wixtoolset.org/schemas/v4/wxs/bal";
        XNamespace thm = "http://wixtoolset.org/schemas/v4/thmutil";
        var ba = RepoFiles.Installer(Path.Combine("..", "JenkinsAsService.Bundle", "Bundle.wxs"))
            .Descendants(bal + "WixStandardBootstrapperApplication").Single();
        Attr(ba, "Theme").Should().Be("hyperlinkLicense");
        Attr(ba, "LocalizationFile").Should().BeNull("the copy uses the stock hyperlink strings");

        var theme = XDocument.Load(RepoFiles.Find("src", "JenkinsAsService.Bundle", Attr(ba, "ThemeFile")!));
        var progress = theme.Descendants(thm + "Page").Single(p => Attr(p, "Name") == "Progress");

        theme.Descendants().Should().NotContain(e => Attr(e, "Name") == "ProgressCancelButton");
        progress.Elements(thm + "Button").Should().BeEmpty();
        progress.Elements().Should().Contain(e => Attr(e, "Name") == "OverallCalculatedProgressbar");
        progress.Elements(thm + "Label").Should().Contain(l => l.Value.Contains("cannot be cancelled"));
    }

    [Fact]
    public void The_warning_page_goes_back_to_the_page_each_path_came_from()
    {
        var back = Control(Dialog(Dialogs(), "BeforeStartDlg"), "Back").Elements(Wix + "Publish")
            .ToDictionary(p => Attr(p, "Value")!, p => Attr(p, "Condition"));

        back.Should().BeEquivalentTo(new Dictionary<string, string?>
        {
            ["AgentFoldersDlg"] = "NOT Installed AND NOT WIX_UPGRADE_DETECTED AND NOT (JENKINS_CONNECTION_MODE ~= \"Ssh\")",
            ["SshAgentDlg"] = "NOT Installed AND NOT WIX_UPGRADE_DETECTED AND JENKINS_CONNECTION_MODE ~= \"Ssh\"",
            ["InstallDirDlg"] = "NOT Installed AND WIX_UPGRADE_DETECTED",
            ["MaintenanceTypeDlg"] = "Installed AND NOT (WixUI_InstallMode = \"Remove\" AND JAS_SSH_RECORD)",
            ["SshRemoveDlg"] = "Installed AND WixUI_InstallMode = \"Remove\" AND JAS_SSH_RECORD",
        });
    }
}
