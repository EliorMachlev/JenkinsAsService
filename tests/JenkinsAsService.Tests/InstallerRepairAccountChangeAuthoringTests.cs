// Copyright (c) 2024 All rights reserved
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// A repair given a different SERVICE_ACCOUNT re-grants the kept config to it, but only once approved: the wizard
/// asks on BeforeStartDlg, and a silent repair is refused without APPROVE_ACCOUNT_CHANGE=true.
/// </summary>
public class InstallerRepairAccountChangeAuthoringTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";

    private static string? Attr(XElement e, string name) => (string?)e.Attribute(name);
    private static XDocument Package() => RepoFiles.Installer("Package.wxs");

    private static XElement Custom(string action) =>
        Package().Descendants(Wix + "InstallExecuteSequence").Elements(Wix + "Custom").Single(c => Attr(c, "Action") == action);

    private static XElement Action(string id) =>
        Package().Descendants(Wix + "CustomAction").Single(c => Attr(c, "Id") == id);

    private static bool Flagged(Dictionary<string, string> props)
    {
        var flag = Package().Descendants(Wix + "SetProperty").Single(s => Attr(s, "Action") == "FlagRepairAccountChange");
        Attr(flag, "Sequence").Should().Be("execute");
        Attr(flag, "After").Should().Be("CostFinalize", "SERVICE_ACCOUNT is final only after its default is applied");
        return MsiCondition.Evaluate(Attr(flag, "Condition")!, props);
    }

    public static TheoryData<string?, string?, string?, bool> Cases => new()
    {
        // installed account, SERVICE_ACCOUNT, REMOVE, flagged
        { @"NT SERVICE\Jenkins", @"CONTOSO\svc$", null, true },
        { @"NT SERVICE\Jenkins", @"nt service\jenkins", null, false },   // same account, other case
        { @"NT SERVICE\Jenkins", @"CONTOSO\svc$", "ALL", false },        // uninstall
        { null, @"CONTOSO\svc$", null, false },                          // nothing installed to compare with
    };

    [Theory]
    [MemberData(nameof(Cases))]
    public void Only_a_repair_that_changes_the_account_is_flagged(string? previous, string? account, string? remove, bool flagged)
    {
        var props = new Dictionary<string, string> { ["Installed"] = "1" };
        if (previous is not null) props["JasPreviousServiceAccount"] = previous;
        if (account is not null) props["SERVICE_ACCOUNT"] = account;
        if (remove is not null) props["REMOVE"] = remove;

        Flagged(props).Should().Be(flagged);
    }

    [Fact]
    public void An_upgrade_is_not_flagged()
    {
        Flagged(new Dictionary<string, string>
        {
            ["WIX_UPGRADE_DETECTED"] = "{X}", ["JasPreviousServiceAccount"] = "a", ["SERVICE_ACCOUNT"] = "b",
        }).Should().BeFalse("the upgrade's own reconcile re-grants the config");
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("1", false)]
    public void An_unapproved_change_is_refused_before_anything_changes(string? approved, bool refused)
    {
        var block = Custom("BlockUnapprovedAccountChange");
        var props = new Dictionary<string, string> { ["JasRepairChangesAccount"] = "1" };
        if (approved is not null) props["APPROVE_ACCOUNT_CHANGE"] = approved;

        MsiCondition.Evaluate(Attr(block, "Condition")!, props).Should().Be(refused);
        Attr(block, "After").Should().Be("FlagRepairAccountChange");
        Action("BlockUnapprovedAccountChange").Attribute("Error").Should().NotBeNull();
        Attr(Action("BlockUnapprovedAccountChange"), "Error")!.Length.Should().BeLessThan(255, "ICE03");
        Attr(Action("BlockUnapprovedAccountChange"), "Error").Should().Contain("APPROVE_ACCOUNT_CHANGE=true");
    }

    [Fact]
    public void The_approval_is_secure_so_the_wizard_checkbox_reaches_the_server()
    {
        var property = Package().Descendants(Wix + "Property").Single(p => Attr(p, "Id") == "APPROVE_ACCOUNT_CHANGE");
        Attr(property, "Secure").Should().Be("yes");
        property.Attribute("Value").Should().BeNull("unset means not approved");
    }

    [Fact]
    public void An_approved_change_regrants_the_config_and_gives_it_back_on_rollback()
    {
        var regrant = Action("RegrantConfig");
        Attr(regrant, "Execute").Should().Be("deferred");
        Attr(regrant, "Impersonate").Should().Be("no");
        Attr(regrant, "ExeCommand").Should().Contain("--grant-config").And.Contain("--service-account \"[SERVICE_ACCOUNT]\"");

        var rollback = Action("RollbackRegrantConfig");
        Attr(rollback, "Execute").Should().Be("rollback");
        Attr(rollback, "Return").Should().Be("ignore");
        Attr(rollback, "ExeCommand").Should().Contain("--grant-config").And.Contain("--service-account \"[JasPreviousServiceAccount]\"");

        Attr(Custom("RollbackRegrantConfig"), "After").Should().Be("ConfigureRecovery", "inside the RegisterService..StartServices window");
        Attr(Custom("RegrantConfig"), "After").Should().Be("RollbackRegrantConfig", "the rollback row first");
        Attr(Custom("RegrantConfig"), "Condition").Should().Be("JasRepairChangesAccount");
        Attr(Custom("RollbackRegrantConfig"), "Condition").Should().Be("JasRepairChangesAccount");
    }

    [Fact]
    public void The_previous_account_is_known_to_the_wizard_too()
    {
        var rows = RepoFiles.Installer("InstallLocation.wxs").Descendants(Wix + "SetProperty")
            .Concat(Package().Descendants(Wix + "SetProperty"))
            .Where(s => Attr(s, "Id") == "JasPreviousServiceAccount");

        rows.Should().OnlyContain(s => Attr(s, "Sequence") == "both", "BeforeStartDlg shows and compares it");
    }

    [Theory]
    [InlineData("Repair", "CONTOSO\\svc$", null, true, false)]
    [InlineData("Repair", "CONTOSO\\svc$", "1", true, true)]
    [InlineData("Repair", "NT SERVICE\\Jenkins", null, false, true)]
    [InlineData("Remove", "CONTOSO\\svc$", null, false, true)]
    public void The_wizard_warns_and_waits_for_approval(string mode, string account, string? approved, bool shown, bool nextEnabled)
    {
        var dialog = RepoFiles.Installer("ConfigDialog.wxs").Descendants(Wix + "Dialog").Single(d => Attr(d, "Id") == "BeforeStartDlg");
        XElement Control(string id) => dialog.Elements(Wix + "Control").Single(c => Attr(c, "Id") == id);
        var props = new Dictionary<string, string>
        {
            ["Installed"] = "1", ["WixUI_InstallMode"] = mode,
            ["JasPreviousServiceAccount"] = @"NT SERVICE\Jenkins", ["SERVICE_ACCOUNT"] = account,
        };
        if (approved is not null) props["APPROVE_ACCOUNT_CHANGE"] = approved;

        var checkbox = Control("ApproveAccountChange");
        Attr(checkbox, "Property").Should().Be("APPROVE_ACCOUNT_CHANGE");
        Attr(checkbox, "Hidden").Should().Be("yes");
        MsiCondition.Evaluate(Attr(checkbox, "ShowCondition")!, props).Should().Be(shown);
        MsiCondition.Evaluate(Attr(Control("AccountText"), "ShowCondition")!, props).Should().Be(shown);
        Attr(Control("AccountText"), "Text").Should().Contain("[JasPreviousServiceAccount]").And.Contain("[SERVICE_ACCOUNT]");

        var next = Control("Next");
        MsiCondition.Evaluate(Attr(next, "EnableCondition")!, props).Should().Be(nextEnabled);
        MsiCondition.Evaluate(Attr(next, "DisableCondition")!, props).Should().Be(!nextEnabled);
    }
}
