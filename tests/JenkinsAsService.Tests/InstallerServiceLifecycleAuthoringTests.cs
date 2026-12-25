// Copyright (c) 2024 All rights reserved
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Static checks on how the MSI carries <c>Jenkins:Service</c> (issue #134): JENKINS_DELAYED_AUTO_START and
/// JENKINS_SERVICE_DEPENDENCIES are written to the config by WriteAdvanced5 on a fresh install and applied to the
/// SCM by ConfigureRecovery, which runs on install, upgrade and repair and reads the config. Each command line is
/// formatted and split as msiexec and the exe would and parsed by the real parser. Whether the SCM really ends up
/// configured is asserted by Test-MsiLifecycle.ps1 on a genuine install.
/// </summary>
public class InstallerServiceLifecycleAuthoringTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";
    private const string DelayedProperty = "JENKINS_DELAYED_AUTO_START";
    private const string DependenciesProperty = "JENKINS_SERVICE_DEPENDENCIES";

    [Fact]
    public void Delayed_auto_start_starts_as_default() =>
        WizardChoices.ShouldStartAsDefault(RepoFiles.Installer("Package.wxs"), DelayedProperty);

    [Theory]
    [InlineData(DependenciesProperty)]
    public void The_properties_are_secure_with_no_default_and_no_restore(string name)
    {
        var package = RepoFiles.Installer("Package.wxs");

        var property = package.Descendants(Wix + "Property").Single(p => Id(p) == name);
        ((string?)property.Attribute("Secure")).Should().Be("yes", "it must survive the UI-to-execute handoff");
        property.Attribute("Value").Should().BeNull("empty is 'no dependencies'");
        package.Descendants(Wix + "SetProperty").Should().NotContain(s => Id(s) == name);
    }

    [Fact]
    public void The_installer_registers_the_service_under_the_name_the_host_uses()
    {
        var service = RepoFiles.Installer("Service.wxs");

        // register-service creates it under ServiceLifecycle.ServiceName; ServiceControl starts and stops that one.
        service.Descendants(Wix + "ServiceInstall").Should().BeEmpty(
            "ServiceInstall deletes the service whenever an upgrade removes the old product; register-service owns it");
        var control = service.Descendants(Wix + "ServiceControl").Single();
        ((string?)control.Attribute("Name")).Should().Be(ServiceLifecycle.ServiceName,
            "ServiceControl must name the service register-service creates");
        control.Attribute("Remove").Should().BeNull("only unregister-service deletes it, and only on a real uninstall");
    }

    [Fact]
    public void The_default_account_is_the_virtual_account_of_the_registered_service()
    {
        var define = RepoFiles.Installer("Package.wxs").DescendantNodes()
            .OfType<XProcessingInstruction>()
            .Single(pi => pi.Target == "define" && pi.Data.TrimStart().StartsWith("JasDefaultServiceAccount ", StringComparison.Ordinal));

        define.Data.Trim().Should().Be(
            $"JasDefaultServiceAccount = \"{AccountSid.VirtualServicePrefix}{ServiceLifecycle.ServiceName}\"",
            "a virtual account only exists for the service whose name it carries");
    }

    [Fact]
    public void WriteAdvanced5_carries_both_properties_into_the_config()
    {
        var values = new Dictionary<string, string> { [DelayedProperty] = "true", [DependenciesProperty] = "Tcpip; Dnscache" };

        var parsed = UpdateSecretOptions.ParseArgs(InstallerVerificationAuthoringTests.Split(
            InstallerVerificationAuthoringTests.Format(
                InstallerVerificationAuthoringTests.Command("WriteAdvanced5"), p => values.GetValueOrDefault(p, ""))));

        parsed.Should().NotBeNull();
        parsed!.Merge.Should().BeTrue("it must not touch the secret WriteConfig wrote");
        parsed.Fields.DelayedAutoStart.Should().BeTrue();
        parsed.Fields.Dependencies.Should().Equal("Tcpip", "Dnscache");
    }

    [Fact]
    public void With_both_unset_WriteAdvanced5_writes_the_defaults()
    {
        var parsed = UpdateSecretOptions.ParseArgs(InstallerVerificationAuthoringTests.Split(
            InstallerVerificationAuthoringTests.Format(InstallerVerificationAuthoringTests.Command("WriteAdvanced5"), _ => "")));

        parsed!.Fields.DelayedAutoStart.Should().BeFalse("an unticked checkbox is false");
        parsed.Fields.Dependencies.Should().BeNull("empty is unset, which leaves the shipped default of none");
    }

    [Fact]
    public void WriteAdvanced5_runs_on_a_fresh_install_before_the_service_is_installed()
    {
        var rows = Sequence();
        var row = rows.Single(c => (string?)c.Attribute("Action") == "WriteAdvanced5");

        ((string?)row.Attribute("Condition")).Should().Be("NOT Installed AND NOT WIX_UPGRADE_DETECTED",
            "like WriteAdvanced1-11: an upgrade keeps the config, and ConfigureRecovery re-applies it");
        ((string?)row.Attribute("After")).Should().Be("WriteAdvanced4");
        ((string?)rows.Single(c => (string?)c.Attribute("Action") == "SetDataDir").Attribute("After"))
            .Should().Be("WriteAdvanced11", "the write chain stays a single ordered line: WriteAdvanced6-11 follow, then SetDataDir");
    }

    [Fact]
    public void A_changed_data_folder_on_upgrade_is_written_after_the_upgrade_reconcile()
    {
        // Before UpgradeConfig, the Jenkins section it creates in a missing config would make the repair write keep
        // the POCO defaults instead of the fresh-install ones.
        var rows = Sequence();
        var move = rows.Single(c => (string?)c.Attribute("Action") == "MoveDataDir");
        ((string?)move.Attribute("After")).Should().Be("UpgradeConfig");
        ((string?)move.Attribute("Condition")).Should().Be("JasDataFolderChanged");
        ((string?)rows.Single(c => (string?)c.Attribute("Action") == "SetDataDir").Attribute("Condition"))
            .Should().Be("NOT Installed AND NOT WIX_UPGRADE_DETECTED");
        InstallerVerificationAuthoringTests.Command("MoveDataDir")
            .Should().Be(InstallerVerificationAuthoringTests.Command("SetDataDir"));
    }

    [Fact]
    public void ConfigureRecovery_still_applies_the_config_after_RegisterService_on_every_non_uninstall_path()
    {
        // The lifecycle settings ride on this action: it reads Jenkins:Service from the config, so it needs no
        // new arguments, and its existing window (after RegisterService, before StartServices) is the right one.
        InstallerVerificationAuthoringTests.Command("ConfigureRecovery").Should().Be("configure-recovery");

        var rows = Sequence();
        ((string?)rows.Single(c => (string?)c.Attribute("Action") == "ConfigureRecovery").Attribute("Condition"))
            .Should().Be("NOT REMOVE=\"ALL\"");
    }

    [Fact]
    public void The_wizard_offers_both_on_Advanced_Options()
    {
        var controls = RepoFiles.Installer("ConfigDialog.wxs").Descendants(Wix + "Dialog")
            .Single(d => Id(d) == "AdvancedOptionsDlg").Elements(Wix + "Control").ToList();

        WizardChoices.ShouldBeDefaultOnOffList(
            controls.Single(c => (string?)c.Attribute("Property") == "JAS_DELAYED_AUTO_START_CHOICE"),
            "JAS_DELAYED_AUTO_START_CHOICE");

        ((string?)controls.Single(c => (string?)c.Attribute("Property") == DependenciesProperty).Attribute("Type"))
            .Should().Be("Edit");
    }

    [Fact]
    public void No_two_controls_on_Advanced_Options_overlap()
    {
        // The page was full; making room for the new row moved others. Overlapping MSI controls draw over each
        // other and can steal clicks, and nothing else would notice.
        var rects = RepoFiles.Installer("ConfigDialog.wxs").Descendants(Wix + "Dialog")
            .Single(d => Id(d) == "AdvancedOptionsDlg").Elements(Wix + "Control")
            .Where(c => (string?)c.Attribute("Type") is not ("Line" or "Bitmap"))
            .Select(c => (Id: Id(c)!, X: Int(c, "X"), Y: Int(c, "Y"), W: Int(c, "Width"), H: Int(c, "Height")))
            .ToList();

        foreach (var a in rects)
        {
            foreach (var b in rects.Where(b => string.CompareOrdinal(a.Id, b.Id) < 0))
            {
                var overlap = a.X < b.X + b.W && b.X < a.X + a.W && a.Y < b.Y + b.H && b.Y < a.Y + a.H;
                overlap.Should().BeFalse($"{a.Id} and {b.Id} overlap");
            }
        }
    }

    [Fact]
    public void The_bundle_forwards_both_properties()
    {
        var forwarded = RepoFiles.Installer(Path.Combine("..", "JenkinsAsService.Bundle", "Bundle.wxs"))
            .DescendantNodes().OfType<XProcessingInstruction>()
            .Single(pi => pi.Target == "define" && pi.Data.TrimStart().StartsWith("JasForwardedSettings", StringComparison.Ordinal))
            .Data.Split('=', 2)[1].Split(';').Select(s => s.Trim());

        forwarded.Should().Contain([DelayedProperty, DependenciesProperty]);
    }

    [Fact]
    public void The_service_is_registered_in_place_before_the_grants_and_kept_by_an_upgrade()
    {
        var rows = Sequence();
        string? After(string action) => (string?)rows.Single(c => (string?)c.Attribute("Action") == action).Attribute("After");
        string? Condition(string action) => (string?)rows.Single(c => (string?)c.Attribute("Action") == action).Attribute("Condition");

        // Rollback row first, then the snapshot, the registration and the commit-time discard, then the grants.
        After("RollbackRegisterService").Should().Be("InstallServices");
        After("SnapshotService").Should().Be("RollbackRegisterService");
        After("RegisterService").Should().Be("SnapshotService");
        After("DiscardServiceSnapshot").Should().Be("RegisterService");
        After("RollbackGrantDataAccess").Should().Be("DiscardServiceSnapshot");
        foreach (var action in new[] { "RollbackRegisterService", "RegisterService", "DiscardServiceSnapshot" })
        {
            Condition(action).Should().Be("NOT REMOVE=\"ALL\"", $"{action} runs on install, upgrade and repair");
        }

        Condition("SnapshotService").Should().Be("NOT REMOVE=\"ALL\" AND NOT RollbackDisabled");

        // Only a real uninstall deletes it; the old product's removal during an upgrade must not.
        Condition("UnregisterService").Should().Be("REMOVE=\"ALL\" AND NOT UPGRADINGPRODUCTCODE");
        After("UnregisterService").Should().Be("RollbackUnregisterService");
        Condition("RollbackUnregisterService").Should().Contain("NOT UPGRADINGPRODUCTCODE");

        InstallerVerificationAuthoringTests.Command("RegisterService")
            .Should().Be("register-service --account \"[SERVICE_ACCOUNT]\" --password \"[SERVICE_PASSWORD]\"");
        InstallerVerificationAuthoringTests.Command("RollbackRegisterService").Should().Be("service-snapshot --restore");
        InstallerVerificationAuthoringTests.Command("SnapshotService").Should().Be("service-snapshot --save");
        InstallerVerificationAuthoringTests.Command("DiscardServiceSnapshot").Should().Be("service-snapshot --discard");
        InstallerVerificationAuthoringTests.Command("UnregisterService").Should().Be("unregister-service");

        var actions = RepoFiles.Installer("Package.wxs").Descendants(Wix + "CustomAction").ToList();
        string? Attr(string id, string name) => (string?)actions.Single(c => Id(c) == id).Attribute(name);
        Attr("RegisterService", "HideTarget").Should().Be("yes", "the command line carries SERVICE_PASSWORD");
        Attr("RollbackRegisterService", "Execute").Should().Be("rollback");
        Attr("DiscardServiceSnapshot", "Execute").Should().Be("commit");
        Attr("RegisterService", "Impersonate").Should().Be("no");
        Attr("UnregisterService", "Impersonate").Should().Be("no");
    }

    [Theory]
    // Over a version that keeps the service, an upgrade given another account is refused before anything changes.
    [InlineData(true, @"CORP\svc", @"CORP\other", true)]
    [InlineData(true, @"CORP\svc", @"corp\SVC", false)]
    // 1.15 and earlier delete the service on upgrade anyway, so the account given applies there.
    [InlineData(false, @"CORP\svc", @"CORP\other", false)]
    public void An_upgrade_does_not_change_the_account(bool kept, string previous, string account, bool refused)
    {
        var props = new Dictionary<string, string>
        {
            ["WIX_UPGRADE_DETECTED"] = "{00000000-0000-0000-0000-000000000000}",
            ["JasPreviousServiceAccount"] = previous,
            ["SERVICE_ACCOUNT"] = account,
        };
        if (kept)
        {
            props["JasServiceKept"] = "1";
        }

        var package = RepoFiles.Installer("Package.wxs");
        var flag = package.Descendants(Wix + "SetProperty").Single(s => (string?)s.Attribute("Action") == "FlagUpgradeAccountChange");
        ((string?)flag.Attribute("After")).Should().Be("CostFinalize", "before InstallInitialize removes the old product");
        MsiCondition.Evaluate((string)flag.Attribute("Condition")!, props).Should().Be(refused);

        var block = Sequence().Single(c => (string?)c.Attribute("Action") == "BlockUpgradeAccountChange");
        ((string?)block.Attribute("After")).Should().Be("FlagUpgradeAccountChange");
        ((string)package.Descendants(Wix + "CustomAction").Single(c => Id(c) == "BlockUpgradeAccountChange")
            .Attribute("Error")!).Length.Should().BeLessThan(255, "CustomAction.Target is capped there (ICE03)");
    }

    private static List<XElement> Sequence() =>
        RepoFiles.Installer("Package.wxs").Descendants(Wix + "InstallExecuteSequence")
            .Elements(Wix + "Custom").ToList();

    private static int Int(XElement e, string attribute) => int.Parse((string)e.Attribute(attribute)!, System.Globalization.CultureInfo.InvariantCulture);

    private static string? Id(XElement e) => (string?)e.Attribute("Id");
}
