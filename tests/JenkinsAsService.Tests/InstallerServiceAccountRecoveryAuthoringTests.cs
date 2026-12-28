// Copyright (c) 2024 All rights reserved
using System.Text.RegularExpressions;
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Static checks that an upgrade or repair keeps the service account it was installed with. SERVICE_ACCOUNT
/// is a command-line-only property, and it used to carry a Property-table default: an upgrade or repair that
/// did not pass it again re-registered the service as <c>NT SERVICE\Jenkins</c>, and grant-data-access (which
/// runs on install, upgrade and repair) replaced the data folder's DACL for that account, so a gMSA or domain
/// account lost access with no error. The account is now recorded beside the install locations and recovered
/// the same way. The rows are read out of the .wxs and run through <see cref="MsiCondition"/> in their
/// scheduled order; whether msiexec runs them as the table says is for a real install to show.
/// </summary>
public class InstallerServiceAccountRecoveryAuthoringTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";
    private const string Account = "SERVICE_ACCOUNT";
    private const string Default = @"NT SERVICE\Jenkins";
    private const string Recorded = @"CORP\jenkins-agent$";

    private static readonly (string Arch, string Search, string Bitness)[] Keys =
    [
        ("x64", "JAS_SVCACCOUNT_X64", "always64"),
        ("arm64", "JAS_SVCACCOUNT_ARM64", "always64"),
        ("x86", "JAS_SVCACCOUNT_X86", "always32"),
    ];

    [Theory]
    [InlineData("JAS_SVCACCOUNT_X64")]
    [InlineData("JAS_SVCACCOUNT_ARM64")]
    [InlineData("JAS_SVCACCOUNT_X86")]
    public void An_upgrade_that_does_not_pass_the_account_keeps_the_recorded_one(string search)
    {
        Run(incoming: null, new() { [search] = Recorded })[Account].Should().Be(Recorded);
    }

    [Fact]
    public void An_empty_account_from_the_bundle_also_keeps_the_recorded_one()
    {
        Run(incoming: "", new() { ["JAS_SVCACCOUNT_X64"] = Recorded })[Account].Should().Be(Recorded);
    }

    [Fact]
    public void An_explicit_account_wins_over_the_recorded_one()
    {
        Run(incoming: @"CORP\other", new() { ["JAS_SVCACCOUNT_X64"] = Recorded })[Account].Should().Be(@"CORP\other");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void With_nothing_recorded_and_nothing_passed_the_default_applies(string? incoming)
    {
        Run(incoming, [])[Account].Should().Be(Default);
    }

    [Fact]
    public void The_property_has_no_table_default_that_would_read_as_passed()
    {
        var property = RepoFiles.Installer("Package.wxs").Descendants(Wix + "Property").Single(p => Id(p) == Account);

        ((string?)property.Attribute("Secure")).Should().Be("yes");
        property.Attribute("Value").Should().BeNull(
            "with a Property-table value NOT SERVICE_ACCOUNT is false on every upgrade and nothing is recovered");
    }

    [Fact]
    public void Every_package_records_the_account_beside_the_install_locations()
    {
        var key = RepoFiles.Installer("InstallLocation.wxs").Descendants(Wix + "Component")
            .Single(c => Id(c) == "InstallLocationRegistry").Element(Wix + "RegistryKey")!;

        key.Elements(Wix + "RegistryValue")
            .Should().ContainSingle(v => (string?)v.Attribute("Name") == "ServiceAccount"
                                         && (string?)v.Attribute("Value") == $"[{Account}]"
                                         && (string?)v.Attribute("Type") == "string");
    }

    [Fact]
    public void Every_package_searches_all_three_architecture_keys_in_their_own_view()
    {
        var location = RepoFiles.Installer("InstallLocation.wxs");

        foreach (var (arch, search, bitness) in Keys)
        {
            var property = location.Descendants(Wix + "Property").Single(p => Id(p) == search);
            ((string?)property.Attribute("Secure")).Should().Be("yes");
            InsideConditional(property).Should().BeFalse($"{search} must be searched by all three packages");

            var registry = property.Element(Wix + "RegistrySearch")!;
            ((string?)registry.Attribute("Key")).Should().Be($@"SOFTWARE\JenkinsAsService\{arch}");
            ((string?)registry.Attribute("Name")).Should().Be("ServiceAccount");
            ((string?)registry.Attribute("Bitness")).Should().Be(bitness);
        }
    }

    [Fact]
    public void The_recovery_runs_in_both_sequences_for_every_package_before_the_default()
    {
        var rows = RecoveryRows();

        rows.Should().HaveCount(Keys.Length);
        rows.Should().OnlyContain(r => (string?)r.Attribute("Sequence") == "both", "a silent install runs only the execute sequence");
        rows.Should().OnlyContain(r => !InsideConditional(r), "an account name is not rewritten by WIN64DUALFOLDERS");

        // The chain hangs off the gate, which follows the location recovery right after AppSearch; the default
        // is restored Before CostFinalize, so it fills only what the recovery left empty.
        var restore = Restore();
        ((string?)restore.Attribute("Before")).Should().Be("CostFinalize");
        ((string?)restore.Attribute("Sequence")).Should().Be("both");
        foreach (var sequence in new[] { "InstallUISequence", "InstallExecuteSequence" })
        {
            ((string?)RepoFiles.Installer("InstallLocation.wxs").Descendants(Wix + sequence)
                .Elements(Wix + "Custom").Single(c => (string?)c.Attribute("Action") == "BlockArchMigration")
                .Attribute("After")).Should().Be("RecoverDataDirFromComponent");
        }
    }

    // 1.16 onwards keeps the service across an upgrade (the ServiceRegistration marker), and with it the password
    // Windows stored, so only an upgrade from 1.15 or earlier, whose removal deletes the service, needs it again.
    [Theory]
    [InlineData(@"CORP\jenkins-agent", null, true, false, true)]
    [InlineData(@"CORP\jenkins-agent", "", true, false, true)]
    [InlineData(@"CORP\jenkins-agent", "s3cret", true, false, false)]
    [InlineData(@"CORP\jenkins-agent", null, false, false, false)]
    [InlineData(@"CORP\jenkins-agent", null, true, true, false)]
    [InlineData(@"CORP\jenkins-agent$", null, true, false, false)]
    [InlineData(@"NT SERVICE\Jenkins", null, true, false, false)]
    [InlineData(@"nt service\Jenkins", null, true, false, false)]
    [InlineData(@"NT AUTHORITY\NetworkService", null, true, false, false)]
    [InlineData("LocalSystem", null, true, false, false)]
    public void An_upgrade_from_a_version_that_deletes_the_service_needs_the_password_before_anything_is_removed(
        string recorded, string? password, bool upgrade, bool kept, bool refused)
    {
        var props = Run(incoming: null, new() { ["JAS_SVCACCOUNT_X64"] = recorded });
        if (password is not null)
        {
            props["SERVICE_PASSWORD"] = password;
        }

        if (upgrade)
        {
            props["WIX_UPGRADE_DETECTED"] = "{00000000-0000-0000-0000-000000000000}";
        }

        if (kept)
        {
            props["JAS_SVCREG_X64"] = "register-service";
        }

        foreach (var flag in PasswordFlagChain())
        {
            if (MsiCondition.Evaluate((string)flag.Attribute("Condition")!, props))
            {
                props[Id(flag)!] = (string)flag.Attribute("Value")!;
            }
        }

        props.ContainsKey("JasServicePasswordMissing").Should().Be(refused);
    }

    [Fact]
    public void Every_package_marks_and_searches_the_kept_service_in_all_three_keys()
    {
        var location = RepoFiles.Installer("InstallLocation.wxs");
        location.Descendants(Wix + "Component").Single(c => Id(c) == "InstallLocationRegistry")
            .Element(Wix + "RegistryKey")!.Elements(Wix + "RegistryValue")
            .Should().ContainSingle(v => (string?)v.Attribute("Name") == "ServiceRegistration");

        foreach (var (arch, _, bitness) in Keys)
        {
            var property = location.Descendants(Wix + "Property").Single(p => Id(p) == $"JAS_SVCREG_{arch.ToUpperInvariant()}");
            ((string?)property.Attribute("Secure")).Should().Be("yes");
            var registry = property.Element(Wix + "RegistrySearch")!;
            ((string?)registry.Attribute("Key")).Should().Be($@"SOFTWARE\JenkinsAsService\{arch}");
            ((string?)registry.Attribute("Name")).Should().Be("ServiceRegistration");
            ((string?)registry.Attribute("Bitness")).Should().Be(bitness);
        }
    }

    [Fact]
    public void The_missing_password_gate_runs_in_both_sequences_right_after_the_account_is_recovered()
    {
        var chain = PasswordFlagChain();
        ((string?)chain[0].Attribute("After")).Should().Be(RecoveryRows()[^1].Attribute("Action")!.Value);
        chain.Should().OnlyContain(f => (string?)f.Attribute("Sequence") == "both", "a silent install runs only the execute sequence");

        var flag = chain[^1];
        var location = RepoFiles.Installer("InstallLocation.wxs");
        foreach (var sequence in new[] { "InstallUISequence", "InstallExecuteSequence" })
        {
            var row = location.Descendants(Wix + sequence).Elements(Wix + "Custom")
                .Single(c => (string?)c.Attribute("Action") == "BlockMissingServicePassword");
            ((string?)row.Attribute("After")).Should().Be((string?)flag.Attribute("Action"));
            ((string?)row.Attribute("Condition")).Should().Be(Id(flag));
        }

        var error = (string)location.Descendants(Wix + "CustomAction")
            .Single(c => Id(c) == "BlockMissingServicePassword").Attribute("Error")!;
        error.Length.Should().BeLessThan(255, "CustomAction.Target is capped there (ICE03)");
    }

    // ─── Rollback of the data-folder grant ───────────────────────────────────────

    [Theory]
    [InlineData("WIX_UPGRADE_DETECTED", Recorded, null, @"CORP\other", Recorded)]
    [InlineData("Installed", Recorded, null, @"CORP\other", Recorded)]
    [InlineData("WIX_UPGRADE_DETECTED", Recorded, @"CORP\logon", @"CORP\other", Recorded)]
    // 1.15 and earlier record no account: the one the registered service logs on as, never the default.
    [InlineData("WIX_UPGRADE_DETECTED", null, @"CORP\svc", Default, @"CORP\svc")]
    [InlineData("WIX_UPGRADE_DETECTED", null, Default, @"CORP\other", Default)]
    [InlineData("WIX_UPGRADE_DETECTED", null, @"CORP\svc", @"corp\SVC", null)]
    [InlineData("WIX_UPGRADE_DETECTED", null, null, @"CORP\other", null)]
    [InlineData("WIX_UPGRADE_DETECTED", Recorded, null, Recorded, null)]
    [InlineData("WIX_UPGRADE_DETECTED", Recorded, null, @"corp\JENKINS-AGENT$", null)]
    [InlineData(null, null, @"CORP\svc", @"CORP\other", null)]
    public void A_failed_install_that_changed_the_account_gives_the_data_folder_back_to_the_previous_one(
        string? state, string? recorded, string? serviceLogon, string account, string? givenBack)
    {
        var props = new Dictionary<string, string>(StringComparer.Ordinal) { [Account] = account };
        if (serviceLogon is not null)
        {
            props["JAS_SERVICE_LOGON"] = serviceLogon;
        }

        if (state is not null)
        {
            props[state] = "1";
        }

        if (recorded is not null)
        {
            props["JAS_SVCACCOUNT_X64"] = recorded;
        }

        var rows = RepoFiles.Installer("InstallLocation.wxs").Descendants(Wix + "SetProperty")
            .Concat(RepoFiles.Installer("Package.wxs").Descendants(Wix + "SetProperty"))
            .Where(r => Id(r) == "JasPreviousServiceAccount")
            .ToList();
        rows.Should().HaveCount(Keys.Length + 1, "one row per recorded key, then the service's logon account");
        foreach (var row in rows.OrderBy(r => (string)r.Attribute("Action")! == "RecordPreviousAccountFromService"))
        {
            if (MsiCondition.Evaluate((string)row.Attribute("Condition")!, props))
            {
                props["JasPreviousServiceAccount"] = Format((string)row.Attribute("Value")!, props);
            }
        }

        var package = RepoFiles.Installer("Package.wxs");
        var custom = package.Descendants(Wix + "InstallExecuteSequence").Elements(Wix + "Custom")
            .Single(c => (string?)c.Attribute("Action") == "RollbackGrantDataAccess");
        var scheduled = MsiCondition.Evaluate((string)custom.Attribute("Condition")!, props);

        scheduled.Should().Be(givenBack is not null);
        if (givenBack is not null)
        {
            props["JasPreviousServiceAccount"].Should().Be(givenBack);
        }

        var action = package.Descendants(Wix + "CustomAction").Single(c => Id(c) == "RollbackGrantDataAccess");
        ((string?)action.Attribute("Execute")).Should().Be("rollback");
        ((string?)action.Attribute("Return")).Should().Be("ignore");
        ((string?)action.Attribute("ExeCommand")).Should().Contain("--account \"[JasPreviousServiceAccount]\"");
        package.Descendants(Wix + "InstallExecuteSequence").Elements(Wix + "Custom")
            .Single(c => (string?)c.Attribute("Action") == "GrantDataAccess")
            .Attribute("After")!.Value.Should().Be("RollbackGrantDataAccess", "in the rollback script before the grant runs");
    }

    private static readonly string[] PasswordFlags =
        ["FlagAccountNeedsPassword", "FlagServiceKept", "FlagMissingServicePassword"];

    // The password flags' rows: each After the one before.
    private static List<XElement> PasswordFlagChain()
    {
        var rows = RepoFiles.Installer("InstallLocation.wxs").Descendants(Wix + "SetProperty").ToList();
        var chain = PasswordFlags
            .Select(a => rows.Single(s => (string?)s.Attribute("Action") == a))
            .ToList();
        for (var i = 1; i < chain.Count; i++)
        {
            ((string?)chain[i].Attribute("After")).Should().Be((string?)chain[i - 1].Attribute("Action"));
        }

        return chain;
    }

    // ─── Simulation: AppSearch results, then the recovery rows in chain order, then the empty-value restore ───

    private static Dictionary<string, string> Run(string? incoming, Dictionary<string, string> found)
    {
        var props = new Dictionary<string, string>(found, StringComparer.Ordinal);
        if (incoming is not null)
        {
            props[Account] = incoming;
        }

        foreach (var row in RecoveryRows().Append(Restore()))
        {
            if (MsiCondition.Evaluate((string)row.Attribute("Condition")!, props))
            {
                props[Account] = Format((string)row.Attribute("Value")!, props);
            }
        }

        return props;
    }

    // Following the After chain forward from the gate. Fails if a recovery row is left off it.
    private static List<XElement> RecoveryRows()
    {
        var rows = RepoFiles.Installer("InstallLocation.wxs").Descendants(Wix + "SetProperty")
            .Where(s => Id(s) == Account)
            .ToList();

        var ordered = new List<XElement>();
        var previous = "BlockArchMigration";
        while (rows.SingleOrDefault(r => (string?)r.Attribute("After") == previous) is { } row)
        {
            ordered.Add(row);
            previous = (string)row.Attribute("Action")!;
        }

        ordered.Should().HaveCount(rows.Count, "every recovery row must sit on one After chain from BlockArchMigration");
        return ordered;
    }

    private static XElement Restore() =>
        RepoFiles.Installer("Package.wxs").Descendants(Wix + "SetProperty").Single(s => Id(s) == Account);

    // Whether an element sits between an <?if?> and its <?endif?> among its siblings.
    private static bool InsideConditional(XElement element)
    {
        var depth = 0;
        foreach (var pi in element.NodesBeforeSelf().OfType<XProcessingInstruction>())
        {
            depth += pi.Target switch { "if" or "ifdef" or "ifndef" => 1, "endif" => -1, _ => 0 };
        }

        return depth > 0;
    }

    // [PROP] substitution, with the define the restore row uses.
    private static string Format(string value, IReadOnlyDictionary<string, string> props) =>
        Regex.Replace(value.Replace("$(var.JasDefaultServiceAccount)", Default, StringComparison.Ordinal),
            @"\[([A-Za-z_][A-Za-z0-9_.]*)\]", m => props.GetValueOrDefault(m.Groups[1].Value, ""));

    private static string? Id(XElement e) => (string?)e.Attribute("Id");
}
