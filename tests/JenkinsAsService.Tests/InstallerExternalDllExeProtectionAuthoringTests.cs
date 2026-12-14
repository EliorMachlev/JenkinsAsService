// Copyright (c) 2024 All rights reserved
using System.Text.RegularExpressions;
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Static checks on the wizard's process-mitigation authoring: the SeedEdep* rows in Package.wxs and
/// the Next-button Publish rows on AdvancedOptionsDlg in ConfigDialog.wxs.
/// <para>
/// No MSI is built or installed here - the dialog is never drawn by a <c>/quiet</c> CI job either, which is
/// why this exists. Instead the authored conditions are read out of the .wxs and evaluated with a small
/// evaluator for the subset of Windows Installer condition syntax they use (<c>NOT</c>/<c>AND</c>/<c>OR</c>,
/// parentheses, <c>=</c>/<c>&lt;&gt;</c> against string literals, bare-property truthiness), then the
/// wizard is simulated: seed, optionally let the "operator" change the controls, press Next. What this
/// does NOT prove is that msiexec runs the rows the way the table says - only that the table says the
/// right thing for all eight masks.
/// </para>
/// </summary>
public class InstallerExternalDllExeProtectionAuthoringTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";

    private const string Edep = "JENKINS_EDEP";
    private const string Mode = "JENKINS_EDEP_MODE";
    private static readonly string[] Boxes = ["JENKINS_EDEP_REMOTE", "JENKINS_EDEP_LOWLABEL", "JENKINS_EDEP_SYS32"];

    public static TheoryData<string> AllMasks => new() { "000", "001", "010", "011", "100", "101", "110", "111" };

    // ─── Command-line pass-through in a full-UI install (finding: Next overwrote it) ───

    [Theory]
    [MemberData(nameof(AllMasks))]
    public void A_mask_passed_on_the_command_line_survives_the_wizard(string mask)
    {
        var props = Seed(Named(mask));

        props[Mode].Should().Be(mask == "111" ? "Full" : "Custom");
        for (var i = 0; i < Boxes.Length; i++)
        {
            IsSet(props, Boxes[i]).Should().Be(mask[i] == '1', $"{Boxes[i]} shows digit {i} of {mask}");
        }

        PressNext(props);

        props[Edep].Should().Be(Named(mask));
    }

    [Theory]
    [InlineData("blocklowlabeldlls,preferSystem32Dlls", "011")]   // either separator, any case
    [InlineData("BlockRemoteDlls,BlockLowLabelDlls", "110")]
    [InlineData("off", "000")]
    [InlineData("PreferSystem32Dlls, BlockLowLabelDlls", "011")]  // a set: any order
    [InlineData("preferSystem32Dlls,blockRemoteDlls", "101")]
    [InlineData("BlockLowLabelDlls, BlockRemoteDlls", "110")]
    [InlineData("PreferSystem32Dlls, BlockLowLabelDlls, BlockRemoteDlls", "111")]
    public void Other_spellings_of_a_valid_value_also_survive_the_wizard(string incoming, string mask)
    {
        var props = Seed(incoming);
        PressNext(props);

        props[Edep].Should().Be(Named(mask));
    }

    [Theory]
    [InlineData(null)]       // not passed at all
    [InlineData("")]         // passed empty - restored to the default before CostFinalize
    public void With_nothing_passed_the_wizard_starts_at_Full_with_every_box_ticked(string? incoming)
    {
        var props = Seed(incoming);

        props[Mode].Should().Be("Full");
        Boxes.Should().OnlyContain(b => IsSet(props, b));

        PressNext(props);
        props[Edep].Should().Be("All");
    }

    [Fact]
    public void Choosing_Custom_and_touching_nothing_still_installs_all_three()
    {
        // The defect: the boxes used to start cleared, so Custom + Next silently installed 000.
        var props = Seed(null);
        props[Mode] = "Custom";

        PressNext(props);

        props[Edep].Should().Be("All");
    }

    [Theory]
    [MemberData(nameof(AllMasks))]
    public void Every_mask_is_reachable_by_ticking_boxes_in_Custom(string mask)
    {
        var props = Seed(null);
        props[Mode] = "Custom";
        for (var i = 0; i < Boxes.Length; i++)
        {
            // An MSI checkbox writes its CheckBoxValue when ticked and removes the property when cleared.
            if (mask[i] == '1')
            {
                props[Boxes[i]] = "1";
            }
            else
            {
                props.Remove(Boxes[i]);
            }
        }

        PressNext(props);

        props[Edep].Should().Be(Named(mask));
    }

    [Theory]
    [InlineData("Off")]
    [InlineData("BlockLowLabelDlls, PreferSystem32Dlls")]
    public void Going_back_to_Full_writes_all_three_whatever_the_boxes_show(string incoming)
    {
        var props = Seed(incoming);
        props[Mode] = "Full";

        PressNext(props);

        props[Edep].Should().Be("All");
    }

    [Theory]
    [InlineData("Full")]
    [InlineData("011")]                                     // an earlier build's digits
    [InlineData("PreferSystem32Dlls ,BlockLowLabelDlls")]   // valid to the service, but spaced unlike either form
    [InlineData("BlockRemote")]
    public void A_malformed_value_does_not_preselect_Custom(string incoming)
    {
        // Explicit equality over the valid strings: anything else matches nothing.
        var props = Seed(incoming);

        props[Mode].Should().Be("Full");
        Boxes.Should().OnlyContain(b => IsSet(props, b));
    }

    // ─── Shape of the authoring the simulation relies on ───

    [Fact]
    public void Seeding_rows_are_ui_sequence_only_and_run_before_CostFinalize()
    {
        // /qn and /passive execute no UI sequence: the property must reach WriteAdvanced3 untouched there.
        var seeds = SeedRows();

        // JENKINS_EDEP three times: a reversed pair rewritten in canonical order before the boxes read it.
        seeds.Select(s => (string)s.Attribute("Id")!).Should().BeEquivalentTo([Edep, Edep, Edep, Mode, .. Boxes]);
        seeds.Should().OnlyContain(s => (string?)s.Attribute("Sequence") == "ui");
        seeds.Should().OnlyContain(s => s.Attribute("After") == null);

        // The mode is derived from the boxes, so the boxes must be seeded first: a Before chain ending at
        // CostFinalize, with the mode row last.
        ((string)seeds[^1].Attribute("Id")!).Should().Be(Mode);
        ((string?)seeds[^1].Attribute("Before")).Should().Be("CostFinalize");
    }

    [Fact]
    public void Every_seeding_condition_fits_the_sequence_table_column()
    {
        // InstallUISequence.Condition holds 255 characters; a longer one is an ICE03 overflow. The mode row
        // once enumerated all ten non-All values in one 478-character condition.
        foreach (var row in SeedRows())
        {
            ((string)row.Attribute("Condition")!).Length.Should().BeLessThanOrEqualTo(255,
                (string?)row.Attribute("Action"));
        }
    }

    [Fact]
    public void JENKINS_EDEP_stays_Secure_with_its_empty_value_restore()
    {
        var package = RepoFiles.Installer("Package.wxs");

        var property = package.Descendants(Wix + "Property").Single(p => (string?)p.Attribute("Id") == Edep);
        ((string?)property.Attribute("Secure")).Should().Be("yes");

        var restore = package.Descendants(Wix + "SetProperty").Single(
            s => (string?)s.Attribute("Id") == Edep && s.Attribute("Action") is null);
        ((string?)restore.Attribute("Sequence")).Should().Be("both");
        ((string?)restore.Attribute("Condition")).Should().Be($"NOT {Edep}");
    }

    [Fact]
    public void The_checkboxes_have_no_Property_row_so_a_cleared_digit_can_render_cleared()
    {
        RepoFiles.Installer("Package.wxs").Descendants(Wix + "Property")
            .Select(p => (string?)p.Attribute("Id"))
            .Should().NotIntersectWith(Boxes);
    }

    [Fact]
    public void The_advanced_merge_still_runs_on_fresh_install_only()
    {
        var row = RepoFiles.Installer("Package.wxs").Descendants(Wix + "Custom")
            .Single(c => (string?)c.Attribute("Action") == "WriteAdvanced3");

        ((string?)row.Attribute("Condition")).Should().Be("NOT Installed AND NOT WIX_UPGRADE_DETECTED");
    }

    [Fact]
    public void Every_scriptable_JENKINS_property_is_in_the_installation_guide()
    {
        // JENKINS_EDEP was the one silent-install property the guide's tables left out. The radio and the
        // checkboxes are wizard controls, not settings: JENKINS_EDEP is what a script passes.
        var guide = File.ReadAllText(RepoFiles.Find("docs", "installation.html"));

        var missing = RepoFiles.Installer("Package.wxs").Descendants(Wix + "Property")
            .Select(p => (string)p.Attribute("Id")!)
            .Where(id => id.StartsWith("JENKINS_", StringComparison.Ordinal) && id != Mode && !Boxes.Contains(id))
            .Where(id => !guide.Contains($"<td><code>{id}</code></td>", StringComparison.Ordinal));

        missing.Should().BeEmpty();
    }

    // ─── Simulation ───

    private static Dictionary<string, string> Seed(string? incoming)
    {
        var props = new Dictionary<string, string>(StringComparer.Ordinal) { [Mode] = "Full" };
        if (incoming is not null)
        {
            props[Edep] = incoming;
        }

        // The empty-value restore (Sequence="both", NOT JENKINS_EDEP), then the UI seeding rows in their
        // scheduled (Before-chain) order. The seeding conditions are order-independent with respect to the
        // restore, which the "" case above exercises.
        if (!IsSet(props, Edep))
        {
            props[Edep] = "All";
        }

        foreach (var row in SeedRows())
        {
            if (MsiCondition.Evaluate((string)row.Attribute("Condition")!, props))
            {
                props[(string)row.Attribute("Id")!] = (string)row.Attribute("Value")!;
            }
        }

        return props;
    }

    private static void PressNext(Dictionary<string, string> props)
    {
        var next = RepoFiles.Installer("ConfigDialog.wxs").Descendants(Wix + "Dialog")
            .Single(d => (string?)d.Attribute("Id") == "AdvancedOptionsDlg")
            .Elements(Wix + "Control").Single(c => (string?)c.Attribute("Id") == "Next");

        var rows = next.Elements(Wix + "Publish")
            .Where(p => p.Attribute("Property") is not null)
            .OrderBy(p => int.Parse((string)p.Attribute("Order")!, System.Globalization.CultureInfo.InvariantCulture))
            .ToList();
        rows.Should().NotBeEmpty();

        foreach (var row in rows)
        {
            var condition = (string?)row.Attribute("Condition") ?? "1";
            if (MsiCondition.Evaluate(condition, props))
            {
                props[(string)row.Attribute("Property")!] = Format((string)row.Attribute("Value")!, props);
            }
        }
    }

    // A digit mask (BlockRemoteDlls, BlockLowLabelDlls, PreferSystem32Dlls) as the value the service reads.
    private static string Named(string mask) =>
        new ExternalDllExeProtectionMask(mask[0] == '1', mask[1] == '1', mask[2] == '1').ToString();

    // The seeding rows in the order Windows Installer runs them: following the Before chain back from the
    // row scheduled before CostFinalize. Fails if the chain is broken or a row is left out of it.
    private static List<XElement> SeedRows()
    {
        var rows = RepoFiles.Installer("Package.wxs").Descendants(Wix + "SetProperty")
            .Where(s => ((string?)s.Attribute("Action"))?.StartsWith("SeedEdep", StringComparison.Ordinal) == true)
            .ToList();

        var ordered = new List<XElement>();
        var next = "CostFinalize";
        while (rows.SingleOrDefault(r => (string?)r.Attribute("Before") == next) is { } row)
        {
            ordered.Insert(0, row);
            next = (string)row.Attribute("Action")!;
        }

        ordered.Should().HaveCount(rows.Count, "every SeedEdep row must sit on one Before chain ending at CostFinalize");
        return ordered;
    }

    // [PROP] substitution - all the Formatted syntax the Next rows use.
    private static string Format(string value, IReadOnlyDictionary<string, string> props) =>
        Regex.Replace(value, @"\[([A-Za-z_][A-Za-z0-9_.]*)\]", m => props.GetValueOrDefault(m.Groups[1].Value, ""));

    private static bool IsSet(IReadOnlyDictionary<string, string> props, string name) =>
        !string.IsNullOrEmpty(props.GetValueOrDefault(name));}
