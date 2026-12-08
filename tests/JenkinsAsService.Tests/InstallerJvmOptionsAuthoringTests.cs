// Copyright (c) 2024 All rights reserved
using System.Text.RegularExpressions;
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Static checks on how the agent JVM settings (issue #131) travel from the installer to the config: three
/// Secure properties with no default, collected on Advanced Options, forwarded by the bundle, and applied by
/// WriteAdvanced4 between the other merges and SetDataDir. Each command line is formatted the way msiexec
/// would and parsed by the real parser, like <see cref="InstallerVerificationAuthoringTests"/>.
/// </summary>
public class InstallerJvmOptionsAuthoringTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";
    private static readonly string[] Properties = ["JENKINS_MAX_HEAP", "JENKINS_EXIT_ON_OOM", "JENKINS_HEAP_DUMP_ON_OOM"];
    private const string Action = "WriteAdvanced4";

    [Fact]
    public void The_properties_are_secure_with_no_default_and_no_empty_value_restore()
    {
        var package = Load("Package.wxs");

        foreach (var name in Properties)
        {
            var property = package.Descendants(Wix + "Property").Single(p => Id(p) == name);
            ((string?)property.Attribute("Secure")).Should().Be("yes", $"{name} must survive the UI-to-execute handoff");
            property.Attribute("Value").Should().BeNull($"{name}: empty is the default (JVM heap default, box unticked)");
            package.Descendants(Wix + "SetProperty").Should().NotContain(s => Id(s) == name,
                "restoring a default onto an empty checkbox would make unticking impossible");
        }
    }

    [Fact]
    public void WriteAdvanced4_runs_on_a_fresh_install_in_the_merge_chain()
    {
        var rows = Load("Package.wxs").Descendants(Wix + "Custom").ToList();
        var row = rows.Single(c => (string?)c.Attribute("Action") == Action);

        ((string?)row.Attribute("After")).Should().Be("WriteAdvanced3");
        ((string?)row.Attribute("Condition")).Should().Be("NOT Installed AND NOT WIX_UPGRADE_DETECTED",
            "an upgrade keeps the existing config, and a repair must not rewrite it");
        ((string?)rows.Single(c => (string?)c.Attribute("Action") == "WriteAdvanced5").Attribute("After")).Should().Be(Action,
            "the write chain stays a single ordered line: WriteAdvanced5 (Jenkins:Service) follows, then SetDataDir");
    }

    [Fact]
    public void WriteAdvanced4_carries_every_property_quoted_and_maps_them_to_the_settings()
    {
        var command = Command(Action);
        foreach (var name in Properties)
        {
            command.Should().Contain($"\"[{name}]\"", "an unquoted empty property swallows the next flag");
        }

        var values = new Dictionary<string, string>
        {
            ["JENKINS_MAX_HEAP"] = "1g", ["JENKINS_EXIT_ON_OOM"] = "1", ["JENKINS_HEAP_DUMP_ON_OOM"] = "1"
        };
        var parsed = UpdateSecretCommand.ParseArgs(Split(Format(command, p => values.GetValueOrDefault(p, ""))));

        parsed.Should().NotBeNull();
        parsed!.Merge.Should().BeTrue();
        parsed.MaxHeap.Should().Be("1g");
        parsed.ExitOnOutOfMemory.Should().BeTrue();
        parsed.HeapDumpOnOutOfMemory.Should().BeTrue();
    }

    [Fact]
    public void An_untouched_wizard_leaves_the_heap_unset_and_both_switches_off()
    {
        var parsed = UpdateSecretCommand.ParseArgs(Split(Format(Command(Action), _ => "")));

        parsed.Should().NotBeNull();
        parsed!.MaxHeap.Should().BeNull("an empty heap is not applied, so the JVM default stays");
        parsed.ExitOnOutOfMemory.Should().BeFalse();
        parsed.HeapDumpOnOutOfMemory.Should().BeFalse();
    }

    [Fact]
    public void The_wizard_collects_them_on_Advanced_Options_inside_the_page()
    {
        var controls = Load("ConfigDialog.wxs").Descendants(Wix + "Dialog").Single(d => Id(d) == "AdvancedOptionsDlg")
            .Elements(Wix + "Control").ToList();

        var heap = controls.Single(c => (string?)c.Attribute("Property") == "JENKINS_MAX_HEAP");
        ((string?)heap.Attribute("Type")).Should().Be("Edit");

        foreach (var name in Properties.Skip(1))
        {
            var box = controls.Single(c => (string?)c.Attribute("Property") == name);
            ((string?)box.Attribute("Type")).Should().Be("CheckBox");
            ((string?)box.Attribute("CheckBoxValue")).Should().Be("1", "ParseBool reads 1 as true and empty as false");
        }

        // The page is full; every control must still sit between the banner line and the bottom line.
        var bottom = (int)controls.Single(c => Id(c) == "BottomLine").Attribute("Y")!;
        foreach (var control in controls.Where(c => (string?)c.Attribute("Type") is "Edit" or "CheckBox" or "Text" or "RadioButtonGroup"
                                                   && Id(c) is not ("Title" or "Description")))
        {
            var y = (int)control.Attribute("Y")!;
            var height = (int)control.Attribute("Height")!;
            (y + height).Should().BeLessThanOrEqualTo(bottom, Id(control));
            y.Should().BeGreaterThan(44, Id(control));
        }
    }

    [Fact]
    public void The_bundle_forwards_all_three()
    {
        var forwarded = Load(Path.Combine("..", "JenkinsAsService.Bundle", "Bundle.wxs")).DescendantNodes()
            .OfType<XProcessingInstruction>()
            .Single(pi => pi.Target == "define" && pi.Data.TrimStart().StartsWith("JasForwardedSettings", StringComparison.Ordinal))
            .Data.Split('=', 2)[1].Split(';').Select(s => s.Trim());

        forwarded.Should().Contain(Properties);
    }

    // ─── Helpers ───

    private static string Command(string action) =>
        (string)Load("Package.wxs").Descendants(Wix + "CustomAction").Single(c => Id(c) == action).Attribute("ExeCommand")!;

    private static string? Id(XElement e) => (string?)e.Attribute("Id");

    private static string Format(string command, Func<string, string> value) =>
        Regex.Replace(command, @"\[([A-Za-z_][A-Za-z0-9_.]*)\]", m => value(m.Groups[1].Value));

    // Enough of CommandLineToArgvW for these command lines: no backslashes before quotes occur in them, so a quote
    // only toggles quoting, and a quoted empty string is an argument.
    private static string[] Split(string commandLine)
    {
        var args = new List<string>();
        var current = new System.Text.StringBuilder();
        var inQuotes = false;
        var started = false;
        foreach (var c in commandLine)
        {
            if (c == '"')
            {
                inQuotes = !inQuotes;
                started = true;
            }
            else if (char.IsWhiteSpace(c) && !inQuotes)
            {
                if (started)
                {
                    args.Add(current.ToString());
                    current.Clear();
                    started = false;
                }
            }
            else
            {
                current.Append(c);
                started = true;
            }
        }

        if (started)
        {
            args.Add(current.ToString());
        }

        return [.. args];
    }

    private static XDocument Load(string file)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.GetFullPath(Path.Join(dir.FullName, "src", "JenkinsAsService.Installer", file));
            if (File.Exists(candidate))
            {
                return XDocument.Load(candidate);
            }
        }

        throw new FileNotFoundException($"Could not find {file} relative to src/JenkinsAsService.Installer above the test binary.");
    }
}
