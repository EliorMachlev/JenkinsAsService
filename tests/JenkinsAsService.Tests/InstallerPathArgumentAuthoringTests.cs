// Copyright (c) 2024 All rights reserved
using System.Text.RegularExpressions;
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Paths on the installer's EXE custom-action command lines. Each is spliced between quotes, where a '"' in the value
/// ends the argument and a trailing '\' escapes the closing quote, swallowing the next option into the path. A
/// directory property always ends in '\', so it is passed as <c>"[DIR]\"</c> (the doubled backslash reads as one);
/// a typed path is either the last argument, where update-secret repairs the stray quote, or refused with either
/// character by a launch condition before anything runs.
/// </summary>
[Collection(ConsoleCollection.Name)]
public class InstallerPathArgumentAuthoringTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";

    // --option "[PROPERTY]", or --option "[PROPERTY]\" for a directory property.
    private static readonly Regex QuotedProperty =
        new(@"(--[a-z-]+) ""\[([A-Z0-9_]+)\](\\?)""", RegexOptions.CultureInvariant);

    private sealed record Argument(string Action, string Verb, string Option, string Property, bool DoubledBackslash, bool Last);

    private static XDocument Package() => RepoFiles.Installer("Package.wxs");

    private static IEnumerable<Argument> Arguments()
    {
        foreach (var action in Package().Descendants(Wix + "CustomAction").Where(c => c.Attribute("ExeCommand") is not null))
        {
            var command = ((string)action.Attribute("ExeCommand")!).TrimEnd();
            var verb = command.Split(' ')[0];
            foreach (Match m in QuotedProperty.Matches(command))
            {
                yield return new Argument((string)action.Attribute("Id")!, verb, m.Groups[1].Value, m.Groups[2].Value,
                    m.Groups[3].Length > 0, m.Index + m.Length == command.Length);
            }
        }
    }

    private static HashSet<string> DirectoryProperties() =>
        [.. Directory.GetFiles(Path.GetDirectoryName(RepoFiles.Find("src", "JenkinsAsService.Installer", "Package.wxs"))!, "*.wxs")
            .SelectMany(f => XDocument.Load(f).Descendants())
            .Where(e => e.Name == Wix + "Directory" || e.Name == Wix + "StandardDirectory")
            .Select(d => (string)d.Attribute("Id")!)];

    // A path option is one whose parser repairs the installer's stray trailing quote, so the list follows the
    // parser instead of being restated here.
    private static bool IsPathOption(string option)
    {
        const string Value = "agent";
        var original = Console.Error;
        Console.SetError(TextWriter.Null);
        try
        {
            var state = UpdateSecretCommand.ParseArgs([UpdateSecretCommand.Name, "--silent", "--merge", option, Value + "\""]);
            return state is not null && (typeof(UpdateSecretCommand.ParseState).GetFields()
                .Any(f => f.FieldType == typeof(string) && (string?)f.GetValue(state) == Value)
                || typeof(ConfigMergeFields).GetProperties()
                    .Any(p => p.PropertyType == typeof(string) && (string?)p.GetValue(state.Fields) == Value));
        }
        finally
        {
            Console.SetError(original);
        }
    }

    [Fact]
    public void Exactly_the_directory_properties_are_passed_with_the_doubled_backslash()
    {
        var directories = DirectoryProperties();
        directories.Should().Contain("DATAFOLDER");

        foreach (var argument in Arguments())
        {
            argument.DoubledBackslash.Should().Be(directories.Contains(argument.Property),
                $"{argument.Action} passes {argument.Property}: a directory property ends in a backslash, a typed value does not");
        }
    }

    [Fact]
    public void Every_typed_path_before_the_last_argument_is_refused_with_a_quote_or_a_trailing_backslash()
    {
        var paths = Arguments().Where(a => a.Verb == UpdateSecretCommand.Name && IsPathOption(a.Option)).ToList();
        paths.Select(a => a.Property).Should().Contain(
            ["DATAFOLDER", "JENKINS_JAVA_PATH", "JENKINS_JAR_CACHE", "JENKINS_TEMP_DIR", "JENKINS_HOME_DIR",
             "JENKINS_CA_CERTIFICATE", "JENKINS_REMOTING_LOG", "JENKINS_LOGGING_CONFIG"],
            "the parser is what says which options are paths, so it must still find the known ones");

        var conditions = Package().Descendants(Wix + "Launch").Select(l => (string)l.Attribute("Condition")!).ToList();
        foreach (var path in paths.Where(a => !a.DoubledBackslash && !a.Last))
        {
            conditions.Should().Contain(c => c.StartsWith("Installed OR NOT (", StringComparison.Ordinal)
                                             && c.Contains($"{path.Property} >< JAS_DOUBLE_QUOTE", StringComparison.Ordinal)
                                             && c.Contains($"{path.Property} >> \"\\\"", StringComparison.Ordinal),
                $"{path.Action} passes {path.Property} quoted, before its last argument");
        }
    }
}
