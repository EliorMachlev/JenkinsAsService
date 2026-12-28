// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// The argument walk and run prologue shared by <c>grant-data-access</c> and <c>configure-recovery</c>, and the two
/// error messages every CLI parser reports.
/// </summary>
[Collection(ConsoleCapture.Name)]
public class CliOptionParserTests
{
    private const string Verb = "verb";
    private const string Sentinel = "s3cr3t-SENTINEL";
    private static readonly CliAliases Aliases = new(["--alpha", "--beta"]);

    private static (IReadOnlyDictionary<string, string>? Values, string? Error) Parse(params string[] args) =>
        CliOptionParser.ParseValues(args, Verb, Aliases, "--alpha", "--beta");

    [Fact]
    public void EachOptionTakesTheNextArgumentAndTheLastOccurrenceWins()
    {
        var (values, error) = Parse(Verb, "--alpha", "1", "--beta", "2", "--alpha", "3");

        error.Should().BeNull();
        values.Should().BeEquivalentTo(new Dictionary<string, string> { ["--alpha"] = "3", ["--beta"] = "2" });
    }

    [Fact]
    public void AliasesResolveToTheLongOptionAndTheVerbIsSkippedAnywhere()
    {
        var (values, error) = Parse("--a", "1", Verb, "--b", "2");

        error.Should().BeNull();
        values.Should().BeEquivalentTo(new Dictionary<string, string> { ["--alpha"] = "1", ["--beta"] = "2" });
    }

    [Fact]
    public void AValueThatReadsLikeAnOptionIsStillTheValue()
    {
        Parse("--alpha", "--beta").Values!["--alpha"].Should().Be("--beta");
    }

    [Fact]
    public void AnOptionWithNoValueAfterItIsNamed()
    {
        Parse(Verb, "--beta", "2", "--a").Error.Should().Be("Error: --alpha requires a value.");
    }

    [Fact]
    public void AnUnrecognisedArgumentIsReportedByPositionNotEchoed()
    {
        var (values, error) = Parse(Verb, "--alpha", "1", Sentinel);

        values.Should().BeNull();
        error.Should().Be("Error: argument 3 is not a recognised option.");
    }

    [Fact]
    public void NoOptionsParseToNoValues()
    {
        var (values, error) = Parse(Verb);

        error.Should().BeNull();
        values.Should().BeEmpty();
    }

    [Fact]
    public void HelpPrintsTheUsageAndRunsNothing()
    {
        var ran = false;

        var (code, stdout, stderr) = Capture(() => CliOptionParser.RunParsed(
            [Verb, "--help"], "USAGE", _ => "parse error", e => e, _ => { ran = true; return 7; }));

        code.Should().Be(0);
        stdout.Should().Contain("USAGE");
        stderr.Should().BeEmpty();
        ran.Should().BeFalse();
    }

    [Fact]
    public void AParseErrorGoesToStderrAndExits1WithoutRunning()
    {
        var ran = false;

        var (code, _, stderr) = Capture(() => CliOptionParser.RunParsed(
            [Verb], "USAGE", _ => "Error: nope", e => e, _ => { ran = true; return 7; }));

        code.Should().Be(1);
        stderr.Should().Contain("Error: nope");
        ran.Should().BeFalse();
    }

    [Fact]
    public void AParsedCommandLineRunsAndItsExitCodeIsReturned()
    {
        var (code, _, stderr) = Capture(() => CliOptionParser.RunParsed(
            [Verb, "--alpha", "1"], "USAGE", Parse, p => p.Error, p => p.Values!["--alpha"] == "1" ? 7 : 8));

        code.Should().Be(7);
        stderr.Should().BeEmpty();
    }

    [Fact]
    public void TheValueOfAFreeFormOptionIsNotTakenForAHelpRequest()
    {
        var (code, _, _) = Capture(() => CliOptionParser.RunParsed(
            [Verb, "--alpha", "--help"], "USAGE", Parse, p => p.Error, _ => 7, arg => arg == "--alpha"));

        code.Should().Be(7);
    }

    private static (int Code, string Stdout, string Stderr) Capture(Func<int> action)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var originalOut = Console.Out;
        var originalError = Console.Error;
        Console.SetOut(stdout);
        Console.SetError(stderr);
        try
        {
            return (action(), stdout.ToString(), stderr.ToString());
        }
        finally
        {
            Console.SetOut(originalOut);
            Console.SetError(originalError);
        }
    }
}
