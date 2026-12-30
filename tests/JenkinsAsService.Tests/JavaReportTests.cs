// Copyright (c) 2024 All rights reserved

using System.Diagnostics;
using FluentAssertions;
using Microsoft.Extensions.Logging;

namespace JenkinsAsService.Tests;

/// <summary>
/// The JVM report of <c>Logging:Level</c> <c>Verbose</c> (#190): the JVM's own lines, less the service's secrets.
/// </summary>
public sealed class JavaReportTests : IDisposable
{
    private const string Planted = "PLANTED";

    private readonly string _folder = Directory.CreateTempSubdirectory("java-report-").FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private readonly CapturingLogger<JavaReportTests> _logger = new();

    private string[] Report => File.ReadAllLines(Path.Join(_folder, JavaReport.FileName));

    private static ProcessStartInfo Agent(params string[] jvmOptions)
    {
        var agent = new ProcessStartInfo("java.exe") { WorkingDirectory = "work" };
        foreach (var argument in jvmOptions.Concat(["-jar", "agent.jar", "-secret", Planted]))
        {
            agent.ArgumentList.Add(argument);
        }

        return agent;
    }

    private Task Run(IAgentProcessLauncher launcher, ProcessStartInfo agent, TimeSpan? timeout = null) =>
        JavaReport.RunAsync(launcher, agent, _folder, [], _logger, timeout ?? TimeSpan.FromSeconds(30),
            TestContext.Current.CancellationToken);

    [Fact]
    public async Task EveryLineIsWrittenAsTheJvmPrintsItSettingsFirst()
    {
        string[] settings = ["Property settings:", "    my.name = given by an option", "", "A heading of a later JDK:", "    new = 1"];
        string[] flags = ["[Global flags]", "ccstrlist OnError   = a command   {product} {command line}", "a new form of flag"];

        await Run(new Java(flags, settings), Agent());

        Report.Should().Equal(
            "Property settings:",
            "    my.name = given by an option",
            "A heading of a later JDK:",
            "    new = 1",
            "[Global flags]",
            "ccstrlist OnError   = a command   {product} {command line}",
            "a new form of flag");
        _logger.Entries.Should().ContainSingle("the service log only names the file").Which.Message.Should().Contain(JavaReport.FileName);
    }

    [Fact]
    public async Task AServiceSecretIsRedactedWhereverItAppears()
    {
        await JavaReport.RunAsync(new Java([], ["Property settings:", "    java.home = C:\\PLANTED\\jdk"]), Agent(),
            _folder, [Planted], _logger, TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        Report.Should().Contain("    java.home = C:\\*****\\jdk");
    }

    [Fact]
    public void ItRunsWithTheAgentsJvmOptionsAndEnvironmentAndNothingAfterJar()
    {
        var agent = Agent("-Xmx1g", "--add-opens", "java.base/java.lang=ALL-UNNAMED");
        agent.Environment.Clear();
        agent.Environment["KEPT"] = "yes";

        var report = JavaReport.StartInfo(agent);

        report.FileName.Should().Be("java.exe");
        report.WorkingDirectory.Should().Be("work");
        report.ArgumentList.Should().Equal("-Xmx1g", "--add-opens", "java.base/java.lang=ALL-UNNAMED",
            "-XX:+PrintFlagsFinal", "-XshowSettings:all", "-version");
        report.Environment.Should().ContainSingle().Which.Key.Should().Be("KEPT");
    }

    [Theory]
    [InlineData("-Xlog:gc", null)]
    [InlineData("-Xlog:gc*,safepoint:file=gc.log:none:filecount=1", "gc.log")]
    [InlineData("-Xlog:gc:gc.log", "gc.log")]
    [InlineData("-Xlog::file=gc.log", "gc.log")]
    [InlineData("-Xlog:gc:file=C:\\logs\\gc.log:time", "C:\\logs\\gc.log")]
    [InlineData("-Xlog:gc:file=\"C:\\my logs\\gc.log\":time", "C:\\my logs\\gc.log")]
    [InlineData("-Xloggc:C:\\logs\\gc.log", "C:\\logs\\gc.log")]
    [InlineData("-Xmx1g", null)]
    public void TheFileOfAJvmLoggingOptionIsFound(string option, string? file) =>
        JavaReport.LogFileIn(option).Should().Be(file);

    [Fact]
    public async Task TheEarlierJvmLogIsKeptBeforeJavaReplacesIt()
    {
        var log = Path.Join(_folder, "gc.log");
        File.WriteAllText(log, "last run\nPLANTED\n");
        // Two options for one file: it is kept once.
        var agent = Agent("-Xlog:gc:file=gc.log:none:filecount=1", "-Xlog:safepoint:file=gc.log");
        agent.WorkingDirectory = _folder;

        await JavaReport.RunAsync(new Java([], [], onStart: () => File.WriteAllText(log, "report")), agent, _folder, [Planted],
            _logger, TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        Report.Should().EndWith(["last run", "*****"]).And.ContainSingle(l => l == "last run");
    }

    [Fact]
    public async Task OnlyTheEndOfALongJvmLogIsKeptFromAWholeLine()
    {
        File.WriteAllText(Path.Join(_folder, "gc.log"),
            "first\n" + new string('x', JavaReport.JvmLogTailBytes) + "\nlast\n");
        var agent = Agent("-Xloggc:gc.log");
        agent.WorkingDirectory = _folder;

        await Run(new Java([], []), agent);

        Report.Should().HaveCount(3).And.EndWith("last");
    }

    [Fact]
    public async Task TheEarlierJvmLogIsKeptWhenJavaFails()
    {
        File.WriteAllText(Path.Join(_folder, "gc.log"), "last run\n");
        var agent = Agent("-Xloggc:gc.log");
        agent.WorkingDirectory = _folder;

        await Run(new Java([], [], exitCode: 1), agent);

        Report.Should().EndWith("last run");
    }

    [Fact]
    public async Task AJvmLogThatCannotBeReadStopsTheReport()
    {
        using var held = new FileStream(Path.Join(_folder, "gc.log"), FileMode.Create, FileAccess.Write, FileShare.None);
        var agent = Agent("-Xloggc:gc.log");
        agent.WorkingDirectory = _folder;
        var launcher = new FakeAgentProcessLauncher();

        await Run(launcher, agent);

        launcher.StartCount.Should().Be(0);
        _logger.Entries.Should().ContainSingle().Which.Level.Should().Be(LogLevel.Warning);
    }

    [Fact]
    public async Task AFailedRunIsOneWarningThatQuotesNothing()
    {
        await Run(new Java([], ["Unrecognized VM option 'PLANTED'"], exitCode: 1), Agent());

        _logger.Entries.Should().ContainSingle().Which.Should().Be((LogLevel.Warning,
            "The Java report could not be made: java.exe exited with code 1. The agent is started without it."));
    }

    [Fact]
    public async Task AJavaThatHangsIsKilled()
    {
        var launcher = new FakeAgentProcessLauncher();

        await Run(launcher, Agent(), TimeSpan.FromMilliseconds(50));

        launcher.Started.Should().ContainSingle().Which.WasKilled.Should().BeTrue();
        _logger.Entries.Should().ContainSingle().Which.Level.Should().Be(LogLevel.Warning);
    }

    [Fact]
    public async Task AStoppingServiceKillsItWithoutAWarning()
    {
        var launcher = new FakeAgentProcessLauncher();
        using var stopping = new CancellationTokenSource();
        var run = JavaReport.RunAsync(launcher, Agent(), _folder, [], _logger, TimeSpan.FromSeconds(30), stopping.Token);

        await stopping.CancelAsync();
        await run;

        launcher.Started.Should().ContainSingle().Which.WasKilled.Should().BeTrue();
        _logger.Entries.Should().BeEmpty();
    }

    // Prints what it was given and exits.
    private sealed class Java(string[] output, string[] errors, int exitCode = 0, Action? onStart = null) : IAgentProcessLauncher
    {
        public IAgentProcess Start(ProcessStartInfo startInfo, Action<string> onOutputLine, AgentJobLimits? limits = null,
            Action<string>? onErrorLine = null)
        {
            onStart?.Invoke();
            Array.ForEach(output, onOutputLine);
            Array.ForEach(errors, onErrorLine ?? onOutputLine);
            var process = new FakeAgentProcess();
            process.SignalExit(exitCode);
            return process;
        }
    }
}
