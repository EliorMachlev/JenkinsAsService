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

    private readonly JavaReportFile _file = new();

    private ServiceSettings Settings => new() { Folders = { Data = _folder } };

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
        JavaReport.RunAsync(launcher, agent, _file, _folder, [], _logger, timeout ?? TimeSpan.FromSeconds(30),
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
            _file, _folder, [Planted], _logger, TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        Report.Should().Contain("    java.home = C:\\*****\\jdk");
    }

    [Fact]
    public async Task ASecretThatEndsInASpaceIsRedactedAtTheEndOfALine()
    {
        await JavaReport.RunAsync(new Java([], ["    my.name = PLANTED "]), Agent(),
            _file, _folder, [Planted + " "], _logger, TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        Report.Should().Equal("    my.name = *****");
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

    [Fact]
    public async Task AFailedRunIsOneWarningThatQuotesNothingAndLeavesNoReport()
    {
        File.WriteAllText(Path.Join(_folder, JavaReport.FileName), "an earlier start's");

        await Run(new Java([], ["Unrecognized VM option 'PLANTED'"], exitCode: 1), Agent());

        _logger.Entries.Should().ContainSingle().Which.Should().Be((LogLevel.Warning,
            "The Java report could not be made: java.exe exited with code 1. The agent is started without it."));
        File.Exists(Path.Join(_folder, JavaReport.FileName)).Should().BeFalse();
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
        var run = JavaReport.RunAsync(launcher, Agent(), _file, _folder, [], _logger, TimeSpan.FromSeconds(30), stopping.Token);

        await stopping.CancelAsync();
        await run;

        launcher.Started.Should().ContainSingle().Which.WasKilled.Should().BeTrue();
        _logger.Entries.Should().BeEmpty();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)] // the next start makes the next report
    public async Task ALevelChangedWhileJavaRunsLeavesNoReport(bool verboseAgain)
    {
        var java = new FakeAgentProcess();
        var launcher = new FakeAgentProcessLauncher();
        launcher.Enqueue(java);
        var run = Run(launcher, Agent());
        launcher.StartCount.Should().Be(1);

        _file.Delete(Settings, _logger);
        if (verboseAgain)
        {
            _file.Want();
        }

        java.SignalExit(0);
        await run;

        File.Exists(Path.Join(_folder, JavaReport.FileName)).Should().BeFalse();
        _logger.Entries.Should().BeEmpty();
    }

    [Fact]
    public async Task ALevelChangedBeforeTheReportStartsNoJavaAndVerboseAgainDoes()
    {
        var launcher = new FakeAgentProcessLauncher();
        _file.Delete(Settings, _logger);

        await Run(launcher, Agent());
        launcher.StartCount.Should().Be(0);

        _file.Want();
        await Run(new Java([], ["Property settings:"]), Agent());
        Report.Should().Equal("Property settings:");
    }

    [Fact]
    public async Task AReportThatCannotBeDeletedIsOneWarning()
    {
        var path = await WithAReportThatStays(() =>
        {
            _file.Delete(Settings, _logger);
            _file.Delete(Settings, _logger);
            return Task.CompletedTask;
        });

        var warning = _logger.Entries.Should().ContainSingle().Which;
        warning.Level.Should().Be(LogLevel.Warning);
        warning.Message.Should().Contain(path).And.Contain("could not be deleted");
    }

    [Fact]
    public async Task TheReportsJavaEndsWithTheService()
    {
        var launcher = new FakeAgentProcessLauncher();

        await Run(launcher, Agent(), TimeSpan.FromMilliseconds(1));

        launcher.LastLimits.Should().Be(AgentJobLimits.None with { EndWithService = true });
    }

    [Fact]
    public async Task AnEarlierReportThatStaysIsOneWarningAndNoJavaRuns()
    {
        var launcher = new FakeAgentProcessLauncher();

        var path = await WithAReportThatStays(() => Run(launcher, Agent()));

        launcher.StartCount.Should().Be(0);
        var warning = _logger.Entries.Should().ContainSingle().Which;
        warning.Level.Should().Be(LogLevel.Warning);
        warning.Message.Should().Contain(path).And.Contain("from an earlier start");
    }

    private async Task<string> WithAReportThatStays(Func<Task> act)
    {
        var path = Path.Join(_folder, JavaReport.FileName);
        await File.WriteAllTextAsync(path, "a report");
        if (OperatingSystem.IsWindows())
        {
            await using var open = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            await act();
        }
        else
        {
            // An open file can be deleted here; one in a read-only folder cannot.
            var mode = File.GetUnixFileMode(_folder);
            File.SetUnixFileMode(_folder, UnixFileMode.UserRead | UnixFileMode.UserExecute);
            try
            {
                await act();
            }
            finally
            {
                File.SetUnixFileMode(_folder, mode);
            }
        }

        return path;
    }

    // Prints what it was given and exits.
    private sealed class Java(string[] output, string[] errors, int exitCode = 0) : IAgentProcessLauncher
    {
        public IAgentProcess Start(ProcessStartInfo startInfo, Action<string> onOutputLine, AgentJobLimits? limits = null,
            Action<string>? onErrorLine = null)
        {
            Array.ForEach(output, onOutputLine);
            Array.ForEach(errors, onErrorLine ?? onOutputLine);
            var process = new FakeAgentProcess();
            process.SignalExit(exitCode);
            return process;
        }
    }
}
