// Copyright (c) 2024 All rights reserved

using System.Diagnostics;
using FluentAssertions;
using Microsoft.Extensions.Logging;

namespace JenkinsAsService.Tests;

/// <summary>
/// The JVM report of <c>Logging:Level</c> <c>Verbose</c> (#190): the JVM's own lines, less the service's secrets.
/// </summary>
public class JavaReportTests
{
    private const string Planted = "PLANTED";

    private readonly CapturingLogger<JavaReportTests> _logger = new();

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
        JavaReport.RunAsync(launcher, agent, [], _logger, timeout ?? TimeSpan.FromSeconds(30),
            TestContext.Current.CancellationToken);

    [Fact]
    public async Task EveryLineIsLoggedAsTheJvmPrintsItSettingsFirst()
    {
        string[] settings = ["Property settings:", "    my.name = given by an option", "", "A heading of a later JDK:", "    new = 1"];
        string[] flags = ["[Global flags]", "ccstrlist OnError   = a command   {product} {command line}", "a new form of flag"];

        await Run(new Java(flags, settings), Agent());

        _logger.Messages.Should().Equal(
            "Java: Property settings:",
            "Java:     my.name = given by an option",
            "Java: A heading of a later JDK:",
            "Java:     new = 1",
            "Java: [Global flags]",
            "Java: ccstrlist OnError   = a command   {product} {command line}",
            "Java: a new form of flag");
        _logger.Entries.Should().OnlyContain(e => e.Level == LogLevel.Debug);
    }

    [Theory]
    [InlineData("JAVA_TOOL_OPTIONS", "-Xmx1g -agentlib:jdwp=transport=dt_socket,address=5005")]
    [InlineData("JAVA_TOOL_OPTIONS", "-agent'lib':jdwp=address=5005")]
    [InlineData("JDK_JAVA_OPTIONS", "@C:\\PLANTED.args")]
    [InlineData("_JAVA_OPTIONS", "\"-Xlog:gc:file=PLANTED\"")]
    public async Task AVariableWithAnOptionThatCouldDisturbTheAgentIsLeftOutAndNamed(string name, string value)
    {
        var agent = Agent();
        agent.Environment[name] = value;
        var java = new Java([], []);

        await Run(java, agent);

        java.StartInfo!.Environment.Should().NotContainKey(name);
        _logger.Messages.Should().Equal($"Java: the report was made without these agent JVM options: {name}");
    }

    [Fact]
    public async Task AServiceSecretIsRedactedWhereverItAppears()
    {
        await JavaReport.RunAsync(new Java([], ["Property settings:", "    java.home = C:\\PLANTED\\jdk"]), Agent(),
            [Planted], _logger, TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        _logger.Messages.Should().Contain("Java:     java.home = C:\\*****\\jdk");
    }

    [Fact]
    public void ItRunsWithTheAgentsJvmOptionsAndEnvironmentAndNothingAfterJar()
    {
        var agent = Agent("-Xmx1g", "--add-opens", "java.base/java.lang=ALL-UNNAMED");
        agent.Environment.Clear();
        agent.Environment["KEPT"] = "yes";

        var report = JavaReport.StartInfo(agent, out var leftOut);

        report.FileName.Should().Be("java.exe");
        report.WorkingDirectory.Should().Be("work");
        report.ArgumentList.Should().Equal("-Xmx1g", "--add-opens", "java.base/java.lang=ALL-UNNAMED",
            "-XX:+PrintFlagsFinal", "-XshowSettings:all", "-version");
        report.Environment.Should().ContainSingle().Which.Key.Should().Be("KEPT");
        leftOut.Should().BeEmpty();
    }

    [Theory]
    [InlineData("@C:\\data\\PLANTED.args")]
    [InlineData("-javaagent:C:\\a.jar=PLANTED")]
    [InlineData("-agentlib:jdwp=PLANTED")]
    [InlineData("-Xlog:gc:file=PLANTED")]
    [InlineData("-Xloggc:PLANTED")]
    [InlineData("-Dcom.sun.management.jmxremote.port=PLANTED")]
    [InlineData("-XX:OnOutOfMemoryError=PLANTED")]
    [InlineData("-XX:StartFlightRecording=filename=PLANTED")]
    [InlineData("-XX:ArchiveClassesAtExit=PLANTED")]
    [InlineData("-XX:VMOptionsFile=PLANTED")]
    public async Task AnOptionThatCouldDisturbTheAgentIsLeftOutAndNamed(string option)
    {
        var java = new Java([], []);

        await Run(java, Agent("-Xmx1g", option));

        java.StartInfo!.ArgumentList.Should().NotContain(option).And.Contain("-Xmx1g");
        _logger.Messages.Should().Equal($"Java: the report was made without these agent JVM options: {option}");
    }

    [Fact]
    public async Task AFailedRunIsOneWarningThatQuotesNothing()
    {
        await Run(new Java([], ["Unrecognized VM option 'PLANTED'"], exitCode: 1), Agent());

        _logger.Entries.Should().ContainSingle().Which.Should().Be((LogLevel.Warning,
            "The Java report could not be made: java.exe exited with code 1. The agent is not affected."));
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
        var run = JavaReport.RunAsync(launcher, Agent(), [], _logger, TimeSpan.FromSeconds(30), stopping.Token);

        await stopping.CancelAsync();
        await run;

        launcher.Started.Should().ContainSingle().Which.WasKilled.Should().BeTrue();
        _logger.Entries.Should().BeEmpty();
    }

    // Prints what it was given and exits.
    private sealed class Java(string[] output, string[] errors, int exitCode = 0) : IAgentProcessLauncher
    {
        public ProcessStartInfo? StartInfo { get; private set; }

        public IAgentProcess Start(ProcessStartInfo startInfo, Action<string> onOutputLine, AgentJobLimits? limits = null,
            Action<string>? onErrorLine = null)
        {
            StartInfo = startInfo;
            Array.ForEach(output, onOutputLine);
            Array.ForEach(errors, onErrorLine ?? onOutputLine);
            var process = new FakeAgentProcess();
            process.SignalExit(exitCode);
            return process;
        }
    }
}
