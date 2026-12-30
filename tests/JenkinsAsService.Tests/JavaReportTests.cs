// Copyright (c) 2024 All rights reserved

using System.Diagnostics;
using FluentAssertions;
using Microsoft.Extensions.Logging;

namespace JenkinsAsService.Tests;

/// <summary>
/// The JVM report of <c>Logging:Level</c> <c>Verbose</c> (#190). The JVM prints the value of every option it was
/// given, so most of these check what does not reach the log.
/// </summary>
public class JavaReportTests
{
    private const string Planted = "PLANTED";

    // As Java 21 prints them, cut down.
    private static readonly string[] Settings =
    [
        "NOTE: Picked up JAVA_TOOL_OPTIONS: -Dfrom.variable=PLANTED",
        "VM settings:",
        "    Max. Heap Size: 300.00M",
        "",
        "Property settings:",
        "    foo.path = a",
        "        PLANTED",
        "    java.given = PLANTED",
        "    java.library.path = /usr/lib64",
        "        /lib64",
        "    java.vendor.password = PLANTED",
        "    java.version = 21.0.13.1",
        "PLANTED, the second line of a value",
        "        PLANTED, the third",
        "    proxyCredentials = user:PLANTED",
        "",
        "Locale settings summary:",
        "    default locale = English",
        "",
        "openjdk version \"21.0.13.1\" 2026-11-17",
    ];

    private static readonly string[] Flags =
    [
        "[Global flags]",
        "    ccstr CompilationMode                          = default                      {product} {default}",
        "    ccstr HeapDumpPath                             =                           {manageable} {default}",
        "   size_t MaxHeapSize                              = 314572800                    {product} {command line}",
        "ccstrlist OnOutOfMemoryError                       = echo PLANTED                 {product} {command line}",
        "     bool UseG1GC                                  = true                         {product} {ergonomic}",
        "   double Odd                                      = PLANTED                      {product} {default}",
        "    uintx OldJava                                 := 42                                  {product}",
        "     bool OldJavaDefault                           = false                               {product}",
        "ccstrlist OldJavaText                             := PLANTED                             {product}",
    ];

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
    public async Task TheReportListsSettingsAndFlagsWithoutAnyValueAnOptionGave()
    {
        await Run(new Java(Flags, Settings), Agent("-Djava.given=" + Planted));

        _logger.Messages.Should().Equal(
            "Java: [VM settings]",
            "Java:   Max. Heap Size: 300.00M",
            "Java: [Property settings]",
            "Java:   foo.path=*****",
            "Java:   java.given=*****",
            "Java:   java.library.path=/usr/lib64",
            "Java:     /lib64",
            "Java:   java.vendor.password=*****",
            "Java:   java.version=21.0.13.1",
            "Java:   proxyCredentials=*****",
            "Java: [Locale settings summary]",
            "Java:   default locale = English",
            "Java: [JVM flags]",
            "Java:   CompilationMode=default (default)",
            "Java:   HeapDumpPath= (default)",
            "Java:   MaxHeapSize=314572800 (command line)",
            "Java:   OnOutOfMemoryError=***** (command line)",
            "Java:   UseG1GC=true (ergonomic)",
            "Java:   OldJava=42 (changed)",
            "Java:   OldJavaDefault=false (default)",
            "Java:   OldJavaText=***** (changed)");
        _logger.Entries.Should().OnlyContain(e => e.Level == LogLevel.Debug);
    }

    // The JVM removes quotes anywhere in an option, the name included.
    [Theory]
    [InlineData("-Xmx1g -Djava.given=PLANTED")]
    [InlineData("-Xmx1g \"-Djava.given=PLANTED\"")]
    [InlineData("-D'java.given'=PLANTED")]
    [InlineData("-Dja\"va.gi\"ven=PLANTED")]
    public async Task APropertySetThroughAnEnvironmentVariableIsHidden(string options)
    {
        var agent = Agent();
        agent.Environment["JAVA_TOOL_OPTIONS"] = options;

        await Run(new Java([], ["Property settings:", "    java.given = PLANTED"]), agent);

        _logger.Messages.Should().Equal("Java: [Property settings]", "Java:   java.given=*****");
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

        _logger.Messages.Should().Contain("Java:   java.home=C:\\*****\\jdk");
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
    [InlineData("@C:\\data\\PLANTED.args", "@*****")]
    [InlineData("-javaagent:C:\\a.jar=PLANTED", "-javaagent:*****")]
    [InlineData("-agentlib:jdwp=PLANTED", "-agentlib:*****")]
    [InlineData("-Xlog:gc:file=PLANTED", "-Xlog:*****")]
    [InlineData("-Xloggc:PLANTED", "-Xloggc:*****")]
    [InlineData("-Dcom.sun.management.jmxremote.port=PLANTED", "-Dcom.sun.management.jmxremote.port=*****")]
    [InlineData("-XX:OnOutOfMemoryError=PLANTED", "-XX:OnOutOfMemoryError=*****")]
    [InlineData("-XX:StartFlightRecording=filename=PLANTED", "-XX:StartFlightRecording=*****")]
    [InlineData("-XX:ArchiveClassesAtExit=PLANTED", "-XX:ArchiveClassesAtExit=*****")]
    [InlineData("-XX:VMOptionsFile=PLANTED", "-XX:VMOptionsFile=*****")]
    public async Task AnOptionThatCouldDisturbTheAgentIsLeftOutAndNamed(string option, string shown)
    {
        var java = new Java([], []);

        await Run(java, Agent("-Xmx1g", option));

        java.StartInfo!.ArgumentList.Should().NotContain(option).And.Contain("-Xmx1g");
        _logger.Messages.Should().Equal($"Java: the report was made without these agent JVM options: {shown}");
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
