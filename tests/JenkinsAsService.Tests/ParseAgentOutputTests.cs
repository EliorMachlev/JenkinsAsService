// Copyright (c) 2024 All rights reserved
using FluentAssertions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NSubstitute;

namespace JenkinsAsService.Tests;

public class ParseAgentOutputTests
{
    private const string RawJavaOutput = "some raw java output";

    private readonly CapturingLogger<JenkinsAgentWorker> _logger = new();
    private readonly JenkinsAgentWorker _worker;

    public ParseAgentOutputTests() => _worker = CreateWorker(_logger, debugMode: true);

    /// <summary>
    /// A worker wired to substitutes and a capturing logger: these tests only drive <c>ParseAgentOutput</c>, so nothing
    /// beyond the logger and the settings participates.
    /// </summary>
    private static JenkinsAgentWorker CreateWorker(CapturingLogger<JenkinsAgentWorker> logger, bool debugMode)
    {
        // The worker asks the logger, not the start-up settings, whether Debug is on (Logging:Level is live).
        logger.MinimumLevel = debugMode ? LogLevel.Debug : LogLevel.Information;
        return new(logger,
            Options.Create(new ServiceSettings
            {
                Url = "https://jenkins:8443",
                Secret = "secret",
                Logging = new() { Level = debugMode ? ServiceLogLevel.Debug : ServiceLogLevel.Information }
            }),
            Substitute.For<IJarDownloader>(),
            Substitute.For<IConnectivityChecker>(),
            Substitute.For<ISecretResolver>(),
            Substitute.For<IAgentProcessLauncher>(),
            Substitute.For<IHostApplicationLifetime>(),
            new ServiceExitStatus());
    }

    /// <summary>Asserts one message at <paramref name="level"/> that contains <paramref name="expected"/>.</summary>
    private static void AssertLogged(CapturingLogger<JenkinsAgentWorker> logger, LogLevel level, string expected) =>
        logger.Entries.Should().ContainSingle(
            e => e.Level == level && e.Message.Contains(expected, StringComparison.Ordinal));

    /// <summary>Asserts that no message at any level that is on contains one of <paramref name="texts"/>.</summary>
    private static void AssertNotLogged(CapturingLogger<JenkinsAgentWorker> logger, params string[] texts) =>
        logger.Messages.Should().NotContain(m => texts.Any(t => m.Contains(t, StringComparison.Ordinal)));

    [Fact]
    public void Ignores_whitespace_lines()
    {
        _worker.ParseAgentOutput("   ");

        _logger.Entries.Should().BeEmpty();
    }

    [Theory]
    [InlineData("INFO: Connected to Jenkins", LogLevel.Information, "Connected to Jenkins")]
    [InlineData("WARNING: Connection lost", LogLevel.Warning, "Connection lost")]
    [InlineData("SEVERE: Fatal error", LogLevel.Error, "Fatal error")]
    // An agent JVM running under a German, Japanese or Chinese locale translates the level (#166).
    [InlineData("WARNUNG: Connection lost", LogLevel.Warning, "Connection lost")]
    [InlineData("SCHWERWIEGEND: Fatal error", LogLevel.Error, "Fatal error")]
    [InlineData("重大: Fatal error", LogLevel.Error, "Fatal error")]
    [InlineData("严重: Fatal error", LogLevel.Error, "Fatal error")]
    [InlineData("警告: Connection lost", LogLevel.Warning, "Connection lost")]
    public void The_java_log_prefix_selects_the_level(string line, LogLevel expectedLevel, string expectedText)
    {
        _worker.ParseAgentOutput(line);

        AssertLogged(_logger, expectedLevel, expectedText);
    }

    [Fact]
    public void Unprefixed_line_in_debug_mode_logs_as_Debug()
    {
        _worker.ParseAgentOutput(RawJavaOutput);

        AssertLogged(_logger, LogLevel.Debug, RawJavaOutput);
    }

    [Fact]
    public void Unprefixed_line_without_debug_mode_logs_as_Information()
    {
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput(RawJavaOutput);

        AssertLogged(logger, LogLevel.Information, RawJavaOutput);
    }

    [Theory]
    [InlineData("FINE: hudson.remoting frame sent")]
    [InlineData("CONFIG: logging configured")]
    public void A_fine_level_line_after_debug_is_turned_off_stays_at_Debug(string line)
    {
        // The JVM keeps the FINE logging configuration it started with when Logging:Level is turned off live.
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput(line);

        logger.Entries.Should().BeEmpty("Debug is off, and the line is not raised to a level that is on");

        logger.MinimumLevel = LogLevel.Debug;
        worker.ParseAgentOutput(line);
        logger.Entries.Should().ContainSingle().Which.Level.Should().Be(LogLevel.Debug);
    }

    [Fact]
    public void The_stack_trace_of_a_fine_record_stays_at_Debug_and_the_next_record_is_visible_again()
    {
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput(Header);
        worker.ParseAgentOutput("FINE: probe failed");
        worker.ParseAgentOutput("java.io.IOException: refused");
        worker.ParseAgentOutput("\tat hudson.remoting.Engine.run(Engine.java:1)");
        logger.Entries.Should().BeEmpty();

        worker.ParseAgentOutput(Header);
        worker.ParseAgentOutput("INFO: Connected");
        worker.ParseAgentOutput("java.io.IOException: shown");
        AssertLogged(logger, LogLevel.Information, "shown");
    }

    [Fact]
    public void A_plain_line_after_the_frames_ends_a_fine_records_stack_trace()
    {
        // A later printStackTrace outside java.util.logging must not be hidden under the last FINE record.
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput(Header);
        worker.ParseAgentOutput("FINE: probe failed");
        worker.ParseAgentOutput("java.io.IOException: refused");
        worker.ParseAgentOutput("\tat hudson.remoting.Engine.run(Engine.java:1)");
        worker.ParseAgentOutput("Agent discovery done");
        worker.ParseAgentOutput("java.io.IOException: after the record");
        worker.ParseAgentOutput("\tat hudson.remoting.Other.run(Other.java:2)");

        AssertLogged(logger, LogLevel.Information, "Agent discovery done");
        AssertLogged(logger, LogLevel.Information, "after the record");
        AssertLogged(logger, LogLevel.Information, "hudson.remoting.Other.run");
        AssertNotLogged(logger, "Engine.run");
    }

    [Fact]
    public void A_new_exception_right_after_the_frames_ends_a_fine_records_stack_trace()
    {
        // After a frame, only a frame, "Caused by:" or "Suppressed:" continues a trace; a bare throwable starts one.
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput(Header);
        worker.ParseAgentOutput("FINE: probe failed");
        worker.ParseAgentOutput("java.io.IOException: refused");
        worker.ParseAgentOutput("\tat hudson.remoting.Engine.run(Engine.java:1)");
        worker.ParseAgentOutput("Caused by: java.net.ConnectException: down");
        worker.ParseAgentOutput("\tat java.net.Socket.connect(Socket.java:1)");
        worker.ParseAgentOutput("java.lang.IllegalStateException: boom");
        worker.ParseAgentOutput("\tat hudson.remoting.Other.run(Other.java:2)");

        AssertLogged(logger, LogLevel.Information, "boom");
        AssertLogged(logger, LogLevel.Information, "hudson.remoting.Other.run");
        AssertNotLogged(logger, "Engine.run", "down", "Socket.connect");
    }

    [Fact]
    public void A_line_on_stdout_does_not_end_a_fine_record_on_stderr()
    {
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput(Header);
        worker.ParseAgentOutput("FINE: probe failed");
        worker.ParseAgentOutput("java.io.IOException: refused");
        worker.ParseAgentOutput("\tat hudson.remoting.Engine.run(Engine.java:1)");
        worker.ParseAgentStdout("printed by a plugin");
        worker.ParseAgentOutput("\tat hudson.remoting.Engine.loop(Engine.java:2)");

        AssertLogged(logger, LogLevel.Information, "printed by a plugin");
        AssertNotLogged(logger, "Engine.");
    }

    [Fact]
    public void A_multi_line_exception_message_keeps_its_fine_records_frames_at_Debug()
    {
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput(Header);
        worker.ParseAgentOutput("FINE: probe failed");
        worker.ParseAgentOutput("java.io.IOException: Server returned 403");
        worker.ParseAgentOutput("<html>denied</html>");
        worker.ParseAgentOutput("\tat hudson.remoting.Engine.run(Engine.java:1)");
        worker.ParseAgentOutput("\t... 3 more");

        AssertNotLogged(logger, "Engine.run", "3 more");
    }

    private const string Header = "Dec 09, 2026 10:00:00 AM hudson.remoting.jnlp.Main createEngine";

    [Fact]
    public void A_java_log_header_line_goes_to_Debug()
    {
        _worker.ParseAgentOutput(Header);

        AssertLogged(_logger, LogLevel.Debug, "hudson.remoting.jnlp.Main");
        _logger.Entries.Should().NotContain(e => e.Level == LogLevel.Information);
    }

    [Fact]
    public void A_java_log_header_line_is_not_logged_at_all_without_debug()
    {
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput(Header);
        worker.ParseAgentOutput("INFO: Connected");

        logger.Entries.Should().ContainSingle(
            "the record's message line is the one that is logged");
        AssertLogged(logger, LogLevel.Information, "Connected");
    }

    [Fact]
    public void A_stack_trace_line_without_debug_stays_visible()
    {
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput("\tat hudson.remoting.Engine.run(Engine.java:123)");

        AssertLogged(logger, LogLevel.Information, "hudson.remoting.Engine.run");
    }

    [Fact]
    public void Debug_turned_on_after_start_applies_to_raw_output()
    {
        // Started with Logging:Level off; LogLevelController has since lowered the level.
        var logger = new CapturingLogger<JenkinsAgentWorker>();
        var worker = CreateWorker(logger, debugMode: false);
        logger.MinimumLevel = LogLevel.Debug;

        worker.ParseAgentOutput(RawJavaOutput);

        AssertLogged(logger, LogLevel.Debug, RawJavaOutput);
    }
}
