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

    private readonly ILogger<JenkinsAgentWorker> _logger = Substitute.For<ILogger<JenkinsAgentWorker>>();
    private readonly JenkinsAgentWorker _worker;

    public ParseAgentOutputTests() => _worker = CreateWorker(_logger, debugMode: true);

    /// <summary>
    /// A worker wired entirely to substitutes: these tests only drive <c>ParseAgentOutput</c>, so nothing
    /// beyond the logger and the settings participates.
    /// </summary>
    private static JenkinsAgentWorker CreateWorker(ILogger<JenkinsAgentWorker> logger, bool debugMode)
    {
        // The worker asks the logger, not the start-up settings, whether Debug is on (Logging:DebugMode is live).
        logger.IsEnabled(LogLevel.Debug).Returns(debugMode);
        return new(logger,
            Options.Create(new ServiceSettings
            {
                Connection = new() { Url = "https://jenkins:8443" },
                Secret = new() { Value = "secret" },
                Logging = new() { DebugMode = debugMode }
            }),
            Substitute.For<IJarDownloader>(),
            Substitute.For<IConnectivityChecker>(),
            Substitute.For<ISecretResolver>(),
            Substitute.For<IAgentProcessLauncher>(),
            Substitute.For<IHostApplicationLifetime>(),
            new ServiceExitStatus());
    }

    /// <summary>
    /// Asserts one log call at <paramref name="level"/> whose rendered state contains <paramref name="expected"/>.
    /// <para>
    /// ILogger&lt;T&gt; has a single generic <c>Log</c> method, so every assertion needs the same five-argument
    /// matcher; spelling it out per test buried the one line that differs. The null-guard on the state object
    /// is what the matcher needs to be honest — a null state should fail to match, not throw.
    /// </para>
    /// </summary>
    private static void AssertLogged(ILogger<JenkinsAgentWorker> logger, LogLevel level, string expected) =>
        logger.Received().Log(
            level,
            Arg.Any<EventId>(),
            Arg.Is<object>(state => state != null && state.ToString()!.Contains(expected, StringComparison.Ordinal)),
            Arg.Any<Exception?>(),
            Arg.Any<Func<object, Exception?, string>>());

    [Fact]
    public void Ignores_whitespace_lines()
    {
        _worker.ParseAgentOutput("   ");

        _logger.ReceivedCalls().Should().BeEmpty();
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
        var logger = Substitute.For<ILogger<JenkinsAgentWorker>>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput(RawJavaOutput);

        AssertLogged(logger, LogLevel.Information, RawJavaOutput);
    }

    [Theory]
    [InlineData("FINE: hudson.remoting frame sent")]
    [InlineData("CONFIG: logging configured")]
    public void A_fine_level_line_after_debug_is_turned_off_stays_at_Debug(string line)
    {
        // The JVM keeps the FINE logging configuration it started with when Logging:DebugMode is turned off live.
        var logger = Substitute.For<ILogger<JenkinsAgentWorker>>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput(line);

        logger.DidNotReceive().Log(LogLevel.Information, Arg.Any<EventId>(), Arg.Any<object>(), Arg.Any<Exception?>(),
            Arg.Any<Func<object, Exception?, string>>());
        AssertLogged(logger, LogLevel.Debug, line[(line.IndexOf(": ", StringComparison.Ordinal) + 2)..]);
    }

    [Fact]
    public void The_stack_trace_of_a_fine_record_stays_at_Debug_and_the_next_record_is_visible_again()
    {
        var logger = Substitute.For<ILogger<JenkinsAgentWorker>>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput(Header);
        worker.ParseAgentOutput("FINE: probe failed");
        worker.ParseAgentOutput("java.io.IOException: refused");
        worker.ParseAgentOutput("\tat hudson.remoting.Engine.run(Engine.java:1)");
        logger.DidNotReceive().Log(LogLevel.Information, Arg.Any<EventId>(), Arg.Any<object>(), Arg.Any<Exception?>(),
            Arg.Any<Func<object, Exception?, string>>());

        worker.ParseAgentOutput(Header);
        worker.ParseAgentOutput("INFO: Connected");
        worker.ParseAgentOutput("java.io.IOException: shown");
        AssertLogged(logger, LogLevel.Information, "shown");
    }

    [Fact]
    public void A_plain_line_after_the_frames_ends_a_fine_records_stack_trace()
    {
        // A later printStackTrace outside java.util.logging must not be hidden under the last FINE record.
        var logger = Substitute.For<ILogger<JenkinsAgentWorker>>();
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
        logger.DidNotReceive().Log(LogLevel.Information, Arg.Any<EventId>(),
            Arg.Is<object>(state => state != null && state.ToString()!.Contains("Engine.run", StringComparison.Ordinal)),
            Arg.Any<Exception?>(), Arg.Any<Func<object, Exception?, string>>());
    }

    [Fact]
    public void A_new_exception_right_after_the_frames_ends_a_fine_records_stack_trace()
    {
        // After a frame, only a frame, "Caused by:" or "Suppressed:" continues a trace; a bare throwable starts one.
        var logger = Substitute.For<ILogger<JenkinsAgentWorker>>();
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
        logger.DidNotReceive().Log(LogLevel.Information, Arg.Any<EventId>(),
            Arg.Is<object>(state => state != null && (state.ToString()!.Contains("Engine.run", StringComparison.Ordinal)
                || state.ToString()!.Contains("down", StringComparison.Ordinal)
                || state.ToString()!.Contains("Socket.connect", StringComparison.Ordinal))),
            Arg.Any<Exception?>(), Arg.Any<Func<object, Exception?, string>>());
    }

    [Fact]
    public void A_line_on_stdout_does_not_end_a_fine_record_on_stderr()
    {
        var logger = Substitute.For<ILogger<JenkinsAgentWorker>>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput(Header);
        worker.ParseAgentOutput("FINE: probe failed");
        worker.ParseAgentOutput("java.io.IOException: refused");
        worker.ParseAgentOutput("\tat hudson.remoting.Engine.run(Engine.java:1)");
        worker.ParseAgentStdout("printed by a plugin");
        worker.ParseAgentOutput("\tat hudson.remoting.Engine.loop(Engine.java:2)");

        AssertLogged(logger, LogLevel.Information, "printed by a plugin");
        logger.DidNotReceive().Log(LogLevel.Information, Arg.Any<EventId>(),
            Arg.Is<object>(state => state != null && state.ToString()!.Contains("Engine.", StringComparison.Ordinal)),
            Arg.Any<Exception?>(), Arg.Any<Func<object, Exception?, string>>());
    }

    [Fact]
    public void A_multi_line_exception_message_keeps_its_fine_records_frames_at_Debug()
    {
        var logger = Substitute.For<ILogger<JenkinsAgentWorker>>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput(Header);
        worker.ParseAgentOutput("FINE: probe failed");
        worker.ParseAgentOutput("java.io.IOException: Server returned 403");
        worker.ParseAgentOutput("<html>denied</html>");
        worker.ParseAgentOutput("\tat hudson.remoting.Engine.run(Engine.java:1)");
        worker.ParseAgentOutput("\t... 3 more");

        logger.DidNotReceive().Log(LogLevel.Information, Arg.Any<EventId>(),
            Arg.Is<object>(state => state != null && (state.ToString()!.Contains("Engine.run", StringComparison.Ordinal)
                || state.ToString()!.Contains("3 more", StringComparison.Ordinal))),
            Arg.Any<Exception?>(), Arg.Any<Func<object, Exception?, string>>());
    }

    private const string Header = "Dec 09, 2026 10:00:00 AM hudson.remoting.jnlp.Main createEngine";

    [Fact]
    public void A_java_log_header_line_goes_to_Debug()
    {
        _worker.ParseAgentOutput(Header);

        AssertLogged(_logger, LogLevel.Debug, "hudson.remoting.jnlp.Main");
        _logger.DidNotReceive().Log(LogLevel.Information, Arg.Any<EventId>(), Arg.Any<object>(), Arg.Any<Exception?>(),
            Arg.Any<Func<object, Exception?, string>>());
    }

    [Fact]
    public void A_java_log_header_line_is_not_logged_at_all_without_debug()
    {
        var logger = Substitute.For<ILogger<JenkinsAgentWorker>>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput(Header);
        worker.ParseAgentOutput("INFO: Connected");

        logger.ReceivedCalls().Count(c => c.GetMethodInfo().Name == nameof(ILogger.Log)).Should().Be(1,
            "the record's message line is the one that is logged");
        AssertLogged(logger, LogLevel.Information, "Connected");
    }

    [Fact]
    public void A_stack_trace_line_without_debug_stays_visible()
    {
        var logger = Substitute.For<ILogger<JenkinsAgentWorker>>();
        var worker = CreateWorker(logger, debugMode: false);

        worker.ParseAgentOutput("\tat hudson.remoting.Engine.run(Engine.java:123)");

        AssertLogged(logger, LogLevel.Information, "hudson.remoting.Engine.run");
    }

    [Fact]
    public void Debug_turned_on_after_start_applies_to_raw_output()
    {
        // Started with Logging:DebugMode off; LogLevelController has since lowered the level.
        var logger = Substitute.For<ILogger<JenkinsAgentWorker>>();
        var worker = CreateWorker(logger, debugMode: false);
        logger.IsEnabled(LogLevel.Debug).Returns(true);

        worker.ParseAgentOutput(RawJavaOutput);

        AssertLogged(logger, LogLevel.Debug, RawJavaOutput);
    }
}
