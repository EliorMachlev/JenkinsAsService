// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class JavaLogHeaderTests
{
    [Theory]
    [InlineData("Dec 09, 2026 10:00:00 AM hudson.remoting.jnlp.Main createEngine")]
    [InlineData("Dec 09, 2026 1:02:03 PM org.jenkinsci.remoting.engine.WorkDirManager initializeWorkDir")]
    [InlineData("Dec 09, 2026 10:00:00 AM hudson.remoting.Engine")] // no source method: the logger name
    [InlineData("Dec 09, 2026 10:00:00 AM hudson.remoting.Engine$1 lambda$run$0")]
    [InlineData("09.12.2026 22:15:01 hudson.remoting.Launcher main")] // a 24-hour locale
    [InlineData("dic 09, 2026 10:00:00 A. M. hudson.remoting.Launcher main")] // a two-token AM/PM marker
    public void A_simple_formatter_header_is_recognised(string line)
    {
        JavaLogHeader.Matches(line).Should().BeTrue();
    }

    [Theory]
    [InlineData("INFO: Connected")]
    [InlineData("\tat hudson.remoting.Engine.run(Engine.java:123)")] // a stack-trace frame
    [InlineData("java.io.IOException: Connection refused")]
    [InlineData("Caused by: java.net.ConnectException: Connection refused")]
    [InlineData("Agent discovery successful")]
    [InlineData("Connected to jenkins.example.com")] // a dotted name but no time
    [InlineData("10:00:00")]
    public void Other_output_is_not_a_header(string line)
    {
        JavaLogHeader.Matches(line).Should().BeFalse();
    }
}
