// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// The value rules behind Agent:InternalDir, Agent:NoReconnectAfter and Connection:Tunnel. Each mirrors what
/// agent.jar accepts (jenkinsci/remoting WorkDirManager, DurationStyle, HostPort): a value passed here and then
/// refused by the agent shows only as a crash loop.
/// </summary>
public sealed class AgentRemotingOptionsTests
{
    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    [InlineData("remoting")]
    [InlineData("agent-meta_1.0")]
    [InlineData(" remoting ")]
    public void Valid_internal_dirs(string? value) =>
        AgentRemotingOptions.IsValidInternalDir(value).Should().BeTrue();

    [Theory]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("...")]
    [InlineData("a/b")]
    [InlineData(@"a\b")]
    [InlineData(@"C:\meta")]
    [InlineData("has space")]
    [InlineData("ümlaut")]
    public void Invalid_internal_dirs(string value) =>
        AgentRemotingOptions.IsValidInternalDir(value).Should().BeFalse();

    [Fact]
    public void An_internal_dir_is_at_most_64_characters()
    {
        AgentRemotingOptions.IsValidInternalDir(new string('a', 64)).Should().BeTrue();
        AgentRemotingOptions.IsValidInternalDir(new string('a', 65)).Should().BeFalse();
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("10m")]
    [InlineData("+10m")]
    [InlineData("2h")]
    [InlineData("1d")]
    [InlineData("30s")]
    [InlineData("500ms")]
    [InlineData("1000000ns")]
    [InlineData("10M")]
    [InlineData("PT10M")]
    [InlineData("pt10m")]
    [InlineData("P1D")]
    [InlineData("P1DT2H")]
    [InlineData("PT0.5S")]
    public void Valid_durations(string? value) =>
        AgentRemotingOptions.IsValidNoReconnectAfter(value).Should().BeTrue();

    [Theory]
    [InlineData("600", "a bare number is milliseconds to remoting")]
    [InlineData("0s", "zero would bail out at once")]
    [InlineData("-10m", "negative")]
    [InlineData("10us", "remoting knows no us suffix")]
    [InlineData("10µs", "remoting's own suffix pattern cannot match µs")]
    [InlineData("10min", "three-letter unit")]
    [InlineData("10 m", "space")]
    [InlineData("P", "ISO with no amount")]
    [InlineData("PT", "ISO with no amount")]
    [InlineData("PT0S", "zero")]
    [InlineData("-PT10M", "negative")]
    [InlineData("soon", "not a duration")]
    public void Invalid_durations(string value, string because) =>
        AgentRemotingOptions.IsValidNoReconnectAfter(value).Should().BeFalse(because);

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("tunnel.example.com:50000")]
    [InlineData("tunnel.example.com:")]
    [InlineData(":50000")]
    [InlineData("10.0.0.5:50000")]
    [InlineData("[::1]:50000")]
    [InlineData(" host:1 ")]
    [InlineData("host:65535")]
    public void Valid_tunnels(string? value) =>
        AgentRemotingOptions.IsValidTunnel(value).Should().BeTrue();

    [Theory]
    [InlineData("host", "no colon: remoting throws")]
    [InlineData(":", "both halves missing")]
    [InlineData("host:0", "port 0")]
    [InlineData("host:65536", "port out of range")]
    [InlineData("host:http", "named port")]
    [InlineData("host:-1", "negative port")]
    [InlineData("[::1]", "bracketed host needs a port")]
    [InlineData("[::1]:", "bracketed host needs a port")]
    [InlineData("[nope]:1", "not an IPv6 address")]
    [InlineData("::1:50000", "unbracketed IPv6")]
    [InlineData("bad host:1", "space in host")]
    public void Invalid_tunnels(string value, string because) =>
        AgentRemotingOptions.IsValidTunnel(value).Should().BeFalse(because);
}
