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
    [InlineData("1m")]
    [InlineData("60s")]
    [InlineData("60000ms")]
    [InlineData("60000000000ns")]
    [InlineData("10M")]
    [InlineData("PT10M")]
    [InlineData("pt10m")]
    [InlineData("PT1M")]
    [InlineData("PT60S")]
    [InlineData("PT1M0.5S")]
    [InlineData("P1D")]
    [InlineData("P1DT2H")]
    [InlineData("PT0H1M")]
    [InlineData("999999999999999999d")]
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
    [InlineData("30s", "under a minute: the watchdog would count the give-up as a crash")]
    [InlineData("59s", "under a minute")]
    [InlineData("500ms", "under a minute")]
    [InlineData("59999ms", "under a minute")]
    [InlineData("1000000ns", "under a minute")]
    [InlineData("PT0.5S", "under a minute")]
    [InlineData("PT59S", "under a minute")]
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

    [Theory]
    [InlineData("tunnel.example.com:50000", "tunnel.example.com", 50000)]
    [InlineData(" tunnel.example.com: ", "tunnel.example.com", null)]
    [InlineData(":50000", "", 50000)]
    [InlineData("10.0.0.5:1", "10.0.0.5", 1)]
    [InlineData("[2001:db8::1]:65535", "2001:db8::1", 65535)]
    public void A_host_and_port_split_as_remoting_reads_them(string value, string host, int? port) =>
        AgentRemotingOptions.ParseHostPort(value).Should().Be(new AgentRemotingOptions.HostPort(host, port));

    [Theory]
    [InlineData("jenkins:50000", "jenkins", 50000)]
    [InlineData(" [::1]:50000 ", "::1", 50000)]
    public void The_direct_endpoint_probed_is_the_one_validated(string direct, string host, int port) =>
        JenkinsAgentWorker.DirectTarget(direct).Should().Be((host, port));

    [Fact]
    public void A_direct_endpoint_without_a_port_is_not_probed() =>
        FluentActions.Invoking(() => JenkinsAgentWorker.DirectTarget("jenkins:"))
            .Should().Throw<ArgumentException>().WithMessage($"*{ConfigKeys.Connection.DirectPath}*");

    [Fact]
    public void Custom_arguments_override_the_work_directory_options_last_one_winning()
    {
        var overrides = AgentRemotingOptions.OverridesIn(
        [
            "-workDir", "first", "-internalDir", "meta", "-jar-cache=cache", "-workDir", "second",
            "-failIfWorkDirIsMissing",
        ]);

        overrides.Should().Be(new AgentRemotingOptions.CustomOverrides("second", "meta", "cache", true));
    }

    [Theory]
    [InlineData(null, null, null)]
    [InlineData("D:/agent/work", "meta", "../cache")]
    [InlineData("work", ".", null)]
    [InlineData(null, "a-very-long-internal-folder-name-that-remoting-accepts-though-the-service-setting-does-not", null)]
    public void Usable_custom_work_directory_options_pass(string? workDir, string? internalDir, string? jarCache) =>
        AgentRemotingOptions.OverridesProblem(new AgentRemotingOptions.CustomOverrides(workDir, internalDir, jarCache, false))
            .Should().BeNull("remoting accepts them, so the service must too");

    [Theory]
    [InlineData(null, "a/b", null, "-internalDir")]
    [InlineData(null, @"C:\meta", null, "-internalDir")]
    [InlineData(null, "me\0ta", null, "-internalDir")]
    [InlineData("wo\0rk", null, null, "-workDir")]
    [InlineData("wo\trk", null, null, "-workDir")]
    [InlineData(null, null, "ca\0che", "-jar-cache")]
    public void A_malformed_custom_work_directory_option_is_refused_naming_the_setting_and_option(
        string? workDir, string? internalDir, string? jarCache, string option)
    {
        var problem = AgentRemotingOptions.OverridesProblem(
            new AgentRemotingOptions.CustomOverrides(workDir, internalDir, jarCache, false));

        problem.Should().NotBeNull().And.Contain(ConfigKeys.Agent.CustomArgumentsPath).And.Contain(option);
        problem.Should().NotContain("\0").And.NotContain("\t", "the value is not echoed");
    }

    [Fact]
    public void Custom_arguments_without_the_options_override_nothing()
    {
        AgentRemotingOptions.OverridesIn(["-disableHttpsCertValidation", "-workDir"])
            .Should().Be(new AgentRemotingOptions.CustomOverrides(null, null, null, false),
                "a trailing option with no value sets nothing");
    }
}
