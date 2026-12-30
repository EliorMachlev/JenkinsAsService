// Copyright (c) 2024 All rights reserved

using System.Net;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>The route to <c>Inbound:Direct</c>, read from the agent's own flags (#191).</summary>
public class AgentDirectRouteTests
{
    private static readonly string[] Proxied = ["-Dhttp.proxyHost=proxy.corp", "-Dhttp.proxyPort=3128"];

    private static AgentDirectRoute Resolve(string[] jvm, string[]? remoting = null, string? passed = null,
        string host = "agents.corp", IWebProxy? system = null) =>
        AgentDirectRoute.Resolve(jvm, remoting ?? [], passed, host, 50000, system ?? new WebProxy());

    [Fact]
    public void WithoutProxyFlagsTheAgentConnectsStraight() =>
        Resolve(["-Xmx512m"], passed: "u:p").ProxyHost.Should().BeNull();

    [Fact]
    public void AnHttpProxyIsAskedOnItsPort()
    {
        var route = Resolve(Proxied, passed: "u:p");

        route.ProxyHost.Should().Be("proxy.corp");
        route.ProxyPort.Should().Be(3128);
        route.ProxyCredentials.Should().Be("u:p");
    }

    [Theory]
    [InlineData("-Dhttp.proxyHost=p")]
    [InlineData("-Dhttp.proxyHost=p", "-Dhttp.proxyPort=none")]
    public void ThePortDefaultsTo80(params string[] jvm) => Resolve(jvm).ProxyPort.Should().Be(80);

    [Fact]
    public void TheLastOfARepeatedFlagWins() =>
        Resolve([.. Proxied, "-Dhttp.proxyHost=other"]).ProxyHost.Should().Be("other");

    [Fact]
    public void ASocksProxyIsNotUsedByRemoting() =>
        Resolve(["-DsocksProxyHost=socks.corp", "-DsocksProxyPort=1080"]).ProxyHost.Should().BeNull();

    [Theory]
    [InlineData("*.corp", "agents.corp", true)]
    [InlineData("jenkins|agents.corp", "agents.corp", true)]
    [InlineData("other.corp", "agents.corp", false)]
    [InlineData("[::1]", "::1", true)]
    public void ABypassedHostIsReachedStraight(string entries, string host, bool straight) =>
        (Resolve([.. Proxied, "-Dhttp.nonProxyHosts=" + entries], host: host).ProxyHost is null).Should().Be(straight);

    [Theory]
    [InlineData("localhost")]
    [InlineData("127.0.0.1")]
    public void LoopbackIsBypassedByTheJvmsDefault(string host) =>
        Resolve(Proxied, host: host).ProxyHost.Should().BeNull();

    [Fact]
    public void ABypassEntryWithAPortAppliesToEveryPort()
    {
        // The JVM's nonProxyHosts has no ports, so the agent bypasses the proxy for 50000 as well.
        var settings = new ServiceSettings
        {
            Url = "https://jenkins.corp:8443",
            Proxy = { Url = "http://proxy.corp:3128", Bypass = ["agents.corp:8443"], ForAgent = true },
        };
        var plan = AgentProxyJvmOptions.Build(settings, false, "data", null, false);

        Resolve([.. plan.Arguments]).ProxyHost.Should().BeNull();
        Resolve([.. plan.Arguments], host: "elsewhere.corp").ProxyHost.Should().Be("proxy.corp");
    }

    [Theory]
    [InlineData("-proxyCredentials", "own:pw")]
    [InlineData("-proxyCredentials=own:pw")]
    public void CredentialsInRemotingArgumentsWin(params string[] remoting) =>
        Resolve([.. Proxied, "-DproxyCredentials=jvm:pw"], remoting, "passed:pw").ProxyCredentials.Should().Be("own:pw");

    [Theory]
    [InlineData("true", "sys.corp")]
    [InlineData("false", null)]
    public void TheMachinesProxyIsUsedWhenTheJvmIsToldTo(string value, string? expected) =>
        Resolve(["-Djava.net.useSystemProxies=" + value], system: new WebProxy("http://sys.corp:8080"))
            .ProxyHost.Should().Be(expected);
}
