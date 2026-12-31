// Copyright (c) 2024 All rights reserved

using System.Net;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>The route to <c>Inbound:Direct</c>, read from the agent's own flags (#191).</summary>
public class AgentDirectRouteTests
{
    private static readonly string[] Proxied = ["-Dhttp.proxyHost=proxy.corp", "-Dhttp.proxyPort=3128"];

    private static AgentDirectRoute Resolve(string[] jvm, string[]? remoting = null, string? passed = null,
        string host = "agents.corp", IWebProxy? system = null, Dictionary<string, string?>? environment = null,
        string workDirectory = "") =>
        AgentDirectRoute.Resolve(jvm, remoting ?? [], workDirectory, environment ?? [], passed, host, 50000, system ?? new WebProxy());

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

    [Theory]
    [InlineData("-proxyCredentials", "@proxy.args", "own:pw")]
    [InlineData("@proxy.args", null, "-proxyCredentials", "own:pw")]
    public void AnArgumentFileIsReadAsAgentJarReadsIt(string first, string? second, params string[] lines)
    {
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            File.WriteAllLines(Path.Combine(folder.FullName, "proxy.args"), lines);

            Resolve(Proxied, second is null ? [first] : [first, second], workDirectory: folder.FullName)
                .ProxyCredentials.Should().Be("own:pw");
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("-proxyCredentials", "u:p")]
    [InlineData("-proxyCredentials=u:p", null)]
    [InlineData("-proxyCredentials", "@missing.args")]
    [InlineData("@missing.args", null)]
    public void OnlyCredentialsInsideAnArgumentFileNeedPassingOn(string first, string? second) =>
        AgentDirectRoute.CredentialsInAtFile(second is null ? [first] : [first, second], Path.GetTempPath())
            .Should().BeNull();

    [Fact]
    public void AnArgumentFileThatCannotBeReadIsNotSentAsCredentials() =>
        Resolve(Proxied, ["-proxyCredentials", "@missing.args"], workDirectory: Path.GetTempPath())
            .ProxyCredentials.Should().BeNull();

    private static Dictionary<string, string?> Env(string httpProxy, string? noProxy = null, string noProxyName = "no_proxy")
    {
        var environment = new Dictionary<string, string?> { ["http_proxy"] = httpProxy };
        if (noProxy is not null)
        {
            environment[noProxyName] = noProxy;
        }

        return environment;
    }

    [Fact]
    public void TheHttpProxyVariableIsUsedWhenTheJvmHasNoProxy()
    {
        var route = Resolve([], passed: "u:p", environment: Env("http://env.corp:3128"));

        route.ProxyHost.Should().Be("env.corp");
        route.ProxyPort.Should().Be(3128);
        route.ProxyCredentials.Should().Be("u:p");
    }

    [Fact]
    public void TheJvmsProxyWinsOverTheVariable() =>
        Resolve(Proxied, environment: Env("http://env.corp:3128")).ProxyHost.Should().Be("proxy.corp");

    [Fact]
    public void AHostTheJvmBypassesDoesNotUseTheVariable() =>
        Resolve(["-Dhttp.nonProxyHosts=*.corp"], environment: Env("http://env.corp:3128")).ProxyHost.Should().BeNull();

    [Theory]
    [InlineData("env.corp:3128")] // no scheme: java.net.URL refuses it
    [InlineData("socks://env.corp:1080")]
    [InlineData("")]
    public void AVariableRemotingCannotUseIsIgnored(string value) =>
        Resolve([], environment: Env(value)).ProxyHost.Should().BeNull();

    [Theory]
    [InlineData("no_proxy")]
    [InlineData("NO_PROXY")]
    public void NoProxyExemptsTheHost(string name) =>
        Resolve([], environment: Env("http://env.corp:3128", "other,.corp", name)).ProxyHost.Should().BeNull();

    [Theory]
    [InlineData(null, "localhost", true)]
    [InlineData(null, "127.0.0.1", true)]
    [InlineData(null, "::1", true)]
    [InlineData(null, "agents.corp", false)]
    [InlineData("a.corp, *.corp", "agents.corp", true)]
    [InlineData("a.corp|agents.corp", "agents.corp", true)]
    [InlineData("CORP", "agents.corp", false)]
    [InlineData("10.0.0.5", "10.0.0.5", true)]
    [InlineData("0.5", "10.0.0.5", false)]
    [InlineData("10.0.0.9/24", "10.0.0.5", true)]
    [InlineData("10.0.0.0/24", "10.0.0.255", false)]
    [InlineData("10.0.0.5/32", "10.0.0.5", false)]
    [InlineData("10.0.0.0/24", "10.0.1.5", false)]
    [InlineData("0.0.0.0/0", "10.0.1.5", true)]
    [InlineData("fd00::5", "fd00:0::5", true)]
    public void NoProxyIsReadAsRemotingReadsIt(string? value, string host, bool exempt) =>
        RemotingNoProxy.Exempts(value, host).Should().Be(exempt);
}
