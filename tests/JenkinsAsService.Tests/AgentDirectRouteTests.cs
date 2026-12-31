// Copyright (c) 2024 All rights reserved

using System.Net;
using System.Text;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>The route to <c>Inbound:Direct</c>, read from the agent's own flags (#191).</summary>
public class AgentDirectRouteTests
{
    private static readonly string[] Proxied = ["-Dhttp.proxyHost=proxy.corp", "-Dhttp.proxyPort=3128"];

    private static AgentDirectRoute Resolve(string[] jvm, string[]? remoting = null, string? passed = null,
        string host = "agents.corp", IWebProxy? system = null, Dictionary<string, string?>? environment = null,
        string workDirectory = "", Encoding? charset = null) =>
        AgentDirectRoute.Resolve(jvm, remoting ?? [], charset ?? Encoding.UTF8, workDirectory, environment ?? [], passed, host, 50000,
            system ?? new WebProxy());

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

    [Theory]
    [InlineData("+3128", 3128)]
    [InlineData("0xC38", 3128)]
    [InlineData("0XC38", 3128)]
    [InlineData("#C38", 3128)]
    [InlineData("06070", 3128)]
    [InlineData("٣١٢٨", 3128)]
    [InlineData("0xＣ38", 3128)]
    [InlineData("31²8", 80)]
    [InlineData("2147483648", 80)]
    [InlineData("-2147483649", 80)]
    [InlineData("08", 80)]
    [InlineData("0", 80)]
    [InlineData("0x", 80)]
    [InlineData(" 3128", 80)]
    [InlineData("3128x", 80)]
    [InlineData("+-3", 80)]
    [InlineData("99999999999999999999", 80)]
    public void ThePortIsReadAsJavaReadsIt(string value, int port) =>
        Resolve(["-Dhttp.proxyHost=p", "-Dhttp.proxyPort=" + value]).ProxyPort.Should().Be(port);

    [Theory]
    [InlineData("-5")]
    [InlineData("70000")]
    [InlineData("-2147483648")]
    public void APortOutOfRangeFailsAsInTheAgent(string value)
    {
        var resolve = () => Resolve(["-Dhttp.proxyHost=p", "-Dhttp.proxyPort=" + value]);

        resolve.Should().Throw<InvalidOperationException>().WithMessage($"*port {value}*out of range*");
    }

    [Theory]
    [InlineData("JAVA_TOOL_OPTIONS", "svc:pw")]
    [InlineData("JDK_JAVA_OPTIONS", "svc:pw")]
    [InlineData("_JAVA_OPTIONS", "env:pw")]
    public void ThePassedCredentialsRankAsTheCommandLine(string variable, string used) =>
        Resolve(Proxied, passed: "svc:pw", environment: new() { [variable] = "-DproxyCredentials=env:pw" })
            .ProxyCredentials.Should().Be(used);

    // Remoting's matcher, not the JDK's: only one '*' counts, and an IPv6 address has no brackets.
    [Theory]
    [InlineData("*corp*", "agents.corp", false)]
    [InlineData("*.corp", "AGENTS.corp", true)]
    [InlineData("agents.*", "agents.corp", true)]
    [InlineData("*", "agents.corp", true)]
    [InlineData("other||agents.corp", "agents.corp", true)]
    [InlineData("[fd00::1]", "fd00::1", false)]
    [InlineData("fd00::1", "fd00::1", true)]
    public void TheBypassOfTheVariableIsReadAsRemotingReadsIt(string entries, string host, bool straight) =>
        (Resolve(["-Dhttp.nonProxyHosts=" + entries], host: host, environment: Env("http://env.corp:3128")).ProxyHost is null)
            .Should().Be(straight);

    [Fact]
    public void AMachineProxyThatIsNotKnownIsNoVerdict()
    {
        var resolve = () => AgentDirectRoute.Resolve(["-Djava.net.useSystemProxies=true"], [], Encoding.UTF8, "",
            new Dictionary<string, string?>(), null, "agents.corp", 50000, null);

        resolve.Should().Throw<DirectRouteUnknownException>().WithMessage("*HTTP_PROXY, HTTPS_PROXY or ALL_PROXY*");
    }

    [Theory]
    [InlineData("HTTP_PROXY", false)]
    [InlineData("https_proxy", false)]
    [InlineData("ALL_PROXY", false)]
    [InlineData("NO_PROXY", true)]
    public void TheServicesProxyVariablesHideTheMachineProxy(string set, bool known) =>
        (AgentDirectRoute.MachineProxy(name => name == set ? "http://p:1" : null) is not null).Should().Be(known);

    [Theory]
    [InlineData(null, 21, "utf-8")]
    [InlineData("windows-1252", 21, "windows-1252")]
    [InlineData("Cp1252", 11, "windows-1252")]
    [InlineData("no-such-charset", 21, "utf-8")]
    public void AnArgumentFileIsReadInTheJvmsCharset(string? encoding, int java, string charset) =>
        AgentDirectRoute.ArgumentFileCharset(encoding is null ? [] : ["-Dfile.encoding=" + encoding],
            new Dictionary<string, string?>(), "", java).WebName.Should().Be(charset);

    [Fact]
    public void CredentialsInAnArgumentFileKeepTheirCharacters()
    {
        var latin = Encoding.Latin1;
        var file = Path.GetTempFileName();
        try
        {
            File.WriteAllLines(file, ["-proxyCredentials", "u:caf\u00e9"], latin);

            Resolve(Proxied, ["@" + file], charset: latin).ProxyCredentials.Should().Be("u:caf\u00e9");
            AgentDirectRoute.CredentialsInAtFile(["@" + file], "", latin).Should().Be("u:caf\u00e9");
        }
        finally
        {
            File.Delete(file);
        }
    }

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
    [InlineData("-proxyCredentials", "first:pw", "-proxyCredentials", "last:pw")]
    [InlineData("-proxyCredentials=first:pw", "-proxyCredentials=last:pw")]
    [InlineData("-proxyCredentials", "first:pw", "-proxyCredentials=last:pw")]
    public void TheLastCredentialsWin(params string[] remoting) =>
        Resolve(Proxied, remoting).ProxyCredentials.Should().Be("last:pw");

    [Theory]
    [InlineData("-DproxyHost=old.corp", "-DproxyPort=99", "old.corp", 99)]
    [InlineData("-DproxyHost=old.corp", "-Dhttp.proxyPort=98", "old.corp", 98)]
    [InlineData("-Dhttp.proxyHost=new.corp", "-DproxyPort=97", "new.corp", 97)]
    [InlineData("-Dhttp.proxyHost=new.corp", "-DproxyHost=old.corp", "new.corp", 80)]
    public void TheOldProxyPropertiesAreTheFallback(string first, string second, string host, int port)
    {
        var route = Resolve([first, second]);

        route.ProxyHost.Should().Be(host);
        route.ProxyPort.Should().Be(port);
    }

    [Theory]
    [InlineData("JAVA_TOOL_OPTIONS", "cmd.corp")]
    [InlineData("JDK_JAVA_OPTIONS", "cmd.corp")]
    [InlineData("_JAVA_OPTIONS", "env.corp")]
    public void AJavaOptionVariableIsReadInTheJvmsOrder(string variable, string winner)
    {
        var environment = new Dictionary<string, string?> { [variable] = "-Xmx1g '-Dhttp.proxyHost=env.corp'  -Dhttp.proxyPort=\"3128\"" };

        var alone = Resolve([], environment: environment);
        alone.ProxyHost.Should().Be("env.corp");
        alone.ProxyPort.Should().Be(3128);
        Resolve(["-Dhttp.proxyHost=cmd.corp"], environment: environment).ProxyHost.Should().Be(winner);
    }

    [Fact]
    public void AJvmArgumentFileIsReadUnlessTheLauncherWouldNot()
    {
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            File.WriteAllText(Path.Combine(folder.FullName, "jvm.args"), "-Dhttp.proxyHost=file.corp\n-Dhttp.proxyPort=3128");
            string? Host(string[] jvm, string variable = "none") => Resolve(jvm, workDirectory: folder.FullName,
                environment: new() { [variable] = "@jvm.args" }).ProxyHost;

            Host(["@jvm.args"]).Should().Be("file.corp");
            Host(["@jvm.args", "-Dhttp.proxyHost=after.corp"]).Should().Be("after.corp");
            Host([], "JDK_JAVA_OPTIONS").Should().Be("file.corp");
            Host([], "JAVA_TOOL_OPTIONS").Should().BeNull("the JVM reads it, and has no argument files");
            Host(["@@jvm.args"]).Should().BeNull();
            Host(["--disable-@files", "@jvm.args"]).Should().BeNull();
            Host(["@missing.args"]).Should().BeNull();
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("-Da=1 -Db=2\t-Dc\r\n-Dd", "-Da=1", "-Db=2", "-Dc", "-Dd")]
    [InlineData("# all\n-Da # rest\n-Db", "-Da", "-Db")]
    [InlineData("\"-Da=x y\" -Db='#1'", "-Da=x y", "-Db=#1")]
    [InlineData("\"C:\\\\t \\\"q\\\"\" C:\\t", "C:\\t \"q\"", "C:\\t")]
    [InlineData("\"-Da=1,\\\n   2\"", "-Da=1,2")]
    public void AJvmArgumentFileIsParsedAsTheLauncherParsesIt(string text, params string[] arguments) =>
        JavaLauncherOptions.ParseFile(text).Should().Equal(arguments);

    [Fact]
    public void TheMachinesProxyIsUsedWhateverTheJvmsBypassListSays() =>
        Resolve(["-Djava.net.useSystemProxies=true", "-Dhttp.nonProxyHosts=*.corp"], system: new WebProxy("http://sys.corp:8080"))
            .ProxyHost.Should().Be("sys.corp");

    [Fact]
    public void ASocksProxyRulesOutTheMachinesProxy() =>
        Resolve(["-Djava.net.useSystemProxies=true", "-DsocksProxyHost=socks.corp"], system: new WebProxy("http://sys.corp:8080"))
            .ProxyHost.Should().BeNull();

    [Theory]
    [InlineData("*.corp", null)]
    [InlineData("", "proxy.corp")]
    public void TheJvmAddsLoopbackToABypassListThatIsNotEmpty(string entries, string? expected) =>
        Resolve([.. Proxied, "-Dhttp.nonProxyHosts=" + entries], host: "127.0.0.1").ProxyHost.Should().Be(expected);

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
        AgentDirectRoute.CredentialsInAtFile(second is null ? [first] : [first, second], Path.GetTempPath(), Encoding.UTF8)
            .Should().BeNull();

    [Fact]
    public void CredentialsInAnArgumentFileAfterTheOptionArePassedOn()
    {
        var file = Path.GetTempFileName();
        try
        {
            File.WriteAllLines(file, ["-proxyCredentials", "file:pw"]);

            AgentDirectRoute.CredentialsInAtFile(["-proxyCredentials", "own:pw", "@" + file], "", Encoding.UTF8).Should().Be("file:pw");
            AgentDirectRoute.CredentialsInAtFile(["@" + file, "-proxyCredentials", "own:pw"], "", Encoding.UTF8).Should().BeNull();
        }
        finally
        {
            File.Delete(file);
        }
    }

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
    [InlineData("http://env.corp", "http://env.corp:80", 80)]
    [InlineData("https://env.corp/", "https://env.corp:443/", 443)]
    [InlineData("HTTPS://env.corp:", "HTTPS://env.corp:443", 443)]
    [InlineData("http://u:pw@env.corp", "http://u:pw@env.corp:80", 80)]
    [InlineData("http://[fd00::1]", "http://[fd00::1]:80", 80)]
    [InlineData("http://env.corp:-5/x", "http://env.corp:80/x", 80)]
    [InlineData("https://env.corp:-3128", "https://env.corp:443", 443)]
    [InlineData("http://env.corp:65536", "http://env.corp:80", 80)]
    [InlineData("https://u:pw@env.corp:70000/x", "https://u:pw@env.corp:443/x", 443)]
    [InlineData("http://env.corp:99999999999", "http://env.corp:80", 80)]
    [InlineData("http://env.corp:0", "http://env.corp:80", 80)]
    [InlineData("http://env.corp:65535", "http://env.corp:65535", 65535)]
    [InlineData("http://env.corp:0003128", "http://env.corp:3128", 3128)]
    [InlineData("https://env.corp:3128", "https://env.corp:3128", 3128)]
    [InlineData("http://env.corp:+3128", "http://env.corp:3128", 3128)]
    [InlineData("http://u:+5@[fd00::1]:+3128/x", "http://u:+5@[fd00::1]:3128/x", 3128)]
    [InlineData("http://env.corp:\u0663\u0661\u0662\u0668", "http://env.corp:3128", 3128)]
    public void TheAgentGetsAPortInTheVariable(string value, string given, int port)
    {
        var environment = Env(value);
        AgentProxyPorts.Complete(environment, (_, _) => { });

        environment["http_proxy"].Should().Be(given);
        Resolve([], environment: environment).ProxyPort.Should().Be(port);
        Resolve([], environment: Env(given, "agents.corp")).ProxyHost.Should().BeNull("no_proxy exempts the host");
    }

    [Theory]
    [InlineData("env.corp")]
    [InlineData("socks://env.corp")]
    [InlineData("http://")]
    [InlineData("http://env.corp:+")]
    [InlineData("http://env.corp:31x8")]
    [InlineData("")]
    public void AVariableRemotingCannotUseIsLeftAlone(string value)
    {
        var environment = Env(value);
        AgentProxyPorts.Complete(environment, (_, _) => { });

        environment["http_proxy"].Should().Be(value);
    }

    [Theory]
    [InlineData("https://u:pw@env.corp:70000/x", "70000", 443)]
    [InlineData("http://env.corp:-5", "-5", 80)]
    [InlineData("http://env.corp", null, 0)] // no port is no mistake
    [InlineData("http://env.corp:+3128", null, 0)]
    public void APortOutOfRangeInTheVariableIsReported(string value, string? reported, int port)
    {
        var reports = new List<(string, int)>();

        AgentProxyPorts.Complete(Env(value), (written, used) => reports.Add((written, used)));

        reports.Should().Equal(reported is null ? [] : new[] { (reported, port) });
    }

    [Theory]
    [InlineData("-Dhttp.proxyPort=-5", "-Dhttp.proxyPort=80")]
    [InlineData("-Dhttps.proxyPort=-5", "-Dhttps.proxyPort=443")]
    [InlineData("-DproxyPort=-0x5", "-DproxyPort=80")]
    [InlineData("-Dhttps.proxyPort=-2147483648", "-Dhttps.proxyPort=443")]
    [InlineData("-Dhttp.proxyPort=3128", "-Dhttp.proxyPort=3128")]
    [InlineData("-Dhttp.proxyPort=65535", "-Dhttp.proxyPort=65535")]
    [InlineData("-Dhttp.proxyPort=65536", "-Dhttp.proxyPort=80")]
    [InlineData("-Dhttps.proxyPort=0x11170", "-Dhttps.proxyPort=443")]
    [InlineData("-Dhttp.proxyPort=99999999999", "-Dhttp.proxyPort=99999999999")] // Java takes its own default
    [InlineData("-Dother=-5", "-Dother=-5")]
    [InlineData("-Xmx512m", "-Xmx512m")]
    public void APortOutOfRangeInTheJvmArgumentsBecomesTheDefault(string argument, string given)
    {
        var warnings = 0;

        AgentProxyPorts.Complete([argument], (_, _, _) => warnings++).Should().Equal(given);
        warnings.Should().Be(argument == given ? 0 : 1);
    }

    [Theory]
    [InlineData("http://env.corp:80", 80)]
    [InlineData("http://u:p@env.corp:3128/", 3128)]
    [InlineData("http://[fd00::1]:3128", 3128)]
    public void AVariableWithAPortIsUsed(string value, int port) =>
        Resolve([], environment: Env(value)).ProxyPort.Should().Be(port);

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
