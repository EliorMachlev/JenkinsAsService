// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class AgentProxyJvmOptionsTests
{
    private const string HttpProxy = "http://proxy.corp:3128";
    private const string HttpController = "http://jenkins.corp.example:8080";

    private static ServiceSettings Settings(bool trustStore = false, bool connectionProxy = false,
        string proxy = "", string bypass = "", string jvmArgs = "", string customArgs = "",
        bool passCredentials = true, string url = "https://jenkins.corp.example:8443") => new()
    {
        Url = url,
        Proxy =
        {
            Url = proxy, Bypass = List(bypass), ForAgent = connectionProxy, PassCredentials = passCredentials
        },
        TrustStore = { Type = trustStore ? TrustStoreSettings.Version1On : SettingValues.Off },
        Jvm = { Arguments = [.. AgentArgumentParser.Parse(jvmArgs)] },
        Remoting = { Arguments = [.. AgentArgumentParser.Parse(customArgs)] }
    };

    private static string[] List(string entries) =>
        entries.Split([';', ','], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

    // ─── Defaults ───────────────────────────────────────────────────────

    [Fact]
    public void A_fresh_config_uses_the_auto_root_store_and_hands_the_proxy_to_the_agent()
    {
        var defaults = new ServiceSettings();
        defaults.TrustStore.EffectiveType.Should().Be(TrustStoreSettings.Auto);
        TrustStoreSettings.DefaultType.Should().Be("Windows-ROOT-Auto");
        defaults.Proxy.ForAgent.Should().BeTrue();
        defaults.Proxy.PassCredentials.Should().BeFalse();

        var plan = AgentProxyJvmOptions.Build(new ServiceSettings(), hasProxyCredentials: false, java: new JavaVersion(21, 9));
        plan.Arguments.Should().Contain("-Djavax.net.ssl.trustStoreType=Windows-ROOT-LOCALMACHINE");
        plan.PassProxyCredentials.Should().BeFalse();
        plan.Warnings.Should().BeEmpty();
    }

    // Windows-ROOT-Auto: the machine store from the Java updates that open it read-only (JDK-8313367: 17.0.17, 21.0.9,
    // 24), else the account's. The type itself is never handed to the JVM, which would refuse it.
    [Theory]
    [InlineData(null, null, "Windows-ROOT")]
    [InlineData(8, 392, "Windows-ROOT")]
    [InlineData(11, 18, "Windows-ROOT")]
    [InlineData(11, 29, "Windows-ROOT")]
    [InlineData(17, 5, "Windows-ROOT")]
    [InlineData(17, 16, "Windows-ROOT")]
    [InlineData(17, 17, "Windows-ROOT-LOCALMACHINE")]
    [InlineData(17, 20, "Windows-ROOT-LOCALMACHINE")]
    [InlineData(19, 0, "Windows-ROOT")]
    [InlineData(21, 0, "Windows-ROOT")]
    [InlineData(21, 8, "Windows-ROOT")]
    [InlineData(21, 9, "Windows-ROOT-LOCALMACHINE")]
    [InlineData(22, 2, "Windows-ROOT")]
    [InlineData(23, 1, "Windows-ROOT")]
    [InlineData(24, 0, "Windows-ROOT-LOCALMACHINE")]
    [InlineData(25, 1, "Windows-ROOT-LOCALMACHINE")]
    public void Auto_reads_the_machine_store_only_on_a_Java_that_opens_it_unelevated(int? feature, int? update, string expected)
    {
        JavaVersion? java = feature is { } f ? new JavaVersion(f, update!.Value) : null;
        foreach (var type in new string?[] { null, "", "windows-root-auto", TrustStoreSettings.Auto })
        {
            // The proxy off, so the plan holds the trust-store group only.
            var settings = new ServiceSettings { TrustStore = { Type = type }, Proxy = { ForAgent = false } };

            var plan = AgentProxyJvmOptions.Build(settings, hasProxyCredentials: false, java: java);

            plan.Arguments.Should().Equal("-Djavax.net.ssl.trustStoreType=" + expected, "-Djavax.net.ssl.trustStore=NONE");
            plan.Warnings.Should().BeEmpty();
        }
    }

    [Theory]
    [InlineData("Windows-ROOT-LOCALMACHINE", 17, 16, true)]
    [InlineData("Windows-MY-LOCALMACHINE", 21, 1, true)]
    [InlineData("windows-root-localmachine", 11, 20, true)]
    [InlineData("Windows-ROOT-LOCALMACHINE", 17, 17, false)]
    [InlineData("Windows-ROOT-LOCALMACHINE", 24, 0, false)]
    [InlineData("Windows-ROOT", 8, 0, false)]
    [InlineData("Windows-ROOT-Auto", 8, 0, false)]
    public void An_explicit_machine_store_on_an_older_Java_is_kept_with_a_warning(string type, int feature, int update,
        bool warned)
    {
        var settings = new ServiceSettings { TrustStore = { Type = type } };

        var plan = AgentProxyJvmOptions.Build(settings, hasProxyCredentials: false, java: new JavaVersion(feature, update));

        plan.Arguments.Should().Contain(a => a.StartsWith("-Djavax.net.ssl.trustStoreType=Windows-", StringComparison.Ordinal));
        if (warned)
        {
            plan.Arguments.Should().Contain("-Djavax.net.ssl.trustStoreType=" + settings.TrustStore.EffectiveType);
            plan.Warnings.Should().ContainSingle().Which.Should().Contain(ConfigKeys.TrustStore.TypePath)
                .And.Contain("17.0.17").And.Contain(TrustStoreSettings.Auto);
        }
        else
        {
            plan.Warnings.Should().BeEmpty();
        }
    }

    [Fact]
    public void An_explicit_machine_store_with_an_undetected_Java_is_not_warned_about()
    {
        var settings = new ServiceSettings { TrustStore = { Type = TrustStoreSettings.MachineRoot } };

        AgentProxyJvmOptions.Build(settings, hasProxyCredentials: false).Warnings.Should().BeEmpty();
    }

    [Fact]
    public void Auto_is_a_Windows_system_store_for_the_CA_certificate_rule()
    {
        var auto = new TrustStoreSettings { Type = TrustStoreSettings.Auto };

        auto.IsWindows.Should().BeTrue();
        auto.IsSystemStore.Should().BeTrue();
        auto.IsFile.Should().BeFalse();
        auto.IsMachineStore.Should().BeFalse();
        TrustStoreSettings.TypeNames.Should().StartWith("Windows-ROOT-Auto, ");
    }

    [Fact]
    public void Everything_off_launches_the_agent_unchanged()
    {
        var plan = AgentProxyJvmOptions.Build(Settings(), hasProxyCredentials: false);
        plan.Arguments.Should().BeEmpty();
        plan.Warnings.Should().BeEmpty();
    }

    // ─── Trust store (#129) ─────────────────────────────────────────────

    [Fact]
    public void Windows_trust_store_emits_type_and_NONE_file()
    {
        var plan = AgentProxyJvmOptions.Build(Settings(trustStore: true), hasProxyCredentials: false);

        plan.Arguments.Should().Equal(
            "-Djavax.net.ssl.trustStoreType=Windows-ROOT",
            "-Djavax.net.ssl.trustStore=NONE");
        plan.Warnings.Should().BeEmpty();
    }

    [Theory]
    [InlineData("-Djavax.net.ssl.trustStore=C:\\certs\\store.jks")]
    [InlineData("-Djavax.net.ssl.trustStoreType=PKCS12")]
    [InlineData("-Djavax.net.ssl.trustStorePassword=x")]
    public void A_hand_set_trust_store_property_drops_the_whole_group_with_a_warning(string userFlag)
    {
        var plan = AgentProxyJvmOptions.Build(Settings(trustStore: true, jvmArgs: userFlag + " -Xmx256m"), false);

        plan.Arguments.Should().BeEmpty("mixing the operator's trust store with ours would be a combination neither asked for");
        plan.Warnings.Should().ContainSingle().Which.Should().Contain(ConfigKeys.TrustStore.TypePath).And.Contain("wins");
    }

    // ─── Proxy (#128) ───────────────────────────────────────────────────

    [Fact]
    public void Proxy_flag_off_derives_nothing_even_with_a_proxy_configured()
    {
        AgentProxyJvmOptions.Build(Settings(proxy: "proxy:3128"), false).Arguments.Should().BeEmpty();
    }

    [Fact]
    public void System_proxy_uses_java_system_proxies()
    {
        AgentProxyJvmOptions.Build(Settings(connectionProxy: true), false).Arguments
            .Should().Equal("-Djava.net.useSystemProxies=true");
    }

    [Theory]
    [InlineData("direct")]
    [InlineData("NONE")]
    public void Direct_derives_nothing(string proxy)
    {
        var plan = AgentProxyJvmOptions.Build(Settings(connectionProxy: true, proxy: proxy), false);
        plan.Arguments.Should().BeEmpty();
        plan.Warnings.Should().BeEmpty();
    }

    [Fact]
    public void Http_proxy_sets_http_and_https_host_and_port()
    {
        AgentProxyJvmOptions.Build(Settings(connectionProxy: true, proxy: "proxy.corp:3128"), false).Arguments
            .Should().Equal(
                "-Dhttp.proxyHost=proxy.corp", "-Dhttp.proxyPort=3128",
                "-Dhttps.proxyHost=proxy.corp", "-Dhttps.proxyPort=3128");
    }

    [Fact]
    public void Http_proxy_without_a_port_defaults_to_80()
    {
        AgentProxyJvmOptions.Build(Settings(connectionProxy: true, proxy: "http://proxy.corp"), false).Arguments
            .Should().Contain("-Dhttp.proxyPort=80");
    }

    [Fact]
    public void Bypass_list_becomes_nonProxyHosts_with_loopback_kept()
    {
        var plan = AgentProxyJvmOptions.Build(
            Settings(connectionProxy: true, proxy: "proxy:3128", bypass: "*.corp.local; build-01 ,10.*"), false);

        plan.Arguments.Should().Contain("-Dhttp.nonProxyHosts=*.corp.local|build-01|10.*|localhost|127.*|[::1]");
        plan.Warnings.Should().BeEmpty();
    }

    [Theory]
    [InlineData("a*b.corp")]
    [InlineData("**")]
    [InlineData("https://ci.corp")]
    [InlineData("user@ci.corp")]
    public void Bypass_entries_the_JVM_cannot_express_are_skipped_with_a_warning(string entry)
    {
        var warnings = new List<string>();
        AgentProxyJvmOptions.NonProxyHosts([entry, "ok.corp"], warnings).Should().Be("ok.corp|localhost|127.*|[::1]");
        warnings.Should().ContainSingle().Which.Should().Contain(ConfigKeys.Proxy.BypassPath);
    }

    /// <summary>
    /// The JVM matches nonProxyHosts against the host alone: "jenkins.corp:8443" never matched, so the agent was
    /// proxied while the jar download (whose bypass regex matches the whole URI) went direct, with no warning.
    /// </summary>
    [Theory]
    [InlineData("jenkins.corp:8443", "jenkins.corp")]
    [InlineData("*.corp.local:443", "*.corp.local")]
    [InlineData("[fe80::1]:8443", "[fe80::1]")]
    public void A_bypass_entry_with_a_port_reaches_the_JVM_as_its_host_with_a_warning(string entry, string host)
    {
        var warnings = new List<string>();
        AgentProxyJvmOptions.NonProxyHosts([entry, "ok.corp"], warnings)
            .Should().Be($"{host}|ok.corp|localhost|127.*|[::1]");
        warnings.Should().ContainSingle().Which.Should().Contain(ConfigKeys.Proxy.BypassPath).And.Contain(entry)
            .And.Contain("every port");
    }

    [Theory]
    [InlineData("fe80::1")] // an unbracketed IPv6 address: its last group is not a port
    [InlineData("[fe80::1]")]
    [InlineData("jenkins.corp:")]
    [InlineData("jenkins.corp:https")]
    [InlineData(":8443")]
    public void JvmEntry_keeps_an_entry_without_a_numeric_port(string entry)
    {
        AgentProxyJvmOptions.JvmEntry(entry).Should().BeSameAs(entry);
    }

    [Fact]
    public void A_bypass_entry_with_a_port_counts_for_the_controller_host()
    {
        AgentProxyJvmOptions.ControllerBypassesProxy("https://jenkins.corp:8443", List("jenkins.corp:8443")).Should().BeTrue(
            "the agent JVM now bypasses that host, so credentials must be withheld and NO_PROXY set as for any bypass");
    }

    [Fact]
    public void A_lone_wildcard_bypasses_every_host_as_the_JDK_does()
    {
        // OpenJDK's DefaultProxySelector maps a lone '*' to ".*".
        var warnings = new List<string>();
        AgentProxyJvmOptions.NonProxyHosts(["*"], warnings).Should().Be("*|localhost|127.*|[::1]");
        warnings.Should().BeEmpty();
    }

    [Fact]
    public void A_bypass_warning_never_shows_user_info()
    {
        const string sentinel = "S3ntinel-pw";
        var warnings = new List<string>();
        AgentProxyJvmOptions.NonProxyHosts([$"https://name:{sentinel}@ci*.example"], warnings);

        warnings.Should().ContainSingle().Which.Should().NotContain(sentinel).And.NotContain("name:")
            .And.Contain("ci*.example");
    }

    [Fact]
    public void A_bypass_entry_with_user_info_never_reaches_the_command_line()
    {
        const string sentinel = "S3ntinel-pw";
        var plan = AgentProxyJvmOptions.Build(
            Settings(connectionProxy: true, proxy: "proxy:3128", bypass: $"https://name:{sentinel}@ci.example"), false);

        plan.Arguments.Should().NotContain(a => a.Contains(sentinel, StringComparison.Ordinal));
        plan.Warnings.Should().NotContain(w => w.Contains(sentinel, StringComparison.Ordinal));
    }

    [Fact]
    public void Socks_proxy_sets_socks_host_and_default_port()
    {
        var plan = AgentProxyJvmOptions.Build(
            Settings(connectionProxy: true, proxy: "socks5://gw.corp", bypass: "*.local"), false);

        plan.Arguments.Should().Equal(
            "-DsocksProxyHost=gw.corp", "-DsocksProxyPort=1080", "-DsocksProxyVersion=5",
            "-DsocksNonProxyHosts=*.local|localhost|127.*|[::1]");
    }

    [Theory]
    [InlineData("socks4://gw.corp:1080", "4")]
    [InlineData("socks4a://gw.corp:1080", "4")]
    [InlineData("socks5://gw.corp:1080", "5")]
    [InlineData("socks://gw.corp:1080", "5")]
    public void Socks_proxy_version_follows_the_scheme(string proxy, string version)
    {
        // The JDK speaks SOCKS5 unless told otherwise, and a SOCKS4-only proxy refuses that handshake.
        AgentProxyJvmOptions.Build(Settings(connectionProxy: true, proxy: proxy), false).Arguments
            .Should().Contain($"-DsocksProxyVersion={version}");
    }

    [Fact]
    public void An_https_proxy_scheme_derives_nothing_and_says_why()
    {
        var plan = AgentProxyJvmOptions.Build(Settings(connectionProxy: true, proxy: "https://proxy:443"), false);

        plan.Arguments.Should().BeEmpty();
        plan.Warnings.Should().ContainSingle().Which.Should().Contain("'https'");
    }

    [Fact]
    public void A_hand_set_proxy_property_drops_the_proxy_group_but_keeps_the_trust_store()
    {
        var plan = AgentProxyJvmOptions.Build(
            Settings(trustStore: true, connectionProxy: true, proxy: "proxy:3128", jvmArgs: "-Dhttps.proxyHost=other"), false);

        plan.Arguments.Should().Equal(
            "-Djavax.net.ssl.trustStoreType=Windows-ROOT", "-Djavax.net.ssl.trustStore=NONE");
        plan.Warnings.Should().ContainSingle().Which.Should().Contain("-Dhttps.proxyHost");
    }

    // ─── Proxy credentials (#122) ───────────────────────────────────────

    [Fact]
    public void Credentials_are_passed_for_an_http_proxy()
    {
        AgentProxyJvmOptions.Build(Settings(connectionProxy: true, proxy: "proxy:3128"), hasProxyCredentials: true)
            .PassProxyCredentials.Should().BeTrue();
    }

    [Fact]
    public void Credentials_are_not_passed_when_the_agent_proxy_flag_is_off()
    {
        var plan = AgentProxyJvmOptions.Build(Settings(proxy: "proxy:3128"), hasProxyCredentials: true);
        plan.PassProxyCredentials.Should().BeFalse();
        plan.Warnings.Should().BeEmpty();
    }

    [Fact]
    public void Credentials_are_withheld_from_a_socks_proxy()
    {
        var plan = AgentProxyJvmOptions.Build(Settings(connectionProxy: true, proxy: "socks5://gw:1080"), true);
        plan.PassProxyCredentials.Should().BeFalse();
        plan.Warnings.Should().ContainSingle().Which.Should().Contain("http:// proxy");
    }

    [Fact]
    public void Credentials_are_withheld_when_the_operator_routes_the_agent_through_their_own_proxy()
    {
        var plan = AgentProxyJvmOptions.Build(
            Settings(connectionProxy: true, proxy: "proxy:3128", jvmArgs: "-Dhttp.proxyHost=elsewhere"), true);

        plan.PassProxyCredentials.Should().BeFalse("credentials for Proxy:Url must not go to another proxy");
        plan.Warnings.Should().HaveCount(2);
    }

    [Theory]
    [InlineData("-DproxyCredentials=me:mine", "")]
    [InlineData("", "-proxyCredentials me:mine")]
    [InlineData("", "-proxyCredentials=me:mine")]
    public void The_operators_own_credentials_win(string jvmArgs, string customArgs)
    {
        var plan = AgentProxyJvmOptions.Build(
            Settings(connectionProxy: true, proxy: "proxy:3128", jvmArgs: jvmArgs, customArgs: customArgs), true);

        plan.PassProxyCredentials.Should().BeFalse();
        plan.Warnings.Should().ContainSingle().Which.Should().Contain("yours win").And.NotContain("me:mine");
    }

    // ─── Security review: opt-in, and never to a controller reached without the proxy ───

    [Fact]
    public void Passing_credentials_to_the_agent_is_opt_in_and_off_by_default()
    {
        new ServiceSettings().Proxy.PassCredentials.Should().BeFalse();

        var plan = AgentProxyJvmOptions.Build(
            Settings(connectionProxy: true, proxy: "proxy:3128", passCredentials: false), hasProxyCredentials: true);

        plan.PassProxyCredentials.Should().BeFalse();
        plan.Arguments.Should().NotContain(a => a.Contains("proxyCredentials", StringComparison.Ordinal));
        plan.Warnings.Should().ContainSingle().Which.Should().Contain(ConfigKeys.Proxy.PassCredentialsPath + " is off");
    }

    [Theory]
    [InlineData("https://localhost:8443", "")]
    [InlineData("https://127.0.0.1:8443", "")]
    [InlineData("https://[::1]:8443", "")]
    [InlineData("https://jenkins.corp.example:8443", "*.corp.example")]
    [InlineData("https://jenkins.corp.example:8443", "JENKINS.CORP.EXAMPLE")]
    [InlineData("https://jenkins.corp.example:8443", "jenkins.*")]
    [InlineData("https://jenkins.corp.example:8443", "*corp*")]
    public void Credentials_are_withheld_when_the_controller_is_loopback_or_bypassed(string url, string bypass)
    {
        var plan = AgentProxyJvmOptions.Build(
            Settings(connectionProxy: true, proxy: "proxy:3128", bypass: bypass, url: url), hasProxyCredentials: true);

        plan.PassProxyCredentials.Should().BeFalse("remoting's authenticator would offer them to the controller");
        plan.Warnings.Should().ContainSingle().Which.Should().Contain("loopback or matched by " + ConfigKeys.Proxy.BypassPath);
    }

    [Theory]
    [InlineData("other.corp.example")]
    [InlineData("*.internal")]
    [InlineData("je*ns.corp.example")] // not expressible in nonProxyHosts: the JVM proxies the controller
    public void Credentials_are_passed_when_no_honoured_bypass_entry_matches_the_controller(string bypass)
    {
        AgentProxyJvmOptions.Build(Settings(connectionProxy: true, proxy: "proxy:3128", bypass: bypass), hasProxyCredentials: true)
            .PassProxyCredentials.Should().BeTrue();
    }

    [Theory]
    [InlineData("https://jenkins.corp.example:8443", "", false)]
    [InlineData("https://localhost:8443", "", true)]
    [InlineData("https://127.10.0.1:8443", "", true)]
    [InlineData("https://build.corp.example:8443", "*.example;x", true)]
    [InlineData("https://build.corp.example:8443", "*", true)]
    [InlineData("not a url", "", true)]
    public void ControllerBypassesProxy_follows_the_JVM_rules(string url, string bypass, bool expected)
    {
        AgentProxyJvmOptions.ControllerBypassesProxy(url, List(bypass)).Should().Be(expected);
    }

    [Fact]
    public void Argument_file_is_one_quoted_argument_with_backslash_and_quote_escaped()
    {
        AgentProxyJvmOptions.ProxyCredentialsArgumentFile(@"DOMAIN\svc", "p\"a ss")
            .Should().Be("\"-DproxyCredentials=DOMAIN\\\\svc:p\\\"a ss\"");
    }

    [Theory]
    [InlineData("-Dfoo=bar", "foo")]
    [InlineData("-Dfoo", "foo")]
    [InlineData("-D=bar", null)]
    [InlineData("-Xmx1g", null)]
    [InlineData("-D", null)]
    public void PropertyName_reads_the_name_of_a_D_flag(string argument, string? expected)
    {
        AgentProxyJvmOptions.PropertyName(argument).Should().Be(expected);
    }

    // ─── NO_PROXY (#119) ────────────────────────────────────────────────

    [Theory]
    [InlineData("http://Jenkins.Corp.example:8080", "*.corp.example", "Jenkins.Corp.example")]
    [InlineData("https://jenkins.corp.example:8443", "jenkins.corp.example", "jenkins.corp.example")]
    [InlineData("http://localhost:8080", "", "localhost")]
    [InlineData("http://127.0.0.1:8080", "", "127.0.0.1")]
    [InlineData("http://127.1:8080", "", "127.1")]
    [InlineData("http://[fd00::1]:8080", "*", "fd00::1")]
    [InlineData("http://H:8080", "h", "H")]
    [InlineData("http://Http.Corp:8080/jenkins/", "*.corp", "Http.Corp")]
    [InlineData("HTTP://user@TPS.example:8080", "*.example", "TPS.example")]
    public void A_controller_the_jvm_bypasses_is_named_for_NO_PROXY_as_written(string url, string bypass, string expected)
    {
        var plan = AgentProxyJvmOptions.Build(
            Settings(connectionProxy: true, proxy: HttpProxy, bypass: bypass, url: url), false);

        plan.NoProxyHost.Should().Be(expected,
            "remoting's WebSocket transport ignores http.nonProxyHosts and compares NO_PROXY case-sensitively");
    }

    [Fact]
    public void A_proxied_controller_gets_no_NO_PROXY()
    {
        AgentProxyJvmOptions.Build(Settings(connectionProxy: true, proxy: HttpProxy,
            bypass: "*.other.example", url: HttpController), false).NoProxyHost.Should().BeNull();
    }

    [Theory]
    [InlineData(false, HttpProxy, "")]
    [InlineData(true, "", "")]
    [InlineData(true, "direct", "")]
    [InlineData(true, "socks5://proxy.corp:1080", "")]
    [InlineData(true, HttpProxy, "-Dhttp.proxyHost=mine")]
    public void No_NO_PROXY_unless_the_derived_http_proxy_flags_reach_the_agent(bool connectionProxy, string proxy, string jvmArgs)
    {
        AgentProxyJvmOptions.Build(Settings(connectionProxy: connectionProxy, proxy: proxy, bypass: "*",
            jvmArgs: jvmArgs, url: HttpController), false).NoProxyHost.Should().BeNull();
    }

    [Theory]
    [InlineData(null, "jenkins", "jenkins")]
    [InlineData("  ", "jenkins", "jenkins")]
    [InlineData("a.corp", "jenkins", "a.corp,jenkins")]
    [InlineData("a.corp,b.corp", "jenkins", "a.corp,b.corp,jenkins")]
    [InlineData("a.corp|b.corp", "jenkins", "a.corp|b.corp|jenkins")]
    [InlineData("a.corp, jenkins", "jenkins", "a.corp, jenkins")]
    [InlineData("Jenkins", "jenkins", "Jenkins,jenkins")]
    public void MergeNoProxy_keeps_the_existing_separator_and_entries(string? existing, string host, string expected)
    {
        AgentProxyJvmOptions.MergeNoProxy(existing, host).Should().Be(expected);
    }

    [Theory]
    [InlineData(null, "ca.pem", true)]
    [InlineData("", "ca.pem", true)]
    [InlineData("Off", "ca.pem", false)]
    [InlineData("PKCS12", "ca.pem", false)]
    [InlineData(null, null, false)]
    public void An_unset_trust_store_beside_a_ca_certificate_is_warned_about(string? type, string? ca, bool warned)
    {
        var settings = new ServiceSettings { CaCertificate = ca ?? "", TrustStore = new() { Type = type, Path = type == "PKCS12" ? "ts.p12" : "" } };

        var plan = AgentProxyJvmOptions.Build(settings, hasProxyCredentials: false, java: new JavaVersion(21, 9));

        plan.Warnings.Any(w => w.Contains("is not set and", StringComparison.Ordinal)).Should().Be(warned);
    }
}
