// Copyright (c) 2024 All rights reserved
using System.Net;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// A build node behind a corporate proxy depends on these rules, and a misparsed value is indistinguishable
/// from an unreachable controller at runtime — so the parsing is pinned down here rather than discovered
/// on a customer box.
/// </summary>
public class ProxyResolverTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Empty_means_inherit_the_system_proxy(string? value)
    {
        ProxyResolver.ClassifyMode(value).Should().Be(ProxyMode.System);
        ProxyResolver.Create(value, null).Should().BeNull("a null proxy leaves the handler default alone");
    }

    [Theory]
    [InlineData("direct")]
    [InlineData("Direct")]
    [InlineData("none")]
    [InlineData("  NONE  ")]
    public void Direct_and_none_mean_bypass_all_proxies(string value)
    {
        ProxyResolver.ClassifyMode(value).Should().Be(ProxyMode.Direct);
        ProxyResolver.Create(value, null).Should().BeNull("the caller disables proxy use instead");
    }

    [Theory]
    [InlineData("proxy.example.com:8080", "http://proxy.example.com:8080/")]
    [InlineData("http://proxy.example.com:8080", "http://proxy.example.com:8080/")]
    [InlineData("https://secure-proxy.example.com:3128", "https://secure-proxy.example.com:3128/")]
    [InlineData("10.0.0.5:3128", "http://10.0.0.5:3128/")]
    public void A_bare_host_port_is_accepted_and_defaulted_to_http(string configured, string expected)
    {
        // host:port is how proxies are conventionally written and how HTTP_PROXY is usually set; demanding
        // a scheme would reject the form most operators type.
        ProxyResolver.ClassifyMode(configured).Should().Be(ProxyMode.Explicit);
        ProxyResolver.ParseAddress(configured).Should().Be(new Uri(expected));
    }

    [Theory]
    [InlineData("://")]
    [InlineData("http://")]
    public void A_malformed_address_fails_loudly(string configured)
    {
        // Fails at startup with a usable message rather than looking like an unreachable controller later.
        var act = () => ProxyResolver.ParseAddress(configured);

        act.Should().Throw<InvalidOperationException>().WithMessage("*Proxy:Url*");
    }

    [Fact]
    public void An_explicit_proxy_produces_a_webproxy_that_bypasses_loopback_only()
    {
        var proxy = ProxyResolver.Create("proxy.example.com:8080", null);

        proxy.Should().BeOfType<WebProxy>();
        var web = (WebProxy)proxy!;
        web.Address.Should().Be(new Uri("http://proxy.example.com:8080/"));
        web.IsBypassed(new Uri("https://localhost:8443/")).Should().BeTrue();
        web.IsBypassed(new Uri("http://127.0.0.1:8080/")).Should().BeTrue();
        web.IsBypassed(new Uri("http://[::1]:8080/")).Should().BeTrue();
    }

    [Theory]
    [InlineData("http://jenkins:8080/")]          // dotless: .NET's BypassProxyOnLocal called this local
    [InlineData("https://ci.example.com:8443/")]
    public void The_download_proxies_what_the_agent_jvm_proxies(string controllerUrl)
    {
        // The agent JVM's nonProxyHosts keeps only loopback (and ProxyBypass) direct; the jar download and its
        // reachability probe must take the same route, or a start looks healthy until the agent connects.
        var proxy = ProxyResolver.Create("proxy.example.com:8080", null)!;

        AgentProxyJvmOptions.ControllerBypassesProxy(controllerUrl, null).Should().BeFalse();
        proxy.IsBypassed(new Uri(controllerUrl)).Should().BeFalse();
        ProxyResolver.ReachabilityTarget(new Uri(controllerUrl), proxy).ViaProxy.Should().BeTrue();
    }

    [Theory]
    [InlineData(null, 0)]
    [InlineData("", 0)]
    [InlineData("*.corp.local", 1)]
    [InlineData("*.corp.local;jenkins.internal", 2)]
    [InlineData("a.example.com, b.example.com", 2)]
    [InlineData("a.example.com;;  ;b.example.com", 2)]
    public void The_bypass_list_splits_on_both_separators_and_drops_blanks(string? bypass, int expected)
    {
        ProxyResolver.ParseBypassList(bypass).Should().HaveCount(expected);
    }

    [Fact]
    public void Wildcard_bypass_entries_become_uri_shaped_anchored_regexes()
    {
        // Two traps: BypassList holds regular expressions, not wildcards, AND it matches them against the
        // whole URI rather than the host — so a host-only pattern silently never matches.
        var pattern = ProxyResolver.ToBypassRegex("*.corp.local");
        static bool Matches(string uri, string p) => System.Text.RegularExpressions.Regex.IsMatch(uri, p);

        Matches("https://jenkins.corp.local:8443/", pattern).Should().BeTrue();
        Matches("http://ci.corp.local", pattern).Should().BeTrue();
        Matches("https://evil-corp.local.example.com/", pattern).Should().BeFalse("the pattern is anchored");
        Matches("jenkins.corp.local", pattern).Should().BeFalse("bare hosts are not what BypassList is given");
    }

    [Fact]
    public void A_dot_in_a_bypass_entry_is_literal()
    {
        // Escaping before reinstating the wildcard keeps '.' from matching an arbitrary character.
        var pattern = ProxyResolver.ToBypassRegex("jenkinsxinternal");

        System.Text.RegularExpressions.Regex.IsMatch("https://jenkins.internal/", ProxyResolver.ToBypassRegex("jenkins.internal"))
            .Should().BeTrue();
        System.Text.RegularExpressions.Regex.IsMatch("https://jenkins.internal/", pattern).Should().BeFalse();
    }

    [Fact]
    public void The_bypass_list_is_attached_to_an_explicit_proxy()
    {
        var proxy = (WebProxy)ProxyResolver.Create("proxy:8080", ["*.corp.local", "jenkins.internal"])!;

        proxy.BypassList.Should().HaveCount(2 + ProxyResolver.LoopbackBypass.Length);
        proxy.IsBypassed(new Uri("https://jenkins.corp.local:8443")).Should().BeTrue();
        proxy.IsBypassed(new Uri("https://ci.example.com:8443")).Should().BeFalse();
    }

    [Theory]
    [InlineData("jenkins:443", "https://jenkins:443/", true)]       // .NET drops the default port: https://jenkins
    [InlineData("jenkins:443", "https://jenkins/", true)]
    [InlineData("jenkins:80", "http://jenkins:80/", true)]
    [InlineData("[::5]:443", "https://[::5]:443/", true)]
    [InlineData("*.corp.local:443", "https://ci.corp.local:443/", true)]
    [InlineData("jenkins:443", "http://jenkins/", false)]           // port 80 there, not the 443 the entry names
    [InlineData("jenkins:443", "https://jenkinsx/", false)]
    [InlineData("jenkins:8443", "https://jenkins/", false)]
    [InlineData("jenkins:8443", "https://jenkins:8443/", true)]
    [InlineData("jenkins", "https://jenkins/", true)]
    public void A_bypass_entry_naming_the_default_port_matches_the_url_that_leaves_it_out(
        string entry, string url, bool bypassed) =>
        ProxyResolver.Create("proxy:8080", [entry])!.IsBypassed(new Uri(url)).Should().Be(bypassed);

    [Theory]
    [InlineData("http://proxy.corp:3128", "", "proxy.corp", 3128, true)]
    [InlineData("socks5://gw.corp", "", "gw.corp", 1080, true)]
    [InlineData("http://proxy.corp:3128", "*.example", "jenkins.example", 8443, false)]
    public void ReachabilityTarget_is_the_proxy_the_controller_is_reached_through(
        string proxy, string bypass, string host, int port, bool viaProxy)
    {
        var controller = new Uri("https://jenkins.example:8443/");
        ProxyResolver.ReachabilityTarget(controller, ProxyResolver.ForReachability(proxy, TestSettings.List(bypass)))
            .Should().Be((host, port, viaProxy));
    }

    [Theory]
    [InlineData("direct")]
    [InlineData("none")]
    public void ReachabilityTarget_is_the_controller_for_a_direct_connection(string proxy)
    {
        ProxyResolver.ForReachability(proxy, null).Should().BeNull();
        ProxyResolver.ReachabilityTarget(new Uri("https://jenkins.example:8443/"), null)
            .Should().Be(("jenkins.example", 8443, false));
    }

    [Fact]
    public void ReachabilityTarget_is_the_controller_when_it_is_loopback()
    {
        // Loopback is on the download's bypass list, as it is in the agent JVM's nonProxyHosts.
        ProxyResolver.ReachabilityTarget(new Uri("https://localhost:8443/"), ProxyResolver.ForReachability("proxy:3128", null))
            .Should().Be(("localhost", 8443, false));
    }
}
