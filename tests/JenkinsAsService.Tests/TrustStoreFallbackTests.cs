// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary><see cref="TrustStoreFallback"/>: Windows-ROOT-Auto tries the machine store, then the account's.</summary>
public sealed class TrustStoreFallbackTests
{
    private static readonly JavaVersion Fixed = new(21, 9);
    private static readonly JavaVersion Unfixed = new(21, 8);

    [Theory]
    [InlineData("SEVERE: javax.net.ssl.SSLHandshakeException: PKIX path building failed: sun.security...")]
    [InlineData("Caused by: sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target")]
    [InlineData("javax.net.ssl.SSLHandshakeException: No trusted certificate found")]
    [InlineData("java.security.InvalidAlgorithmParameterException: the trustAnchors parameter must be non-empty")]
    [InlineData("java.security.KeyStoreException: Windows-ROOT-LOCALMACHINE not found")]
    public void Trust_failures_are_recognised(string line) =>
        TrustStoreFallback.IsTrustFailure(line).Should().BeTrue();

    [Theory]
    [InlineData("SEVERE: java.net.ConnectException: Connection refused")]
    [InlineData("javax.net.ssl.SSLPeerUnverifiedException: Hostname jenkins not verified")]
    [InlineData("java.security.cert.CertificateException: No subject alternative names matching IP address 10.0.0.1 found")]
    [InlineData("INFO: Connected")]
    public void Other_failures_are_not(string line) =>
        TrustStoreFallback.IsTrustFailure(line).Should().BeFalse("another store would not fix it");

    [Fact]
    public void Auto_on_a_java_that_reads_the_machine_store_falls_back_once_on_a_trust_failure_before_stability()
    {
        var auto = new TrustStoreSettings();
        TrustStoreFallback.ShouldFallback(auto, Fixed, alreadyFellBack: false, reachedStability: false, sawTrustFailure: true)
            .Should().BeTrue();
        TrustStoreFallback.ShouldFallback(auto, Fixed, alreadyFellBack: true, reachedStability: false, sawTrustFailure: true)
            .Should().BeFalse("the fallback happens once per service run");
        TrustStoreFallback.ShouldFallback(auto, Fixed, alreadyFellBack: false, reachedStability: true, sawTrustFailure: true)
            .Should().BeFalse("a run that stabilised was trusted");
        TrustStoreFallback.ShouldFallback(auto, Fixed, alreadyFellBack: false, reachedStability: false, sawTrustFailure: false)
            .Should().BeFalse("another failure is not the store's");
    }

    [Fact]
    public void Nothing_falls_back_without_a_machine_store_to_leave()
    {
        TrustStoreFallback.ShouldFallback(new TrustStoreSettings(), Unfixed, false, false, true)
            .Should().BeFalse("on this Java Auto already takes the account's store");
        TrustStoreFallback.ShouldFallback(new TrustStoreSettings(), null, false, false, true).Should().BeFalse();
        TrustStoreFallback.ShouldFallback(new TrustStoreSettings { Type = TrustStoreSettings.MachineRoot }, Fixed, false, false, true)
            .Should().BeFalse("an explicit type is the operator's choice");
        TrustStoreFallback.ShouldFallback(new TrustStoreSettings { Type = "Off" }, Fixed, false, false, true).Should().BeFalse();
    }

    [Fact]
    public void JvmType_takes_the_account_store_once_Auto_has_fallen_back()
    {
        var auto = new TrustStoreSettings();
        auto.JvmType(Fixed).Should().Be(TrustStoreSettings.MachineRoot);
        auto.JvmType(Fixed, fellBack: true).Should().Be(TrustStoreSettings.UserRoot);
        new TrustStoreSettings { Type = "PKCS12", Path = "t.p12" }.JvmType(Fixed, fellBack: true).Should().Be("PKCS12");
    }

    [Fact]
    public void The_plan_says_whether_the_machine_store_reaches_the_agent()
    {
        ServiceSettings With(string jvmArgs, string? type = null) => new()
        {
            Url = "https://ci:8443", Proxy = { ForAgent = false }, TrustStore = { Type = type },
            Jvm = { Arguments = [.. AgentArgumentParser.Parse(jvmArgs)] },
        };

        AgentProxyJvmOptions.Build(With(""), false, java: Fixed).MachineStoreReachesAgent.Should().BeTrue();
        AgentProxyJvmOptions.Build(With(""), false, java: Fixed, trustStoreFellBack: true).MachineStoreReachesAgent
            .Should().BeFalse();
        AgentProxyJvmOptions.Build(With(""), false, java: null).MachineStoreReachesAgent.Should().BeFalse();
        AgentProxyJvmOptions.Build(With("-D" + AgentProxyJvmOptions.TrustStoreTypeName + "=Windows-MY"), false, java: Fixed)
            .MachineStoreReachesAgent.Should().BeFalse("Jvm:Arguments sets the trust store itself");
        AgentProxyJvmOptions.Build(With("", SettingValues.Off), false, java: Fixed).MachineStoreReachesAgent.Should().BeFalse();
    }

    [Fact]
    public void The_plan_carries_the_fallback()
    {
        var settings = new ServiceSettings { Url = "https://ci:8443", Proxy = { ForAgent = false } };
        AgentProxyJvmOptions.Build(settings, false, java: Fixed, trustStoreFellBack: true).Arguments
            .Should().Contain("-D" + AgentProxyJvmOptions.TrustStoreTypeName + "=" + TrustStoreSettings.UserRoot);
    }
}
