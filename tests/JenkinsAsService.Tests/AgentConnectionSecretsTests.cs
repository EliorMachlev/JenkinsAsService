// Copyright (c) 2024 All rights reserved
using FluentAssertions;
using NSubstitute;

namespace JenkinsAsService.Tests;

public class AgentConnectionSecretsTests
{
    private readonly ISecretResolver _resolver = Substitute.For<ISecretResolver>();

    public AgentConnectionSecretsTests() => _resolver.Resolve(Arg.Any<ServiceSettings>()).Returns("agent-secret-value");

    [Fact]
    public void WithoutUserNamesOrHeadersOnlyTheAgentSecretIsResolved()
    {
        var secrets = AgentConnectionSecrets.Resolve(new ServiceSettings(), _resolver);

        secrets.AgentSecret.Should().Be("agent-secret-value");
        secrets.HasProxyCredentials.Should().BeFalse();
        secrets.HasHttpCredentials.Should().BeFalse();
        secrets.ProxyCredentialPair.Should().BeNull();
        secrets.HttpCredentialPair.Should().BeNull();
        secrets.WebSocketHeaders.Should().BeEmpty();
        _resolver.DidNotReceiveWithAnyArgs().ResolveProtected(default!, default!);
    }

    [Fact]
    public void EverySecretAndEachCredentialPairIsRedacted()
    {
        var settings = new ServiceSettings();
        settings.Proxy.Username = "pxuser";
        settings.HttpAuth.Username = "bauser";
        settings.Inbound.WebSocketHeaders = "protected";
        _resolver.ResolveProtected(settings, ProtectedSetting.ProxyPassword).Returns("proxy-pass");
        _resolver.ResolveProtected(settings, ProtectedSetting.HttpPassword).Returns("http-pass");
        _resolver.ResolveProtected(settings, ProtectedSetting.WebSocketHeaders).Returns("X-Token=header-secret");
        settings.TrustStore = new() { Type = "PKCS12", Path = "ca.p12", Password = "stored" };
        _resolver.ResolveProtected(settings, ProtectedSetting.TrustStorePassword).Returns("store-pass");

        var secrets = AgentConnectionSecrets.Resolve(settings, _resolver);

        secrets.ProxyCredentialPair.Should().Be("pxuser:proxy-pass");
        secrets.HttpCredentialPair.Should().Be("bauser:http-pass");
        var line = "agent-secret-value proxy-pass http-pass header-secret store-pass "
                   + Convert.ToBase64String("pxuser:proxy-pass"u8.ToArray()) + " "
                   + Convert.ToBase64String("bauser:http-pass"u8.ToArray());
        var redacted = SecretRedactor.Redact(line, secrets.RedactionPatterns);
        foreach (var secret in new[] { "agent-secret-value", "proxy-pass", "http-pass", "header-secret", "store-pass", "cHh1c2Vy", "YmF1c2Vy" })
        {
            redacted.Should().NotContain(secret);
        }
    }

    [Theory]
    [InlineData("-Djavax.net.ssl.trustStore=other.p12", false)]
    [InlineData("-Djavax.net.ssl.trustStoreType=JKS", false)]
    [InlineData("-Xmx1g", true)]
    public void ATrustStoreThatJvmArgumentsReplacesHasNoPasswordToResolve(string jvmArguments, bool resolved)
    {
        var settings = new ServiceSettings
        {
            TrustStore = new() { Type = "PKCS12", Path = "ca.p12", Password = "stored" },
            Jvm = { Arguments = [jvmArguments] },
        };
        _resolver.ResolveProtected(settings, ProtectedSetting.TrustStorePassword)
            .Returns(_ => throw new InvalidOperationException("cannot be resolved"));

        var act = () => AgentConnectionSecrets.Resolve(settings, _resolver);

        if (resolved)
        {
            act.Should().Throw<InvalidOperationException>().WithMessage("cannot be resolved");
        }
        else
        {
            act.Should().NotThrow().Which.HasTrustStorePassword.Should().BeFalse();
        }
    }

    [Theory]
    [InlineData(nameof(ProtectedSetting.ProxyPassword), "badévalue")]
    [InlineData(nameof(ProtectedSetting.HttpPassword), "bad\nvalue")]
    [InlineData(nameof(ProtectedSetting.TrustStorePassword), "bad\nvalue")]
    [InlineData(nameof(ProtectedSetting.WebSocketHeaders), "no-equals-sign-in-bad-value")]
    public void AnUnusableDecryptedValueIsRefusedWithoutEchoingIt(string settingName, string value)
    {
        var setting = (ProtectedSetting)typeof(ProtectedSetting).GetProperty(settingName)!.GetValue(null)!;
        var settings = new ServiceSettings();
        settings.Proxy.Username = "pxuser";
        settings.HttpAuth.Username = "bauser";
        settings.Inbound.WebSocketHeaders = "protected";
        settings.TrustStore = new() { Type = "PKCS12", Path = "ca.p12", Password = "stored" };
        _resolver.ResolveProtected(settings, Arg.Any<ProtectedSetting>()).Returns(
            ci => ci.ArgAt<ProtectedSetting>(1) == setting ? value
                : ci.ArgAt<ProtectedSetting>(1) == ProtectedSetting.WebSocketHeaders ? "X-Ok=fine" : "fine");

        var act = () => AgentConnectionSecrets.Resolve(settings, _resolver);

        act.Should().Throw<InvalidOperationException>().Which.Message.Should().NotContain("bad");
    }
}
