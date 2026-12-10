// Copyright (c) 2024 All rights reserved
using FluentAssertions;
using NSubstitute;

namespace JenkinsAsService.Tests;

public class AgentConnectionSecretsTests
{
    private readonly ISecretResolver _resolver = Substitute.For<ISecretResolver>();

    public AgentConnectionSecretsTests() => _resolver.Resolve(Arg.Any<ServiceSettings>()).Returns("agent-secret-value");

    [Fact]
    public void Without_user_names_or_headers_only_the_agent_secret_is_resolved()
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
    public void Every_secret_and_each_credential_pair_is_redacted()
    {
        var settings = new ServiceSettings();
        settings.Connection.ProxyUsername = "pxuser";
        settings.Connection.HttpUsername = "bauser";
        settings.Connection.WebSocketHeaders = "protected";
        _resolver.ResolveProtected(settings, ProtectedSetting.ProxyPassword).Returns("proxy-pass");
        _resolver.ResolveProtected(settings, ProtectedSetting.HttpPassword).Returns("http-pass");
        _resolver.ResolveProtected(settings, ProtectedSetting.WebSocketHeaders).Returns("X-Token=header-secret");

        var secrets = AgentConnectionSecrets.Resolve(settings, _resolver);

        secrets.ProxyCredentialPair.Should().Be("pxuser:proxy-pass");
        secrets.HttpCredentialPair.Should().Be("bauser:http-pass");
        var line = "agent-secret-value proxy-pass http-pass header-secret "
                   + Convert.ToBase64String("pxuser:proxy-pass"u8.ToArray()) + " "
                   + Convert.ToBase64String("bauser:http-pass"u8.ToArray());
        var redacted = SecretRedactor.Redact(line, secrets.RedactionPatterns);
        foreach (var secret in new[] { "agent-secret-value", "proxy-pass", "http-pass", "header-secret", "cHh1c2Vy", "YmF1c2Vy" })
        {
            redacted.Should().NotContain(secret);
        }
    }

    [Theory]
    [InlineData(nameof(ProtectedSetting.ProxyPassword), "badévalue")]
    [InlineData(nameof(ProtectedSetting.HttpPassword), "bad\nvalue")]
    [InlineData(nameof(ProtectedSetting.WebSocketHeaders), "no-equals-sign-in-bad-value")]
    public void An_unusable_decrypted_value_is_refused_without_echoing_it(string settingName, string value)
    {
        var setting = (ProtectedSetting)typeof(ProtectedSetting).GetProperty(settingName)!.GetValue(null)!;
        var settings = new ServiceSettings();
        settings.Connection.ProxyUsername = "pxuser";
        settings.Connection.HttpUsername = "bauser";
        settings.Connection.WebSocketHeaders = "protected";
        _resolver.ResolveProtected(settings, Arg.Any<ProtectedSetting>()).Returns(
            ci => ci.ArgAt<ProtectedSetting>(1) == setting ? value
                : ci.ArgAt<ProtectedSetting>(1) == ProtectedSetting.WebSocketHeaders ? "X-Ok=fine" : "fine");

        var act = () => AgentConnectionSecrets.Resolve(settings, _resolver);

        act.Should().Throw<InvalidOperationException>().Which.Message.Should().NotContain("bad");
    }
}
