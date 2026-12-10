// Copyright (c) 2024 All rights reserved
using FluentAssertions;
using NSubstitute;
using NSubstitute.ExceptionExtensions;

namespace JenkinsAsService.Tests;

public class CachingSecretResolverTests
{
    private readonly ISecretResolver _inner = Substitute.For<ISecretResolver>();

    private static ServiceSettings Settings(string httpPassword = "stored-http", string proxyPassword = "stored-proxy",
        SecretMode mode = SecretMode.Dpapi) => new()
    {
        Secret = new() { Value = "stored-secret", Mode = mode },
        Connection = new() { HttpPassword = httpPassword, ProxyPassword = proxyPassword },
    };

    [Fact]
    public void The_jar_client_and_the_worker_unprotect_a_password_once_between_them()
    {
        _inner.ResolveProtected(Arg.Any<ServiceSettings>(), ProtectedSetting.HttpPassword).Returns("plain-http");
        var sut = new CachingSecretResolver(_inner);

        // Two bindings of the same configuration, as Program and the worker each have their own.
        sut.ResolveProtected(Settings(), ProtectedSetting.HttpPassword).Should().Be("plain-http");
        sut.ResolveProtected(Settings(), ProtectedSetting.HttpPassword).Should().Be("plain-http");

        _inner.Received(1).ResolveProtected(Arg.Any<ServiceSettings>(), ProtectedSetting.HttpPassword);
    }

    [Fact]
    public void A_failure_is_not_kept_so_every_caller_sees_it()
    {
        _inner.ResolveProtected(Arg.Any<ServiceSettings>(), ProtectedSetting.ProxyPassword)
            .Throws(new InvalidOperationException("Connection:ProxyPassword could not be resolved"));
        var sut = new CachingSecretResolver(_inner);

        var act = () => sut.ResolveProtected(Settings(), ProtectedSetting.ProxyPassword);

        act.Should().Throw<InvalidOperationException>();
        act.Should().Throw<InvalidOperationException>();
        _inner.Received(2).ResolveProtected(Arg.Any<ServiceSettings>(), ProtectedSetting.ProxyPassword);
    }

    [Fact]
    public void A_different_stored_value_or_mode_is_resolved_on_its_own()
    {
        _inner.ResolveProtected(Arg.Any<ServiceSettings>(), ProtectedSetting.HttpPassword)
            .Returns(call => "plain-" + call.Arg<ServiceSettings>().Connection.HttpPassword);
        var sut = new CachingSecretResolver(_inner);

        sut.ResolveProtected(Settings(httpPassword: "a"), ProtectedSetting.HttpPassword).Should().Be("plain-a");
        sut.ResolveProtected(Settings(httpPassword: "b"), ProtectedSetting.HttpPassword).Should().Be("plain-b");
        sut.ResolveProtected(Settings(httpPassword: "a", mode: SecretMode.Unprotected), ProtectedSetting.HttpPassword).Should().Be("plain-a");

        _inner.Received(3).ResolveProtected(Arg.Any<ServiceSettings>(), ProtectedSetting.HttpPassword);
    }

    [Fact]
    public void Settings_that_share_a_stored_value_do_not_share_a_plaintext()
    {
        _inner.ResolveProtected(Arg.Any<ServiceSettings>(), ProtectedSetting.HttpPassword).Returns("plain-http");
        _inner.ResolveProtected(Arg.Any<ServiceSettings>(), ProtectedSetting.ProxyPassword).Returns("plain-proxy");
        var sut = new CachingSecretResolver(_inner);
        var settings = Settings(httpPassword: "same", proxyPassword: "same");

        sut.ResolveProtected(settings, ProtectedSetting.HttpPassword).Should().Be("plain-http");
        sut.ResolveProtected(settings, ProtectedSetting.ProxyPassword).Should().Be("plain-proxy");
    }
}
