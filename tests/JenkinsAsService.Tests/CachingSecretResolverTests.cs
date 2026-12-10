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
        _inner.ResolveHttpPassword(Arg.Any<ServiceSettings>()).Returns("plain-http");
        var sut = new CachingSecretResolver(_inner);

        // Two bindings of the same configuration, as Program and the worker each have their own.
        sut.ResolveHttpPassword(Settings()).Should().Be("plain-http");
        sut.ResolveHttpPassword(Settings()).Should().Be("plain-http");

        _inner.Received(1).ResolveHttpPassword(Arg.Any<ServiceSettings>());
    }

    [Fact]
    public void A_failure_is_not_kept_so_every_caller_sees_it()
    {
        _inner.ResolveProxyPassword(Arg.Any<ServiceSettings>())
            .Throws(new InvalidOperationException("Connection:ProxyPassword could not be resolved"));
        var sut = new CachingSecretResolver(_inner);

        var act = () => sut.ResolveProxyPassword(Settings());

        act.Should().Throw<InvalidOperationException>();
        act.Should().Throw<InvalidOperationException>();
        _inner.Received(2).ResolveProxyPassword(Arg.Any<ServiceSettings>());
    }

    [Fact]
    public void A_different_stored_value_or_mode_is_resolved_on_its_own()
    {
        _inner.ResolveHttpPassword(Arg.Any<ServiceSettings>())
            .Returns(call => "plain-" + call.Arg<ServiceSettings>().Connection.HttpPassword);
        var sut = new CachingSecretResolver(_inner);

        sut.ResolveHttpPassword(Settings(httpPassword: "a")).Should().Be("plain-a");
        sut.ResolveHttpPassword(Settings(httpPassword: "b")).Should().Be("plain-b");
        sut.ResolveHttpPassword(Settings(httpPassword: "a", mode: SecretMode.Unprotected)).Should().Be("plain-a");

        _inner.Received(3).ResolveHttpPassword(Arg.Any<ServiceSettings>());
    }

    [Fact]
    public void Settings_that_share_a_stored_value_do_not_share_a_plaintext()
    {
        _inner.ResolveHttpPassword(Arg.Any<ServiceSettings>()).Returns("plain-http");
        _inner.ResolveProxyPassword(Arg.Any<ServiceSettings>()).Returns("plain-proxy");
        var sut = new CachingSecretResolver(_inner);
        var settings = Settings(httpPassword: "same", proxyPassword: "same");

        sut.ResolveHttpPassword(settings).Should().Be("plain-http");
        sut.ResolveProxyPassword(settings).Should().Be("plain-proxy");
    }
}
