// Copyright (c) 2024 All rights reserved
using System.Net;
using System.Net.Sockets;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;

namespace JenkinsAsService.Tests;

public class TcpConnectivityCheckerTests
{
    private static readonly IPAddress First = IPAddress.Parse("2001:db8::1");
    private static readonly IPAddress Second = IPAddress.Parse("192.0.2.1");

    // Never answers: only the attempt's own token ends it.
    private static Task Hang(CancellationToken ct) => Task.Delay(Timeout.Infinite, ct);

    [Fact]
    public async Task An_address_that_never_answers_does_not_use_up_the_next_ones_time()
    {
        var tried = new List<IPAddress>();
        var failure = await TcpConnectivityChecker.ConnectToAny([First, Second], 8443, 200, (endpoint, ct) =>
        {
            tried.Add(endpoint.Address);
            return endpoint.Address.Equals(First) ? Hang(ct) : Task.CompletedTask;
        }, CancellationToken.None);

        failure.Should().BeNull();
        tried.Should().Equal(First, Second);
    }

    [Fact]
    public async Task Every_address_timing_out_is_reported_as_a_timeout()
    {
        var failure = await TcpConnectivityChecker.ConnectToAny([First, Second], 8443, 50,
            (_, ct) => Hang(ct), CancellationToken.None);

        failure.Should().Be(new TcpConnectivityChecker.ConnectFailure("timed out after 50ms", TimedOut: true));
    }

    [Fact]
    public async Task A_refusal_is_reported_over_a_timeout()
    {
        var refusal = new SocketException((int)SocketError.ConnectionRefused);
        var failure = await TcpConnectivityChecker.ConnectToAny([First, Second], 8443, 50,
            (endpoint, ct) => endpoint.Address.Equals(First) ? Task.FromException(refusal) : Hang(ct),
            CancellationToken.None);

        failure.Should().Be(new TcpConnectivityChecker.ConnectFailure(refusal.Message, TimedOut: false));
    }

    [Fact]
    public async Task The_first_address_that_answers_ends_the_search()
    {
        var tried = new List<IPAddress>();
        var failure = await TcpConnectivityChecker.ConnectToAny([First, Second], 8443, 200, (endpoint, _) =>
        {
            tried.Add(endpoint.Address);
            return Task.CompletedTask;
        }, CancellationToken.None);

        failure.Should().BeNull();
        tried.Should().Equal(First);
    }

    [Fact]
    public async Task A_stop_is_not_mistaken_for_a_timeout()
    {
        using var stop = new CancellationTokenSource(50);

        var act = () => TcpConnectivityChecker.ConnectToAny([First, Second], 8443, 60_000,
            (_, ct) => Hang(ct), stop.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task A_listening_loopback_port_is_reachable()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var checker = new TcpConnectivityChecker(NullLogger<TcpConnectivityChecker>.Instance);

            var act = () => checker.Check("127.0.0.1", port, 2_000, CancellationToken.None);

            await act.Should().NotThrowAsync();
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task A_closed_loopback_port_is_unreachable_naming_the_host_and_port()
    {
        var port = TestVerifiers.ClosedLoopbackPort();
        var checker = new TcpConnectivityChecker(NullLogger<TcpConnectivityChecker>.Instance);

        var act = () => checker.Check("127.0.0.1", port, 500, CancellationToken.None);

        (await act.Should().ThrowAsync<InvalidOperationException>())
            .Which.Message.Should().Contain($"'127.0.0.1' on port {port}");
    }
}
