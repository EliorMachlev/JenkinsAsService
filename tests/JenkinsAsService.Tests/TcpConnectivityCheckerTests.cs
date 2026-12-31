// Copyright (c) 2024 All rights reserved
using System.Net;
using System.Net.Sockets;
using System.Text;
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
    public async Task AnAddressThatNeverAnswersDoesNotUseUpTheNextOnesTime()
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
    public async Task EveryAddressTimingOutIsReportedAsATimeout()
    {
        var failure = await TcpConnectivityChecker.ConnectToAny([First, Second], 8443, 50,
            (_, ct) => Hang(ct), CancellationToken.None);

        failure.Should().Be(new TcpConnectivityChecker.ConnectFailure("timed out after 50ms", TimedOut: true));
    }

    [Fact]
    public async Task ARefusalIsReportedOverATimeout()
    {
        var refusal = new SocketException((int)SocketError.ConnectionRefused);
        var failure = await TcpConnectivityChecker.ConnectToAny([First, Second], 8443, 50,
            (endpoint, ct) => endpoint.Address.Equals(First) ? Task.FromException(refusal) : Hang(ct),
            CancellationToken.None);

        failure.Should().Be(new TcpConnectivityChecker.ConnectFailure(refusal.Message, TimedOut: false));
    }

    [Fact]
    public async Task TheFirstAddressThatAnswersEndsTheSearch()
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
    public async Task AStopIsNotMistakenForATimeout()
    {
        using var stop = new CancellationTokenSource(50);

        var act = () => TcpConnectivityChecker.ConnectToAny([First, Second], 8443, 60_000,
            (_, ct) => Hang(ct), stop.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task AListeningLoopbackPortIsReachable()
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
    public async Task AClosedLoopbackPortIsUnreachableNamingTheHostAndPort()
    {
        var port = TestVerifiers.ClosedLoopbackPort();
        var checker = new TcpConnectivityChecker(NullLogger<TcpConnectivityChecker>.Instance);

        var act = () => checker.Check("127.0.0.1", port, 500, CancellationToken.None);

        (await act.Should().ThrowAsync<InvalidOperationException>())
            .Which.Message.Should().Contain($"'127.0.0.1' on port {port}");
    }

    // A proxy that reads one request and answers it; a null answer closes the connection, an empty one says nothing.
    private static async Task<(Exception? Failure, string Request)> AskProxy(string? answer, string? credentials = null,
        string host = "agents.corp", int answerTimeoutMs = 5_000)
    {
        var ct = TestContext.Current.CancellationToken;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var done = new TaskCompletionSource();
        var proxy = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(ct);
            var stream = client.GetStream();
            var request = "";
            var buffer = new byte[1024];
            while (!request.EndsWith("\r\n\r\n", StringComparison.Ordinal))
            {
                var read = await stream.ReadAsync(buffer, ct);
                if (read == 0)
                {
                    break;
                }

                request += Encoding.UTF8.GetString(buffer, 0, read);
            }

            if (answer is not null)
            {
                await stream.WriteAsync(Encoding.UTF8.GetBytes(answer), ct);
                await done.Task.WaitAsync(ct);
            }

            return request;
        }, ct);

        var checker = new TcpConnectivityChecker(NullLogger<TcpConnectivityChecker>.Instance);
        var failure = await Record.ExceptionAsync(() => checker.CheckThroughProxy("127.0.0.1",
            ((IPEndPoint)listener.LocalEndpoint).Port, credentials, host, 50000, 2_000, answerTimeoutMs, ct));
        done.SetResult();
        return (failure, await proxy);
    }

    [Fact]
    public async Task AProxyThatConnectsIsAskedAsRemotingAsks()
    {
        var (failure, request) = await AskProxy("HTTP/1.1 200 Connection established\r\n\r\n", "user:pass");

        failure.Should().BeNull();
        request.Should().Be("CONNECT agents.corp:50000 HTTP/1.1\r\nHost: agents.corp\r\n"
            + "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n");
    }

    [Fact]
    public async Task AnIPv6EndpointHasNoBracketsAsInRemotingAndNoCredentialsAreSentWithoutAny()
    {
        var (_, request) = await AskProxy("HTTP/1.1 200 OK\r\n\r\n", host: "2001:db8::1");

        request.Should().Be("CONNECT 2001:db8::1:50000 HTTP/1.1\r\nHost: 2001:db8::1\r\n\r\n");
    }

    [Theory]
    [InlineData("HTTP/1.1 403 Forbidden\r\n\r\n", "it answered 'HTTP/1.1 403 Forbidden'")]
    [InlineData(null, "it closed the connection without an answer")]
    [InlineData("", "no answer within 200ms")]
    public async Task AProxyThatDoesNotConnectIsAFailure(string? answer, string reason)
    {
        var (failure, _) = await AskProxy(answer, "user:pass", answerTimeoutMs: answer == "" ? 200 : 5_000);

        failure.Should().BeOfType<InvalidOperationException>().Which.Message.Should()
            .Contain("'agents.corp' on port 50000").And.Contain(reason).And.NotContain("pass");
    }
}
