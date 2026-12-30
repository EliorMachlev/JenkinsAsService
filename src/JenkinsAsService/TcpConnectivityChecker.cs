// Copyright (c) 2024 All rights reserved

using System.Net;
using System.Net.Sockets;
using System.Text;

namespace JenkinsAsService;

public sealed class TcpConnectivityChecker : IConnectivityChecker
{
    // The longest status line read from a proxy: enough to say what it answered.
    private const int MaxStatusLine = 200;

    private readonly ILogger<TcpConnectivityChecker> _logger;

    public TcpConnectivityChecker(ILogger<TcpConnectivityChecker> logger)
    {
        _logger = logger;
    }

    /// <summary>
    /// Resolves <paramref name="host"/> and connects to each of its addresses in turn until one answers. Name
    /// resolution and every address get <paramref name="timeoutMs"/> of their own, so an address that drops the
    /// connect (an IPv6 address with no route, say) does not use up the time the next one needs.
    /// </summary>
    public async Task Check(string host, int port, int timeoutMs, CancellationToken ct)
    {
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        using (await Connect(host, port, timeoutMs, ct))
        {
            _logger.JenkinsReachable(host, port, stopwatch.ElapsedMilliseconds);
        }
    }

    /// <inheritdoc />
    public async Task CheckThroughProxy(string proxyHost, int proxyPort, string? proxyCredentials, string host, int port,
        int timeoutMs, int answerTimeoutMs, CancellationToken ct)
    {
        _logger.AskingProxy(proxyHost, proxyPort, host, port);
        using var socket = await Connect(proxyHost, proxyPort, timeoutMs, ct);
        await using var stream = new NetworkStream(socket);
        using var answer = CancellationTokenSource.CreateLinkedTokenSource(ct);
        answer.CancelAfter(answerTimeoutMs);

        string? refusal;
        try
        {
            await stream.WriteAsync(ConnectRequest(host, port, proxyCredentials), answer.Token);
            var status = await ReadStatusLine(stream, answer.Token);
            refusal = status is null ? "it closed the connection without an answer"
                : IsAccepted(status) ? null
                : $"it answered '{status}'";
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            refusal = $"no answer within {answerTimeoutMs}ms";
        }
        catch (IOException ex)
        {
            refusal = ex.Message;
        }

        if (refusal is not null)
        {
            var reason = $"the proxy {proxyHost}:{proxyPort} does not connect to it: {refusal}";
            throw Unreachable(host, port, reason);
        }

        _logger.ProxyConnects(proxyHost, proxyPort, host, port);
    }

    // The request remoting sends (JnlpAgentEndpoint.open), so the proxy judges both alike.
    private static byte[] ConnectRequest(string host, int port, string? credentials)
    {
        var name = host.Contains(':', StringComparison.Ordinal) ? $"[{host}]" : host;
        var authorization = credentials is null
            ? ""
            : $"Proxy-Authorization: Basic {Convert.ToBase64String(Encoding.UTF8.GetBytes(credentials))}\r\n";
        return Encoding.UTF8.GetBytes($"CONNECT {name}:{port} HTTP/1.1\r\nHost: {name}\r\n{authorization}\r\n");
    }

    // As remoting: the second word is 200, nothing else will do.
    private static bool IsAccepted(string status) => status.Split(' ') is [_, "200", ..];

    /// <summary>The first line of the answer without control characters (it is logged), cut at
    /// <see cref="MaxStatusLine"/>; null when the connection closed before any.</summary>
    private static async Task<string?> ReadStatusLine(NetworkStream stream, CancellationToken ct)
    {
        var line = new StringBuilder();
        var buffer = new byte[MaxStatusLine];
        while (line.Length < MaxStatusLine)
        {
            var read = await stream.ReadAsync(buffer, ct);
            if (read == 0)
            {
                break;
            }

            var end = Array.IndexOf(buffer, (byte)'\n', 0, read);
            foreach (var c in Encoding.ASCII.GetString(buffer, 0, end < 0 ? read : end).Where(c => !char.IsControl(c)))
            {
                line.Append(c);
            }

            if (end >= 0)
            {
                return line.ToString().Trim();
            }
        }

        return line.Length == 0 ? null : line.ToString(0, Math.Min(line.Length, MaxStatusLine)).Trim();
    }

    private async Task<Socket> Connect(string host, int port, int timeoutMs, CancellationToken ct)
    {
        _logger.TestingConnectivity(host, port, timeoutMs);

        IPAddress[] addresses;
        if (IPAddress.TryParse(host, out var literal))
        {
            // An address already (brackets and all for IPv6): nothing to look up.
            addresses = [literal];
        }
        else
        {
            using var resolve = CancellationTokenSource.CreateLinkedTokenSource(ct);
            resolve.CancelAfter(timeoutMs);
            try
            {
                // WaitAsync as well: not every platform can cancel a lookup that is already under way.
                addresses = await Dns.GetHostAddressesAsync(host, resolve.Token).WaitAsync(resolve.Token);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                throw Unreachable(host, port, $"name resolution timed out after {timeoutMs}ms");
            }
            catch (SocketException ex)
            {
                throw Unreachable(host, port, ex.Message);
            }
        }

        Socket? connected = null;
        var failure = await ConnectToAny(addresses, port, timeoutMs, async (endpoint, attempt) =>
            connected = await ConnectSocket(endpoint, attempt), ct);
        if (failure is not null)
        {
            throw Unreachable(host, port, failure.Reason, failure.TimedOut ? timeoutMs : null);
        }

        return connected!;
    }

    /// <summary>Why no address answered; <see cref="TimedOut"/> when every attempt ran out of time.</summary>
    internal sealed record ConnectFailure(string Reason, bool TimedOut);

    /// <summary>
    /// Tries <paramref name="connect"/> on each address in order, each with <paramref name="timeoutMs"/> of its own,
    /// and stops at the first that succeeds. Null on success, else why none did: the last refusal, or the timeout when
    /// every attempt timed out. A cancelled <paramref name="ct"/> throws.
    /// </summary>
    internal static async Task<ConnectFailure?> ConnectToAny(IReadOnlyList<IPAddress> addresses, int port, int timeoutMs,
        Func<IPEndPoint, CancellationToken, Task> connect, CancellationToken ct)
    {
        string? refused = null;
        foreach (var address in addresses)
        {
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(ct);
            attempt.CancelAfter(timeoutMs);
            try
            {
                await connect(new IPEndPoint(address, port), attempt.Token);
                return null;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                // This address timed out; the next one gets its own time.
            }
            catch (SocketException ex)
            {
                refused = ex.Message;
            }
        }

        return addresses.Count == 0
            ? new ConnectFailure("the name has no address", TimedOut: false)
            : refused is not null
                ? new ConnectFailure(refused, TimedOut: false)
                : new ConnectFailure($"timed out after {timeoutMs}ms", TimedOut: true);
    }

    private static async Task<Socket> ConnectSocket(IPEndPoint endpoint, CancellationToken ct)
    {
        var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(endpoint, ct);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private InvalidOperationException Unreachable(string host, int port, string reason, int? timedOutAfterMs = null)
    {
        if (timedOutAfterMs is { } timeout)
        {
            _logger.ConnectivityTimedOut(host, port, timeout);
            return new InvalidOperationException($"Cannot reach Jenkins at '{host}' on port {port} (timed out after {timeout}ms)");
        }

        _logger.ConnectivityFailed(host, port, reason);
        return new InvalidOperationException($"Cannot reach Jenkins at '{host}' on port {port}: {reason}");
    }
}
