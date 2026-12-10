// Copyright (c) 2024 All rights reserved

using System.Net;
using System.Net.Sockets;

namespace JenkinsAsService;

public sealed class TcpConnectivityChecker : IConnectivityChecker
{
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
        _logger.LogDebug("Testing TCP connectivity to {Host}:{Port} (timeout {Timeout}ms per address)", host, port, timeoutMs);

        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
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

        var failure = await ConnectToAny(addresses, port, timeoutMs, ConnectSocket, ct);
        if (failure is not null)
        {
            throw Unreachable(host, port, failure.Reason, failure.TimedOut ? timeoutMs : null);
        }

        stopwatch.Stop();
        _logger.LogInformation("Jenkins reachable at {Host}:{Port} ({LatencyMs}ms)",
            host, port, stopwatch.ElapsedMilliseconds);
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

    private static async Task ConnectSocket(IPEndPoint endpoint, CancellationToken ct)
    {
        using var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(endpoint, ct);
    }

    private InvalidOperationException Unreachable(string host, int port, string reason, int? timedOutAfterMs = null)
    {
        if (timedOutAfterMs is { } timeout)
        {
            _logger.LogWarning("Connectivity test to {Host}:{Port} timed out after {Timeout}ms", host, port, timeout);
            return new InvalidOperationException($"Cannot reach Jenkins at '{host}' on port {port} (timed out after {timeout}ms)");
        }

        _logger.LogWarning("Connectivity test to {Host}:{Port} failed: {Reason}", host, port, reason);
        return new InvalidOperationException($"Cannot reach Jenkins at '{host}' on port {port}: {reason}");
    }
}
