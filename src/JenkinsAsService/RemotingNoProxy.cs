// Copyright (c) 2024 All rights reserved

using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace JenkinsAsService;

/// <summary>
/// Remoting's reading of <c>no_proxy</c> (<c>NoProxyEvaluator</c>), its quirks included: a name matches every host
/// that ends in it, case-sensitively, and an IPv4 subnet does not cover its first and last address.
/// </summary>
internal static class RemotingNoProxy
{
    /// <summary>Whether <paramref name="host"/> (an IPv6 address without brackets) is reached without
    /// <c>http_proxy</c>, given the value of <c>no_proxy</c>.</summary>
    internal static bool Exempts(string? noProxy, string host)
    {
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var address = ParseAddress(host);
        if (address is not null && IPAddress.IsLoopback(address))
        {
            return true;
        }

        var value = noProxy ?? "";
        return value.Split(value.Contains(',', StringComparison.Ordinal) ? ',' : '|')
            .Select(WithoutLeadingDot)
            .Any(entry => entry.Length > 0 && Matches(entry, host, address));
    }

    private static bool Matches(string entry, string host, IPAddress? address)
    {
        if (ParseAddress(entry) is { } single)
        {
            return single.Equals(address);
        }

        if (ParseSubnet(entry) is { } subnet)
        {
            return address is { AddressFamily: AddressFamily.InterNetwork } && InSubnet(ToNumber(address), ToNumber(subnet.Network), subnet.Prefix);
        }

        return address is null && host.EndsWith(entry, StringComparison.Ordinal);
    }

    private static string WithoutLeadingDot(string entry)
    {
        var name = entry.Trim();
        name = name.StartsWith('.') ? name[1..] : name;
        return name.StartsWith("*.", StringComparison.Ordinal) ? name[2..] : name;
    }

    // .NET also reads "10" and "10.1" as IPv4 addresses; remoting does not.
    private static IPAddress? ParseAddress(string text) =>
        IPAddress.TryParse(text, out var address)
        && (address.AddressFamily == AddressFamily.InterNetworkV6 || text.Split('.').Length == 4)
            ? address
            : null;

    private static (IPAddress Network, int Prefix)? ParseSubnet(string entry) =>
        entry.Split('/') is [var network, var length]
        && ParseAddress(network) is { AddressFamily: AddressFamily.InterNetwork } address
        && int.TryParse(length, NumberStyles.None, CultureInfo.InvariantCulture, out var prefix) && prefix <= 32
            ? (address, prefix)
            : null;

    private static bool InSubnet(uint address, uint network, int prefix)
    {
        var hosts = prefix == 0 ? uint.MaxValue : (uint)((1UL << (32 - prefix)) - 1);
        var first = network & ~hosts;
        return address > first && address < (first | hosts);
    }

    private static uint ToNumber(IPAddress address) => BinaryPrimitives.ReadUInt32BigEndian(address.GetAddressBytes());
}
