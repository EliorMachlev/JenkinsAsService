// Copyright (c) 2024 All rights reserved

using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace JenkinsAsService;

/// <summary>A TCP connection a process opened; the same one as long as both ends are the same.</summary>
public readonly record struct AgentConnection(IPEndPoint Local, IPEndPoint Remote);

/// <summary>
/// The TCP connections of the agent, as Windows lists them. They show that the agent is connected whatever its own
/// logging leaves out.
/// </summary>
internal static class AgentConnections
{
    /// <summary>A row of the TCP table. Windows numbers the states as <see cref="TcpState"/> does.</summary>
    internal readonly record struct Row(TcpState State, IPEndPoint Local, IPEndPoint Remote);

    /// <summary>
    /// The established connections the process opened to another one; null when they cannot be listed. Left out are
    /// those it accepted, and those between two sockets of its own, which a JVM may use internally. Never throws.
    /// </summary>
    /// <param name="processId">The process.</param>
    /// <param name="listened">The ports the process was seen listening on and still uses, kept by the caller from call
    /// to call: a connection it accepted outlives the listener.</param>
    internal static IReadOnlyCollection<AgentConnection>? Of(int processId, HashSet<int> listened)
    {
        if (!OperatingSystem.IsWindows()
            || Rows(NativeMethods.AfInet, processId) is not { } rows
            || Rows(NativeMethods.AfInet6, processId) is not { } rowsV6)
        {
            return null;
        }

        rows.AddRange(rowsV6);
        return Opened(rows, listened);
    }

    /// <summary>The connections among the process's rows that <see cref="Of"/> returns.</summary>
    internal static IReadOnlyCollection<AgentConnection> Opened(IReadOnlyCollection<Row> rows, HashSet<int> listened)
    {
        // A port nothing uses any more is forgotten: Windows may give it to a connection the process opens.
        listened.IntersectWith(rows.Select(r => r.Local.Port));
        listened.UnionWith(rows.Where(r => r.State == TcpState.Listen).Select(r => r.Local.Port));
        var established = rows.Where(r => r.State == TcpState.Established)
            .Select(r => new AgentConnection(r.Local, r.Remote)).ToHashSet();
        return established
            .Where(c => !listened.Contains(c.Local.Port) && !established.Contains(new AgentConnection(c.Remote, c.Local)))
            .ToList();
    }

    // The process's rows of one address family's table; null when it cannot be read.
    private static List<Row>? Rows(int family, int processId)
    {
        var size = 16 * 1024;
        for (var attempt = 0; attempt < 5; attempt++)
        {
            var table = new byte[size];
            switch (NativeMethods.GetExtendedTcpTable(
                        table, ref size, false, family, NativeMethods.TcpTableOwnerPidAll, 0))
            {
                case NativeMethods.NoError:
                    return Parse(table, family, processId);
                case NativeMethods.ErrorInsufficientBuffer:
                    size += 4 * 1024; // the table can grow until the next call
                    break;
                case NativeMethods.ErrorNotSupported or NativeMethods.ErrorNoData:
                    return []; // the address family is not installed
                default:
                    return null;
            }
        }

        return null;
    }

    // A count, then MIB_TCPROW_OWNER_PID or MIB_TCP6ROW_OWNER_PID rows. Ports are in network byte order.
    private static List<Row> Parse(ReadOnlySpan<byte> table, int family, int processId)
    {
        var v6 = family == NativeMethods.AfInet6;
        var rowSize = v6 ? 56 : 24;
        var count = BitConverter.ToInt32(table);
        var rows = new List<Row>();
        for (var i = 0; i < count; i++)
        {
            var row = table.Slice(sizeof(int) + i * rowSize, rowSize);
            if (BitConverter.ToInt32(row[(rowSize - sizeof(int))..]) != processId)
            {
                continue;
            }

            rows.Add(v6
                ? new Row((TcpState)BitConverter.ToInt32(row[48..]), EndPointV6(row), EndPointV6(row[24..]))
                : new Row((TcpState)BitConverter.ToInt32(row), EndPoint(row[4..8], row[8..]), EndPoint(row[12..16], row[16..])));
        }

        return rows;
    }

    private static IPEndPoint EndPoint(ReadOnlySpan<byte> address, ReadOnlySpan<byte> port) =>
        new(new IPAddress(address), BinaryPrimitives.ReadUInt16BigEndian(port));

    // The address, its scope ID and the port. The scope tells apart link-local addresses of different interfaces.
    private static IPEndPoint EndPointV6(ReadOnlySpan<byte> end) =>
        new(new IPAddress(end[..16], BitConverter.ToUInt32(end[16..])), BinaryPrimitives.ReadUInt16BigEndian(end[20..]));

    private static class NativeMethods
    {
        internal const int AfInet = 2;
        internal const int AfInet6 = 23;
        internal const int TcpTableOwnerPidAll = 5;
        internal const uint NoError = 0;
        internal const uint ErrorNotSupported = 50;
        internal const uint ErrorInsufficientBuffer = 122;
        internal const uint ErrorNoData = 232;

        [DllImport("iphlpapi.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern uint GetExtendedTcpTable([Out] byte[] table, ref int size,
            [MarshalAs(UnmanagedType.Bool)] bool sorted, int family, int tableClass, uint reserved);
    }
}
