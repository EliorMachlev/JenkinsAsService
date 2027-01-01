// Copyright (c) 2024 All rights reserved

using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary><see cref="IAgentProcess.Connections"/> against real connections (#227).</summary>
public sealed class AgentConnectionsTests
{
    private static readonly TimeSpan Generous = TimeSpan.FromSeconds(60);

    [Fact]
    public async Task AConnectionToALinkLocalAddressIsListedWithItsScope()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Needs the Windows TCP table.");
        var address = NetworkInterface.GetAllNetworkInterfaces()
            .Where(i => i.OperationalStatus == OperationalStatus.Up)
            .SelectMany(i => i.GetIPProperties().UnicastAddresses)
            .FirstOrDefault(a => a.Address is { IsIPv6LinkLocal: true, ScopeId: > 0 }
                && a.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred)?.Address;
        Assert.SkipWhen(address is null, "Needs a link-local IPv6 address.");

        await OnlyAConnectionTheProcessOpenedToAnotherOneIsListed(address.ToString());
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    public async Task OnlyAConnectionTheProcessOpenedToAnotherOneIsListed(string address)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Needs the Windows TCP table.");
        var token = TestContext.Current.CancellationToken;
        using var listener = new TcpListener(IPAddress.Parse(address), 0);
        listener.Start();
        var server = (IPEndPoint)listener.LocalEndpoint;

        var startInfo = new ProcessStartInfo("powershell.exe")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var argument in new[]
                 {
                     "-NoProfile", "-NonInteractive", "-Command",
                     $"$c = New-Object Net.Sockets.TcpClient; $c.Client = New-Object Net.Sockets.Socket([Net.IPAddress]::Parse('{address}').AddressFamily, 'Stream', 'Tcp'); "
                     + $"$c.Client.Connect([Net.IPAddress]::Parse('{address}'), {server.Port}); Start-Sleep 300",
                 })
        {
            startInfo.ArgumentList.Add(argument);
        }

        using var agent = new AgentProcessLauncher().Start(
            startInfo, _ => { }, AgentJobLimits.None with { EndWithService = true });
        try
        {
            using var accepted = await listener.AcceptTcpClientAsync(token).AsTask().WaitAsync(Generous, token);
            var opened = new AgentConnection((IPEndPoint)accepted.Client.RemoteEndPoint!, server);
            agent.Connections().Should().Contain(opened);
            AgentConnections.Of(Environment.ProcessId, []).Should().NotContain(
                new AgentConnection(opened.Remote, opened.Local), "this process accepted it");

            accepted.Close();
            agent.Kill();
            await agent.Exited.WaitAsync(Generous, token);
            agent.Connections().Should().BeEmpty();
        }
        finally
        {
            agent.KillAll();
        }
    }

    [Fact]
    public async Task AnAcceptedConnectionStaysLeftOutWhenTheListenerHasGone()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Needs the Windows TCP table.");
        var token = TestContext.Current.CancellationToken;
        using var ready = new TcpListener(IPAddress.Loopback, 0);
        ready.Start();

        // The process listens, says on which port, accepts one connection and stops listening when told to.
        var startInfo = new ProcessStartInfo("powershell.exe")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var argument in new[]
                 {
                     "-NoProfile", "-NonInteractive", "-Command",
                     "$l = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback), 0; $l.Start(); "
                     + $"$c = New-Object Net.Sockets.TcpClient '127.0.0.1', {((IPEndPoint)ready.LocalEndpoint).Port}; "
                     + "$s = $c.GetStream(); $w = New-Object IO.StreamWriter $s; $w.AutoFlush = $true; "
                     + "$w.WriteLine($l.LocalEndpoint.Port); $a = $l.AcceptTcpClient(); $w.WriteLine('accepted'); "
                     + "[void]$s.ReadByte(); $l.Stop(); $w.WriteLine('stopped'); Start-Sleep 300",
                 })
        {
            startInfo.ArgumentList.Add(argument);
        }

        using var agent = new AgentProcessLauncher().Start(
            startInfo, _ => { }, AgentJobLimits.None with { EndWithService = true });
        try
        {
            using var control = await ready.AcceptTcpClientAsync(token).AsTask().WaitAsync(Generous, token);
            using var reader = new StreamReader(control.GetStream());
            var port = int.Parse((await ReadAsync())!, System.Globalization.CultureInfo.InvariantCulture);
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, port, token);
            (await ReadAsync()).Should().Be("accepted");
            agent.Connections().Should().NotBeNull().And.NotContain(c => c.Local.Port == port);

            control.GetStream().WriteByte(1);
            (await ReadAsync()).Should().Be("stopped");
            agent.Connections().Should().Contain(c => c.Remote.Equals(ready.LocalEndpoint), "it opened that one")
                .And.NotContain(c => c.Local.Port == port, "it accepted that one while it was listening");

            async Task<string?> ReadAsync() => await reader.ReadLineAsync(token).AsTask().WaitAsync(Generous, token);
        }
        finally
        {
            agent.KillAll();
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void APortCountsAsListenedOnUntilNothingUsesIt(bool accepted)
    {
        var any = new IPEndPoint(IPAddress.Any, 0);
        var local = new IPEndPoint(IPAddress.Loopback, 50000);
        var listener = new AgentConnections.Row(TcpState.Listen, local, any);
        var connection = new AgentConnections.Row(
            TcpState.Established, local, new IPEndPoint(IPAddress.Parse("192.0.2.1"), 443));
        HashSet<int> listened = [];
        AgentConnections.Opened(accepted ? [listener, connection] : [listener], listened).Should().BeEmpty();

        // The listener has gone. What it accepted is still there, or the port is free.
        AgentConnections.Opened(accepted ? [connection] : [], listened).Should().BeEmpty();

        AgentConnections.Opened([connection], listened).Should().HaveCount(accepted ? 0 : 1);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    public async Task AConnectionBetweenTwoSocketsOfTheProcessIsNotListed(string address)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Needs the Windows TCP table.");
        var token = TestContext.Current.CancellationToken;
        using var listener = new TcpListener(IPAddress.Parse(address), 0);
        listener.Start();
        var server = (IPEndPoint)listener.LocalEndpoint;
        using var client = new TcpClient(server.AddressFamily);
        await client.ConnectAsync(server, token);
        using var accepted = await listener.AcceptTcpClientAsync(token);
        listener.Stop(); // as a JVM does: only the pair stays

        AgentConnections.Of(Environment.ProcessId, []).Should().NotBeNull()
            .And.NotContain(c => c.Local.Port == server.Port || c.Remote.Port == server.Port);
    }
}
