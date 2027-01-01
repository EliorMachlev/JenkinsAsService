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
            AgentConnections.Of(Environment.ProcessId).Should().NotContain(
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

        AgentConnections.Of(Environment.ProcessId).Should().NotBeNull()
            .And.NotContain(c => c.Local.Port == server.Port || c.Remote.Port == server.Port);
    }
}
