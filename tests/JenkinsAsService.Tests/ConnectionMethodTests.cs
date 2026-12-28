// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class ConnectionMethodTests
{
    [Theory]
    [InlineData(ConnectionMethod.Auto, ConnectionMethod.WebSocket)]      // Auto starts on WebSocket
    [InlineData(ConnectionMethod.WebSocket, ConnectionMethod.WebSocket)]
    [InlineData(ConnectionMethod.Https, ConnectionMethod.Https)]
    public void InitialEffectiveMethodPicksTheStartingTransport(ConnectionMethod configured, ConnectionMethod expected)
    {
        AgentTransport.InitialMethod(configured).Should().Be(expected);
    }

    [Theory]
    [InlineData(ConnectionMethod.WebSocket, ConnectionMethod.Https)]
    [InlineData(ConnectionMethod.Https, ConnectionMethod.WebSocket)]
    public void ToggleMethodFlipsBetweenTheTwoTransports(ConnectionMethod current, ConnectionMethod expected)
    {
        AgentTransport.Toggle(current).Should().Be(expected);
    }

    [Fact]
    public void TogglingTwiceReturnsToTheOriginal()
    {
        var once = AgentTransport.Toggle(ConnectionMethod.WebSocket);
        AgentTransport.Toggle(once).Should().Be(ConnectionMethod.WebSocket);
    }

    [Fact]
    public void MethodDefaultsToAuto()
    {
        new ServiceSettings().Inbound.Method.Should().Be(ConnectionMethod.Auto);
    }

    [Theory]
    // Only Auto hands reconnection to the watchdog (via -noReconnect) so a fast exit can trigger fallback.
    [InlineData(ConnectionMethod.Auto, true)]
    // Fixed transports keep the agent's own internal reconnect — no alternate transport to fall back to.
    [InlineData(ConnectionMethod.WebSocket, false)]
    [InlineData(ConnectionMethod.Https, false)]
    public void UsesWatchdogReconnectOnlyForAuto(ConnectionMethod configured, bool expected)
    {
        AgentTransport.UsesWatchdogReconnect(configured).Should().Be(expected);
    }

    [Theory]
    // Auto + a real fast exit (didn't stabilise) → fall back.
    [InlineData(ConnectionMethod.Auto, false, true, true)]
    // Auto but the run reached stability → keep the transport.
    [InlineData(ConnectionMethod.Auto, true, true, false)]
    // Auto but no real exit (recovery skipped — controller unreachable) → no toggle. Regression guard.
    [InlineData(ConnectionMethod.Auto, false, false, false)]
    // Explicit transports never fall back.
    [InlineData(ConnectionMethod.WebSocket, false, true, false)]
    [InlineData(ConnectionMethod.Https, false, true, false)]
    public void ShouldFallbackTransportOnlyOnRealUnstableAutoExit(
        ConnectionMethod configured, bool reachedStability, bool agentActuallyExited, bool expected)
    {
        AgentTransport.ShouldFallback(configured, reachedStability, agentActuallyExited)
            .Should().Be(expected);
    }
}
