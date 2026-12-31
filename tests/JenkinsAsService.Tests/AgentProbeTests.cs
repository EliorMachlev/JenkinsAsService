// Copyright (c) 2024 All rights reserved

using System.Diagnostics;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary><c>Inbound:DirectProbe</c> <c>Jvm</c> (#191). The log lines are those of a real agent.jar.</summary>
public class AgentProbeTests
{
    private const string Direct = "agents.corp:50000";
    private const string Connecting = "INFO: Connecting to agents.corp:50000";
    private const string Refused = "java.io.IOException: Failed to connect to agents.corp:50000";

    private readonly CapturingLogger<AgentProbeTests> _logger = new();

    private Task Run(IAgentProcessLauncher launcher, TimeSpan? timeout = null, params string[] secrets) =>
        AgentProbe.RunAsync(launcher, new ProcessStartInfo("java.exe"), Direct, secrets, _logger,
            timeout ?? TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

    [Theory]
    [InlineData("INFO: Waiting for ProtocolStack to start.")]
    [InlineData("INFO: Remote identity confirmed: 5f:a4")]
    public async Task AConnectionIsEnoughAndTheProbeIsKilled(string line)
    {
        var java = new Java([Connecting, line]);

        await Run(java);

        java.Process.KillAllCount.Should().Be(1, "remoting would wait before it exits");
        java.Limits!.EndWithService.Should().BeTrue();
        _logger.Messages.Should().Contain(m => m.Contains("reaches " + Direct, StringComparison.Ordinal));
    }

    [Fact]
    public async Task ARefusedConnectionFailsWithItsCause()
    {
        var act = () => Run(new Java([Connecting, Refused, "\tat hudson.remoting.X", "Caused by: java.net.ConnectException: Connection refused"]));

        (await act.Should().ThrowAsync<AgentProbeFailedException>()).Which.Message.Should()
            .Contain("Failed to connect to agents.corp:50000 (java.net.ConnectException: Connection refused)");
    }

    [Fact]
    public async Task AnUnresolvedNameFails()
    {
        var act = () => Run(new Java([Connecting, "java.nio.channels.UnresolvedAddressException"]));

        (await act.Should().ThrowAsync<AgentProbeFailedException>()).Which.Message.Should().Contain("does not resolve");
    }

    [Fact]
    public async Task AConnectionStillPendingAtTheTimeoutFails()
    {
        var java = new Java([Connecting]);
        var act = () => Run(java, TimeSpan.FromMilliseconds(50));

        (await act.Should().ThrowAsync<AgentProbeFailedException>()).Which.Message.Should().Contain("did not connect within");
        java.Process.WasKilled.Should().BeTrue();
    }

    [Fact]
    public async Task ARunThatShowsNothingIsOnlyAWarning()
    {
        await Run(new Java(["Error: could not create the JVM"], exitCode: 1));

        _logger.Messages.Should().Contain(m => m.Contains("gave no result: java.exe exited with code 1", StringComparison.Ordinal));
    }

    [Fact]
    public async Task SecretsAreHiddenInTheFailure()
    {
        var act = () => Run(new Java([Refused + " PLANTED", "Caused by: x"]), null, "PLANTED");

        (await act.Should().ThrowAsync<AgentProbeFailedException>()).Which.Message.Should().NotContain("PLANTED");
    }

    [Fact]
    public void TheProbeKeepsTheAgentsJavaButNotItsLogin()
    {
        var agent = new ProcessStartInfo("java.exe") { WorkingDirectory = "work" };
        foreach (var argument in (string[])["-Dhttp.proxyHost=p", "-jar", "agent.jar", "-secret", "PLANTED", "-name", "node",
            "-workDir", "work", "-proxyCredentials", "@creds"])
        {
            agent.ArgumentList.Add(argument);
        }

        var inbound = new InboundSettings { Direct = " agents.corp:50000 ", InstanceIdentity = "KEY" };
        var probe = AgentProbe.StartInfo(agent, inbound, "cache");
        var arguments = probe.ArgumentList.ToList();

        probe.FileName.Should().Be("java.exe");
        var secret = arguments[arguments.IndexOf("-secret") + 1];
        secret.Should().MatchRegex("^[0-9a-f]{64}$");
        arguments.Should().Equal("-Dhttp.proxyHost=p", "-jar", "agent.jar", "-direct", Direct, "-instanceIdentity", "KEY",
            "-secret", secret, "-name", AgentProbe.ProbeAgentName, "-jar-cache", "cache", "-noReconnect",
            "-proxyCredentials", "@creds");
    }

    [Fact]
    public void CredentialsFromAnArgumentFileReachTheProbeInAFileOfItsOwn()
    {
        var agent = new ProcessStartInfo("java.exe");
        foreach (var argument in (string[])["-jar", "agent.jar", "-secret", "PLANTED", "@own.args"])
        {
            agent.ArgumentList.Add(argument);
        }

        var probe = AgentProbe.StartInfo(agent, new InboundSettings { Direct = Direct, InstanceIdentity = "KEY" }, "cache", "probe.args");

        probe.ArgumentList.Should().EndWith("@probe.args").And.NotContain("@own.args");
    }

    [Theory]
    [InlineData(null, "-proxyCredentials=last:pw")]
    [InlineData("probe.args", "@probe.args")] // from an @file after them, so the agent uses those
    public void TheProbeGetsTheCredentialsTheAgentUses(string? credentialsFile, string expected)
    {
        var agent = new ProcessStartInfo("java.exe");
        foreach (var argument in (string[])["-jar", "agent.jar", "-proxyCredentials", "first:pw", "-proxyCredentials=last:pw"])
        {
            agent.ArgumentList.Add(argument);
        }

        var probe = AgentProbe.StartInfo(agent, new InboundSettings { Direct = Direct, InstanceIdentity = "KEY" }, "cache", credentialsFile);

        probe.ArgumentList.Should().EndWith(expected).And.NotContain("first:pw");
    }

    // Prints its lines; exits only when given an exit code, else runs until killed.
    private sealed class Java(string[] errors, int? exitCode = null) : IAgentProcessLauncher
    {
        public FakeAgentProcess Process { get; } = new();

        public AgentJobLimits? Limits { get; private set; }

        public IAgentProcess Start(ProcessStartInfo startInfo, Action<string> onOutputLine, AgentJobLimits? limits = null,
            Action<string>? onErrorLine = null)
        {
            Limits = limits;
            Array.ForEach(errors, onErrorLine ?? onOutputLine);
            if (exitCode is { } code)
            {
                Process.SignalExit(code);
            }

            return Process;
        }
    }
}
