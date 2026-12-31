// Copyright (c) 2024 All rights reserved
using FluentAssertions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;

namespace JenkinsAsService.Tests;

/// <summary>
/// <see cref="AgentCommandLine"/> on its own (#166 D11). The worker-level tests in <c>SupervisionLoopTests</c> drive
/// it through the supervision loop; these pin what it does with the secrets it is handed.
/// </summary>
public sealed class AgentCommandLineTests : IDisposable
{
    private const string AgentSecret = "agent-secret-sentinel";
    private const string HttpPassword = "http-password-sentinel";
    private readonly TempDirectory _dataDir = new("JAS_CmdLine_");

    public void Dispose() => _dataDir.Dispose();

    private AgentCommandLine Create(bool viaFile, string? noProxyHost = null, bool sanitize = false,
        Action<ServiceSettings>? configure = null, ILogger? logger = null)
    {
        var settings = new ServiceSettings();
        settings.Environment.Sanitize = sanitize;
        settings.Url = "https://jenkins.example:8443/";
        settings.HttpAuth.Username = "bauser";
        settings.Inbound.SecretViaFile = viaFile;
        configure?.Invoke(settings);
        var resolver = Substitute.For<ISecretResolver>();
        resolver.Resolve(settings).Returns(AgentSecret);
        resolver.ResolveProtected(settings, ProtectedSetting.HttpPassword).Returns(HttpPassword);
        var secrets = AgentConnectionSecrets.Resolve(settings, resolver);

        string dataDir = _dataDir;
        var agentDir = Path.Join(dataDir, "agent");
        var workDir = Path.Join(dataDir, "work");
        var folders = new AgentFolderResolver(settings, dataDir, agentDir, workDir,
            new AgentRemotingOptions.CustomOverrides(null, null, null, false), NullLogger.Instance);
        var inputs = new AgentLaunchInputs(dataDir, agentDir, workDir, @"C:\jdk\bin\java.exe", 21, "node-1", folders,
            [], [], null, null, null, AgentEndpoint.Url, ConnectionMethod.Auto, new AgentJvmPlan([], false, [], noProxyHost));
        return new AgentCommandLine(settings, inputs, secrets, logger ?? NullLogger.Instance);
    }

    [Fact]
    public void TheSecretGoesInAProtectedFileNeverOnTheCommandLine()
    {
        var psi = Create(viaFile: true).Build(ConnectionMethod.WebSocket);

        psi.ArgumentList.Should().NotContain(a => a.Contains(AgentSecret, StringComparison.Ordinal));
        var secretArgument = psi.ArgumentList[psi.ArgumentList.IndexOf(AgentRemotingOptions.SecretOption) + 1];
        var secretFile = Path.Join(_dataDir, AgentSecretFile.FileName);
        secretArgument.Should().Be("@" + secretFile);
        File.ReadAllText(secretFile).Should().Be(AgentSecret);
        if (OperatingSystem.IsWindows())
        {
            new FileInfo(secretFile).GetAccessControl().AreAccessRulesProtected.Should().BeTrue();
        }
    }

    [Fact]
    public void HttpCredentialsGoOnlyToADirectTcpLaunchAndOnlyInAFile()
    {
        var commandLine = Create(viaFile: true);
        var credentialsFile = Path.Join(_dataDir, AgentSecretFile.HttpCredentialsFileName);

        var webSocket = commandLine.Build(ConnectionMethod.WebSocket);
        webSocket.ArgumentList.Should().Contain(AgentRemotingOptions.WebSocketOption);
        webSocket.ArgumentList.Should().NotContain("@" + credentialsFile, "remoting refuses -credentials with -webSocket");

        var direct = commandLine.Build(ConnectionMethod.Https);
        direct.ArgumentList.Should().Contain("@" + credentialsFile);
        direct.ArgumentList.Should().NotContain(a => a.Contains(HttpPassword, StringComparison.Ordinal));
        File.ReadAllText(credentialsFile).Should().Contain(HttpPassword);
    }

    [Fact]
    public void WithViaFileOffTheSecretIsTheArgumentItself()
    {
        var psi = Create(viaFile: false).Build(ConnectionMethod.WebSocket);

        psi.ArgumentList[psi.ArgumentList.IndexOf(AgentRemotingOptions.SecretOption) + 1].Should().Be(AgentSecret);
        File.Exists(Path.Join(_dataDir, AgentSecretFile.FileName)).Should().BeFalse();
    }

    // ─── Secret variables (env: secrets) ─────────────

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheVariableHoldingTheSecretNeverReachesTheAgent(bool sanitize)
    {
        // The service inherits the machine variable its secret is stored in; the resolver reads it from the machine
        // store, so passing it on only hands the secret to every build step. Sanitization off used to do exactly that.
        var name = "JAS_TEST_SECRET_" + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(name, AgentSecret);
        try
        {
            var commandLine = Create(viaFile: true, sanitize: sanitize, configure: s =>
            {
                s.Secret = "env:" + name;
                s.Environment.Allowed = [name];
            });

            var psi = commandLine.Build(ConnectionMethod.WebSocket);

            psi.Environment.Keys.Should().NotContain(k => k.Equals(name, StringComparison.OrdinalIgnoreCase));
            psi.Environment.Values.Should().NotContain(AgentSecret);
        }
        finally
        {
            Environment.SetEnvironmentVariable(name, null);
        }
    }

    [Fact]
    public void RemoveSecretVariablesDropsEveryProtectedSettingVariableInAnyCase()
    {
        var settings = new ServiceSettings();
        settings.Secret = "env:" + SecretStoreNames.EnvironmentVariable;
        settings.Proxy.Password = "env:" + SecretStoreNames.ProxyPasswordEnvironmentVariable;
        settings.HttpAuth.Password = "env:" + SecretStoreNames.HttpPasswordEnvironmentVariable;
        settings.Inbound.WebSocketHeaders = "env:" + SecretStoreNames.WebSocketHeadersEnvironmentVariable;
        settings.TrustStore.Password = "env:" + SecretStoreNames.TrustStorePasswordEnvironmentVariable;
        var environment = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            [SecretStoreNames.EnvironmentVariable.ToLowerInvariant()] = "a",
            [SecretStoreNames.ProxyPasswordEnvironmentVariable] = "b",
            [SecretStoreNames.HttpPasswordEnvironmentVariable] = "c",
            [SecretStoreNames.WebSocketHeadersEnvironmentVariable] = "d",
            [SecretStoreNames.TrustStorePasswordEnvironmentVariable] = "e",
            ["PATH"] = "x",
        };

        AgentCommandLine.RemoveSecretVariables(environment, settings);

        environment.Keys.Should().Equal("PATH");
    }

    [Fact]
    public void RemoveSecretVariablesLeavesTheEnvironmentAloneInOtherModes()
    {
        // Outside env: the Secret value is the secret (or its ciphertext), never a variable name.
        var settings = new ServiceSettings();
        settings.Secret = "dpapi:PATH";
        var environment = new Dictionary<string, string?> { ["PATH"] = "x" };

        AgentCommandLine.RemoveSecretVariables(environment, settings);

        environment.Should().ContainKey("PATH");
    }

    // ─── NO_PROXY (#119) ────────────────────────────────────────────────

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ABypassedControllerHostReachesTheAgentEnvironmentEvenWhenSanitized(bool sanitize)
    {
        var psi = Create(viaFile: true, noProxyHost: "Jenkins.example", sanitize: sanitize).Build(ConnectionMethod.WebSocket);

        psi.Environment.Where(e => e.Key.Equals(AgentProxyJvmOptions.NoProxyVariable, StringComparison.OrdinalIgnoreCase))
            .Should().ContainSingle().Which.Value!.Split(',', '|').Select(e => e.Trim())
            .Should().Contain("Jenkins.example", "an inherited value may already name the host anywhere in its list");
    }

    [Fact]
    public void TheAgentIsLaunchedWithAPortInItsProxyVariable()
    {
        var environment = new Dictionary<string, string?> { [AgentProxyPorts.HttpProxyVariable] = "https://proxy.corp" };

        Create(viaFile: true).ApplyEnvironment(environment);

        environment[AgentProxyPorts.HttpProxyVariable].Should().Be("https://proxy.corp:443");
    }

    [Fact]
    public void AReplacedProxyPortIsWarnedAboutOnceWithoutTheCredentials()
    {
        var logger = new CapturingLogger<AgentCommandLine>();
        var commandLine = Create(viaFile: true, logger: logger);

        for (var launch = 0; launch < 2; launch++)
        {
            commandLine.ApplyEnvironment(new Dictionary<string, string?>
            {
                [AgentProxyPorts.HttpProxyVariable] = "http://bob:pw@proxy.corp:70000",
            });
        }

        logger.Entries.Should().Equal((LogLevel.Warning,
            "The http_proxy variable has the port 70000, which is not from 1 to 65535, so the agent is given 80"));
    }

    [Fact]
    public void WithoutABypassedControllerTheEnvironmentIsLeftAlone()
    {
        var inherited = Environment.GetEnvironmentVariable(AgentProxyJvmOptions.NoProxyVariable);
        var psi = Create(viaFile: true).Build(ConnectionMethod.WebSocket);

        psi.Environment.TryGetValue(AgentProxyJvmOptions.NoProxyVariable, out var value);
        value.Should().Be(inherited);
    }

    [Fact]
    public void SetNoProxyFoldsEverySpellingIntoOneAndKeepsTheInheritedEntries()
    {
        var environment = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            [AgentProxyJvmOptions.NoProxyVariableLower] = "build.corp,.internal",
            [AgentProxyJvmOptions.NoProxyVariable] = "ignored.corp",
            ["PATH"] = "x",
        };

        AgentCommandLine.SetNoProxy(environment, "jenkins.corp");

        environment.Should().BeEquivalentTo(new Dictionary<string, string?>
        {
            [AgentProxyJvmOptions.NoProxyVariable] = "build.corp,.internal,jenkins.corp",
            ["PATH"] = "x",
        }, "remoting reads no_proxy first, so its value is the one the agent was using");
    }
}
