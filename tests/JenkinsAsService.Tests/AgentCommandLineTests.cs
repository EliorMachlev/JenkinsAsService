// Copyright (c) 2024 All rights reserved
using FluentAssertions;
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
        Action<ServiceSettings>? configure = null)
    {
        var settings = new ServiceSettings();
        settings.Hardening.SanitizeEnvironment = sanitize;
        settings.Connection.Url = "https://jenkins.example:8443/";
        settings.Connection.HttpUsername = "bauser";
        settings.Secret.ViaFile = viaFile;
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
        return new AgentCommandLine(settings, inputs, secrets, NullLogger.Instance);
    }

    [Fact]
    public void The_secret_goes_in_a_protected_file_never_on_the_command_line()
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
    public void Http_credentials_go_only_to_a_direct_tcp_launch_and_only_in_a_file()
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
    public void With_ViaFile_off_the_secret_is_the_argument_itself()
    {
        var psi = Create(viaFile: false).Build(ConnectionMethod.WebSocket);

        psi.ArgumentList[psi.ArgumentList.IndexOf(AgentRemotingOptions.SecretOption) + 1].Should().Be(AgentSecret);
        File.Exists(Path.Join(_dataDir, AgentSecretFile.FileName)).Should().BeFalse();
    }

    // ─── Secret variables (Secret:Mode EnvironmentVariable) ─────────────

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void The_variable_holding_the_secret_never_reaches_the_agent(bool sanitize)
    {
        // The service inherits the machine variable its secret is stored in; the resolver reads it from the machine
        // store, so passing it on only hands the secret to every build step. Sanitization off used to do exactly that.
        var name = "JAS_TEST_SECRET_" + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(name, AgentSecret);
        try
        {
            var commandLine = Create(viaFile: true, sanitize: sanitize, configure: s =>
            {
                s.Secret.Mode = SecretMode.EnvironmentVariable;
                s.Secret.Value = name;
                s.Hardening.AllowedEnvironmentVariables = name;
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
    public void RemoveSecretVariables_drops_every_protected_setting_variable_in_any_case()
    {
        var settings = new ServiceSettings();
        settings.Secret.Mode = SecretMode.EnvironmentVariable;
        settings.Secret.Value = SecretStoreNames.EnvironmentVariable;
        settings.Connection.ProxyPassword = SecretStoreNames.ProxyPasswordEnvironmentVariable;
        settings.Connection.HttpPassword = SecretStoreNames.HttpPasswordEnvironmentVariable;
        settings.Connection.WebSocketHeaders = SecretStoreNames.WebSocketHeadersEnvironmentVariable;
        var environment = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            [SecretStoreNames.EnvironmentVariable.ToLowerInvariant()] = "a",
            [SecretStoreNames.ProxyPasswordEnvironmentVariable] = "b",
            [SecretStoreNames.HttpPasswordEnvironmentVariable] = "c",
            [SecretStoreNames.WebSocketHeadersEnvironmentVariable] = "d",
            ["PATH"] = "x",
        };

        AgentCommandLine.RemoveSecretVariables(environment, settings);

        environment.Keys.Should().Equal("PATH");
    }

    [Fact]
    public void RemoveSecretVariables_leaves_the_environment_alone_in_other_modes()
    {
        // Outside EnvironmentVariable mode Secret:Value is the secret (or its ciphertext), never a variable name.
        var settings = new ServiceSettings();
        settings.Secret.Mode = SecretMode.Dpapi;
        settings.Secret.Value = "PATH";
        var environment = new Dictionary<string, string?> { ["PATH"] = "x" };

        AgentCommandLine.RemoveSecretVariables(environment, settings);

        environment.Should().ContainKey("PATH");
    }

    // ─── NO_PROXY (#119) ────────────────────────────────────────────────

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_bypassed_controller_host_reaches_the_agent_environment_even_when_sanitized(bool sanitize)
    {
        var psi = Create(viaFile: true, noProxyHost: "Jenkins.example", sanitize: sanitize).Build(ConnectionMethod.WebSocket);

        psi.Environment.Where(e => e.Key.Equals(AgentProxyJvmOptions.NoProxyVariable, StringComparison.OrdinalIgnoreCase))
            .Should().ContainSingle().Which.Value!.Split(',', '|').Select(e => e.Trim())
            .Should().Contain("Jenkins.example", "an inherited value may already name the host anywhere in its list");
    }

    [Fact]
    public void Without_a_bypassed_controller_the_environment_is_left_alone()
    {
        var inherited = Environment.GetEnvironmentVariable(AgentProxyJvmOptions.NoProxyVariable);
        var psi = Create(viaFile: true).Build(ConnectionMethod.WebSocket);

        psi.Environment.TryGetValue(AgentProxyJvmOptions.NoProxyVariable, out var value);
        value.Should().Be(inherited);
    }

    [Fact]
    public void SetNoProxy_folds_every_spelling_into_one_and_keeps_the_inherited_entries()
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
