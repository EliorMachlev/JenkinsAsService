// Copyright (c) 2024 All rights reserved
using System.Text.Json;
using FluentAssertions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NSubstitute;

namespace JenkinsAsService.Tests;

/// <summary><c>Mode = Ssh</c> (issue #113), phase 1: settings, validation, the health worker, update-secret.</summary>
[Collection(ConsoleCapture.Name)]
public sealed class SshModeTests : IDisposable
{
    private readonly TempDirectory _tempDir = new("JAS_Ssh_");

    public void Dispose() => _tempDir.Dispose();

    // ─── Setting ─────────────────────────────────────────────────────────────

    [Fact]
    public void InboundIsTheDefaultMode()
    {
        new ServiceSettings().Mode.Should().Be(ConnectionMode.Inbound);
    }

    [Fact]
    public void TheModeBindsByName()
    {
        TestSettings.Bind("""{"Version":2,"Mode":"ssh"}""").Mode.Should().Be(ConnectionMode.Ssh);
    }

    [Fact]
    public void TheShippedConfigNamesTheDefaultMode()
    {
        var shipped = Path.Join(AppContext.BaseDirectory, ConfigKeys.FileName);

        // Sparse: Mode is left out and reads as the release default.
        TestSettings.Bind(File.ReadAllText(shipped)).Mode.Should().Be(ConnectionMode.Inbound);
    }

    // ─── Validation ──────────────────────────────────────────────────────────

    [Fact]
    public void SshModeNeedsNoUrlOrSecret()
    {
        var settings = new ServiceSettings { Mode = ConnectionMode.Ssh };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().NotThrow();
    }

    [Fact]
    public void SshModeIgnoresStaleInboundSettings()
    {
        // Left over from an Inbound install: a URL without a port, a bad thumbprint and a bad heap size.
        var settings = new ServiceSettings
        {
            Mode = ConnectionMode.Ssh, Url = "https://jenkins", ControllerCertThumbprint = "zz",
            Jvm = { MaxHeap = "lots" },
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().NotThrow();
    }

    [Fact]
    public void SshModeStillChecksWhatTheServiceReads()
    {
        var relativeDataDir = new ServiceSettings
        {
            Mode = ConnectionMode.Ssh,
            Folders = { Data = "relative\\data" },
        };
        var badRetention = new ServiceSettings
        {
            Mode = ConnectionMode.Ssh,
            Logging = new() { Retained = -1 },
        };

        ((Action)(() => ServiceSettingsValidator.Validate(relativeDataDir))).Should().Throw<InvalidOperationException>();
        ((Action)(() => ServiceSettingsValidator.Validate(badRetention))).Should().Throw<InvalidOperationException>()
            .WithMessage($"*{ConfigKeys.Logging.RetainedPath}*");
    }

    [Fact]
    public void InboundModeStillNeedsTheUrl()
    {
        var act = () => ServiceSettingsValidator.Validate(new ServiceSettings());

        act.Should().Throw<InvalidOperationException>().WithMessage($"*{ConfigKeys.Url}*mandatory*");
    }

    // ─── Health worker ───────────────────────────────────────────────────────

    [Fact]
    public void AHealthyMachineIsLoggedOnce()
    {
        var java = JavaFolder();
        var (worker, logger, _) = Worker(new FakeProbe(SshServerState.Running), java);

        worker.CheckOnce();
        worker.CheckOnce();

        logger.Messages.Should().ContainSingle(m => m.Contains("is running"));
        logger.Messages.Should().ContainSingle(m => m.Contains("Java for SSH-launched agents"));
    }

    [Fact]
    public void EachSshdChangeIsLoggedWhenItHappens()
    {
        var probe = new FakeProbe(SshServerState.Running);
        var (worker, logger, _) = Worker(probe, JavaFolder());

        worker.CheckOnce();
        probe.State = SshServerState.NotRunning;
        worker.CheckOnce();
        worker.CheckOnce();
        probe.State = SshServerState.NotInstalled;
        worker.CheckOnce();

        logger.Messages.Where(m => m.Contains("OpenSSH")).Should().HaveCount(3);
        logger.Messages.Should().ContainSingle(m => m.Contains("is not running"));
        logger.Messages.Should().ContainSingle(m => m.Contains("OpenSSH.Server"));
    }

    [Fact]
    public void MissingJavaIsReportedAndItsReturnToo()
    {
        var java = Path.Join(_tempDir, "jdk", "bin");
        Directory.CreateDirectory(java);
        var (worker, logger, _) = Worker(new FakeProbe(SshServerState.Running), java);

        worker.CheckOnce();
        worker.CheckOnce();
        File.WriteAllText(Path.Join(java, "java.exe"), "");
        worker.CheckOnce();

        logger.Messages.Should().ContainSingle(m => m.Contains("Cannot find java.exe"));
        logger.Messages.Should().ContainSingle(m => m.Contains("Java for SSH-launched agents"));
    }

    [Fact]
    public void ACheckThatThrowsIsLoggedAndTheWorkerKeepsChecking()
    {
        // An access or I/O error in either check must not escape: an unhandled exception stops the service with no
        // SCM recovery.
        var logger = new CapturingLogger<SshHealthWorker>();
        var fail = true;
        var probe = new ThrowingProbe(() => fail);
        var settings = Options.Create(new ServiceSettings { Mode = ConnectionMode.Ssh });
        var worker = new SshHealthWorker(logger, settings, probe, Substitute.For<IHostApplicationLifetime>(),
            new ServiceExitStatus(), TimeSpan.FromHours(1),
            () => fail ? throw new UnauthorizedAccessException("denied") : JavaFolder());

        worker.Invoking(w => w.CheckOnce()).Should().NotThrow();
        fail = false;
        worker.CheckOnce();

        logger.Messages.Should().ContainSingle(m => m.Contains("could not be read"));
        logger.Messages.Should().ContainSingle(m => m.Contains("Java could not be checked") && m.Contains("denied"));
        logger.Messages.Should().ContainSingle(m => m.Contains("is running"), "the next pass checks again");
        logger.Messages.Should().ContainSingle(m => m.Contains("Java for SSH-launched agents"));
    }

    [Fact]
    public void JavaFoundOnlyThroughJAVAHOMEIsAProblem()
    {
        var configured = Path.Join(_tempDir, "empty");
        Directory.CreateDirectory(configured);
        var (worker, logger, _) = Worker(new FakeProbe(SshServerState.Running), configured, javaHome: JavaFolder());

        worker.CheckOnce();

        logger.Messages.Should().ContainSingle(m => m.Contains(ConfigKeys.Jvm.PathPath) && m.Contains("JAVA_HOME"));
    }

    [Fact]
    public void WithNoJavaPathConfiguredJavaThroughJAVAHOMEIsFine()
    {
        // With no JDK named, the controller's SSH session finds Java through the machine JAVA_HOME it also sees.
        var (worker, logger, _) = Worker(new FakeProbe(SshServerState.Running), "", javaHome: JavaFolder());

        worker.CheckOnce();

        logger.Messages.Should().Contain(m => m.Contains("Java for SSH-launched agents"))
            .And.NotContain(m => m.Contains(ConfigKeys.Jvm.PathPath));
    }

    [Fact]
    public async Task ARefusedConfigurationOnlyStops()
    {
        var status = new ServiceExitStatus();
        status.MarkFailed();
        var (worker, logger, lifetime) = Worker(new FakeProbe(SshServerState.Running), JavaFolder(), status: status);

        await worker.StartAsync(CancellationToken.None);
        await worker.ExecuteTask!;

        lifetime.Received(1).StopApplication();
        logger.Messages.Should().BeEmpty();
    }

    [Fact]
    public async Task TheLoopChecksUntilStopped()
    {
        var probe = new FakeProbe(SshServerState.Running);
        var (worker, _, lifetime) = Worker(probe, JavaFolder(), interval: TimeSpan.FromMilliseconds(10));

        await worker.StartAsync(CancellationToken.None);
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (probe.Calls < 3 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }

        await worker.StopAsync(CancellationToken.None);

        probe.Calls.Should().BeGreaterThanOrEqualTo(3);
        lifetime.DidNotReceive().StopApplication();
    }

    // ─── update-secret ───────────────────────────────────────────────────────

    [Theory]
    [InlineData("--connection-mode")]
    [InlineData("--cm")]
    public void TheOptionParsesIntoTheMergeFields(string option)
    {
        var state = UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--silent", "--merge", option, "Ssh"]);

        state.Should().NotBeNull();
        state!.Fields.ConnectionMode.Should().Be(ConnectionMode.Ssh);
        state.Mode.Should().BeNull("--connection-mode is not the secret's --mode");
    }

    [Fact]
    public void AnUnknownModeIsRefused()
    {
        UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--silent", "--merge", "--connection-mode", "Telnet"])
            .Should().BeNull();
    }

    [Fact]
    public void TheOptionIsInTheUsageText()
    {
        UpdateSecretOptions.UsageText.Should().Contain("--cm, --connection-mode");
    }

    [Fact]
    public void AMergeSwitchesAnInstallToSshMode()
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Version":2,"Mode":"Inbound","Url":"https://jenkins:8443","Secret":"s"}""");

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--merge", "--connection-mode", "Ssh"], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        settings.Mode.Should().Be(ConnectionMode.Ssh);
        settings.Url.Should().Be("https://jenkins:8443", "a merge changes only what it is given");
    }

    [Fact]
    public void ASilentSshWriteNeedsNoUrlOrSecret()
    {
        // The installer's WriteConfig in Ssh mode: blank URL, secret and mode, as the MSI expands them.
        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--cm", "Ssh", "--secret", "", "--url", "", "--mode", ""], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        settings.Mode.Should().Be(ConnectionMode.Ssh);
        // No secret is stored, so nothing records a protection: a proxy password merged next falls back to
        // machine-scope DPAPI (SecretWriter.ConfiguredProtection), never plain text.
        settings.Secret.Should().BeEmpty();
    }

    [Theory]
    [InlineData("Dpapi", "dpapi:AQAA-stored-dpapi", "dpapi:AQAAblob")]
    [InlineData("EnvironmentVariable", "env:JENKINS_SECRET", "env:JENKINS_PROXY_PASSWORD")]
    public void ASilentSshWriteKeepsTheStoredProtectionAndSecret(string mode, string stored, string password)
    {
        // A proxy password protected like the secret stays as it is: it is read back only when the mode changes.
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Version":2,"Mode":"Inbound","Url":"https://jenkins:8443","Secret":"STORED","Proxy":{"Url":"http://proxy:3128","Username":"u","Password":"PASSWORD"}}"""
                .Replace("STORED", stored, StringComparison.Ordinal).Replace("PASSWORD", password, StringComparison.Ordinal));

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--cm", "Ssh", "--secret", "", "--url", "", "--mode", ""], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        settings.Mode.Should().Be(ConnectionMode.Ssh);
        SecretReference.Parse(settings.Secret).Mode.Should().Be(Enum.Parse<SecretMode>(mode));
        settings.Secret.Should().Be(stored);
        settings.Proxy.Password.Should().Be(password);
    }

    [Fact]
    public void ASilentSshWriteChecksItsImpersonationInputsBeforeWriting()
    {
        // Its protected values (a proxy password) are written as the --impersonate identity, so a run without one
        // fails instead of protecting them as the caller.
        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--cm", "Ssh", "--secret", "", "--url", "", "--mode", "", "--impersonate"],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(1);
        File.Exists(SecretWriter.ConfigPath(_tempDir)).Should().BeFalse();
    }

    [Fact]
    public void ASilentInboundWriteStillNeedsAUrl()
    {
        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--secret", "s", "--mode", "Unprotected"], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(1);
        File.Exists(SecretWriter.ConfigPath(_tempDir)).Should().BeFalse();
    }

    [Fact]
    public void ASilentSshWriteWithASecretStillNeedsItsMode()
    {
        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--cm", "Ssh", "--secret", "s"], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(1);
        File.Exists(SecretWriter.ConfigPath(_tempDir)).Should().BeFalse();
    }

    [Fact]
    public void ASilentSshWriteWithASecretNeedsNoUrl()
    {
        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--cm", "Ssh", "--secret", "s", "--mode", "Unprotected"], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        settings.Mode.Should().Be(ConnectionMode.Ssh);
        settings.Secret.Should().Be("s");
        settings.Url.Should().BeEmpty();
    }

    [Fact]
    public void AMergeBackToInboundIsRefusedWhenTheStoredSettingsConflict()
    {
        // Ssh mode ignored the tunnel/WebSocket pair; Inbound would refuse it at start.
        const string config =
            """{"Version":2,"Mode":"Ssh","Url":"https://jenkins:8443","Secret":"s","Inbound":{"Method":"WebSocket","Tunnel":"relay:50000"}}""";
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir), config);

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--merge", "--cm", "Inbound"], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(1);
        File.ReadAllText(SecretWriter.ConfigPath(_tempDir)).Should().Be(config, "nothing is written");
    }

    [Fact]
    public void AMergeBackToInboundNeedsAStoredUrlAndSecret()
    {
        const string config = """{"Version":2,"Mode":"Ssh"}""";
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir), config);

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--merge", "--cm", "Inbound"], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(1);
        File.ReadAllText(SecretWriter.ConfigPath(_tempDir)).Should().Be(config);
    }

    [Fact]
    public void AMergeBackToInboundJudgesTheStoredRemotingArguments()
    {
        // Ssh start never judged Remoting:Arguments; Inbound start refuses a -internalDir remoting refuses.
        const string config =
            """{"Version":2,"Mode":"Ssh","Url":"https://jenkins:8443","Secret":"s","Remoting":{"Arguments":["-internalDir","../out"]}}""";
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir), config);

        var original = Console.Error;
        using var stderr = new StringWriter();
        Console.SetError(stderr);
        int code;
        try
        {
            code = UpdateSecretCommand.Run(
                [UpdateSecretCommand.Name, "--silent", "--merge", "--cm", "Inbound"], _tempDir,
                TestVerifiers.AlwaysReachable());
        }
        finally
        {
            Console.SetError(original);
        }

        code.Should().Be(1);
        stderr.ToString().Should().Contain(ConfigKeys.Remoting.ArgumentsPath);
        File.ReadAllText(SecretWriter.ConfigPath(_tempDir)).Should().Be(config, "nothing is written");
    }

    [Theory]
    [InlineData("", "\"MaxHeap\":\"lots\"", "MaxHeap")]
    [InlineData("", "\"Encoding\":\"no such charset!\"", "Encoding")]
    [InlineData(",\"ControllerCertThumbprint\":\"xyz\"", "", "ControllerCertThumbprint")]
    public void AMergeBackToInboundRunsTheWholeStartUpValidation(string connection, string agent, string setting)
    {
        // Ssh start skipped these; the merge supplies the missing URL, so only the stored value can refuse it.
        var config = "{\"Version\":2,\"Mode\":\"Ssh\"" + connection + ",\"Secret\":\"s\",\"Jvm\":{"
                     + agent + "}}";
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir), config);

        var original = Console.Error;
        using var stderr = new StringWriter();
        Console.SetError(stderr);
        int code;
        try
        {
            code = UpdateSecretCommand.Run(
                [UpdateSecretCommand.Name, "--silent", "--merge", "--cm", "Inbound", "--url", "https://jenkins:8443"],
                _tempDir, TestVerifiers.AlwaysReachable());
        }
        finally
        {
            Console.SetError(original);
        }

        code.Should().Be(1);
        stderr.ToString().Should().Contain(setting);
        File.ReadAllText(SecretWriter.ConfigPath(_tempDir)).Should().Be(config, "nothing is written");
    }

    [Fact]
    public void AnInteractiveSwitchToInboundPromptsForTheUrlBeforeJudging()
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir), """{"Version":2,"Mode":"Ssh"}""");

        var (code, _) = RunInteractive("https://jenkins:8443\n\n");

        code.Should().Be(0);
        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        settings.Mode.Should().Be(ConnectionMode.Inbound);
        settings.Url.Should().Be("https://jenkins:8443");
    }

    [Fact]
    public void AnInteractiveSwitchToInboundStillRefusesAStoredValue()
    {
        const string config = """{"Version":2,"Mode":"Ssh","Jvm":{"MaxHeap":"lots"}}""";
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir), config);

        var (code, stderr) = RunInteractive("https://jenkins:8443\n\n");

        code.Should().Be(1);
        stderr.Should().Contain("MaxHeap");
        File.ReadAllText(SecretWriter.ConfigPath(_tempDir)).Should().Be(config, "nothing is written");
    }

    [Theory]
    [InlineData(true, 0)]
    [InlineData(false, 1)]
    public void AFullWriteToInboundJudgesTheThumbprintItWrites(bool replaces, int expected)
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Version":2,"Mode":"Ssh","ControllerCertThumbprint":"xyz"}""");
        string[] args = [UpdateSecretCommand.Name, "--silent", "--cm", "Inbound", "--url", "https://jenkins:8443",
            "--secret", "s", "--mode", "Unprotected"];

        UpdateSecretCommand.Run(replaces ? [.. args, "--thumbprint", ""] : args, _tempDir,
            TestVerifiers.AlwaysReachable()).Should().Be(expected);
    }

    [Fact]
    public void AFullWriteToInboundJudgesTheAgentNameItWrites()
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Version":2,"Mode":"Ssh","AgentName":"bad/name"}""");

        UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--cm", "Inbound", "--url", "https://jenkins:8443", "--secret", "s",
             "--mode", "Unprotected", "--agent-name", "good-name"], _tempDir,
            TestVerifiers.AlwaysReachable()).Should().Be(0);
    }

    [Theory]
    [InlineData(true, 0)]
    [InlineData(false, 1)]
    public void AMergeToInboundJudgesTheAgentNameItWrites(bool replaces, int expected)
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Version":2,"Mode":"Ssh","Url":"https://jenkins:8443","AgentName":"bad/name","Secret":"s"}""");
        string[] args = [UpdateSecretCommand.Name, "--silent", "--merge", "--cm", "Inbound"];

        UpdateSecretCommand.Run(replaces ? [.. args, "--agent-name", "good-name"] : args, _tempDir,
            TestVerifiers.AlwaysReachable()).Should().Be(expected);
    }

    [Theory]
    [InlineData("good-name\n", 0, false)]
    [InlineData("\n", 1, false)]
    // With --url the start-up validation can run before the prompts: the stored invalid name must not refuse then.
    [InlineData("good-name\n", 0, true)]
    [InlineData("\n", 1, true)]
    public void AnInteractiveSwitchToInboundJudgesThePromptedAgentName(string agentNameInput, int expected,
        bool urlGiven)
    {
        const string config = """{"Version":2,"Mode":"Ssh","AgentName":"bad/name"}""";
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir), config);

        var (code, stderr) = urlGiven
            ? RunInteractive($"{agentNameInput}\n", promptsAgentName: true, url: "https://jenkins:8443")
            : RunInteractive($"https://jenkins:8443\n{agentNameInput}\n", promptsAgentName: true);

        code.Should().Be(expected, stderr);
        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        if (expected == 0)
        {
            settings.AgentName.Should().Be("good-name");
        }
        else
        {
            stderr.Should().Contain(ConfigKeys.AgentName, "the kept invalid name is refused");
            File.ReadAllText(SecretWriter.ConfigPath(_tempDir)).Should().Be(config, "nothing is written");
        }
    }

    private (int Code, string Stderr) RunInteractive(string input, bool promptsAgentName = false, string? url = null)
    {
        var (originalIn, originalOut, originalError) = (Console.In, Console.Out, Console.Error);
        using var stdin = new StringReader(input);
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        Console.SetIn(stdin);
        Console.SetOut(stdout);
        Console.SetError(stderr);
        try
        {
            string[] args = promptsAgentName
                ? [UpdateSecretCommand.Name, "--cm", "Inbound", "--secret", "s", "--mode", "Unprotected"]
                : [UpdateSecretCommand.Name, "--cm", "Inbound", "--secret", "s", "--mode", "Unprotected", "--agent-name", "a"];
            var code = UpdateSecretCommand.Run(url is null ? args : [.. args, "--url", url],
                _tempDir, TestVerifiers.AlwaysReachable(), stdin);
            return (code, stderr.ToString());
        }
        finally
        {
            Console.SetIn(originalIn);
            Console.SetOut(originalOut);
            Console.SetError(originalError);
        }
    }

    [Fact]
    public void AMergeThatStaysInSshModeIgnoresStoredInboundValues()
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Version":2,"Mode":"Ssh","Jvm":{"MaxHeap":"lots"}}""");

        UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--merge", "--cm", "Ssh"], _tempDir,
            TestVerifiers.AlwaysReachable()).Should().Be(0);
    }

    [Fact]
    public void AMergeBackToInboundAcceptsTheUrlItSupplies()
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Version":2,"Mode":"Ssh","Secret":"s"}""");

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--merge", "--cm", "Inbound", "--url", "https://jenkins:8443"],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        settings.Mode.Should().Be(ConnectionMode.Inbound);
        settings.Url.Should().Be("https://jenkins:8443");
    }

    [Fact]
    public void AMergeBackToInboundWithCompatibleSettingsIsWritten()
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Version":2,"Mode":"Ssh","Url":"https://jenkins:8443","Secret":"s","Inbound":{"Method":"Https","Tunnel":"relay:50000"}}""");

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--merge", "--cm", "Inbound"], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir))).Mode
            .Should().Be(ConnectionMode.Inbound);
    }

    [Fact]
    public void AnUpgradeKeepsAnSshConfigThatHasNoSecret()
    {
        // Without the mode, no secret means "repair-write from the arguments", which needs a URL and a secret.
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Version":2,"Mode":"Ssh","Jvm":{"Path":"C:\\jdk\\bin"}}""");

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--upgrade", "--secret", "", "--url", "", "--mode", "Dpapi"], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        settings.Mode.Should().Be(ConnectionMode.Ssh);
        settings.Jvm.Path.Should().Be("C:\\jdk\\bin");
        settings.Secret.Should().BeEmpty();
    }

    // ─── Helpers ─────────────────────────────────────────────────────────────

    private string JavaFolder()
    {
        var bin = Path.Join(_tempDir, "jdk-" + Guid.NewGuid().ToString("N")[..6], "bin");
        Directory.CreateDirectory(bin);
        File.WriteAllText(Path.Join(bin, "java.exe"), "");
        return bin;
    }

    private static (SshHealthWorker Worker, CapturingLogger<SshHealthWorker> Logger, IHostApplicationLifetime Lifetime) Worker(
        ISshServerProbe probe, string javaPath, string? javaHome = null, ServiceExitStatus? status = null,
        TimeSpan? interval = null)
    {
        var logger = new CapturingLogger<SshHealthWorker>();
        var lifetime = Substitute.For<IHostApplicationLifetime>();
        var settings = Options.Create(new ServiceSettings
        {
            Mode = ConnectionMode.Ssh,
            Jvm = { Path = javaPath },
        });
        var worker = new SshHealthWorker(logger, settings, probe, lifetime, status ?? new ServiceExitStatus(),
            interval ?? TimeSpan.FromHours(1), () => javaHome);
        return (worker, logger, lifetime);
    }

    private sealed class ThrowingProbe(Func<bool> fail) : ISshServerProbe
    {
        public SshServerState Probe() =>
            fail() ? throw new UnauthorizedAccessException("denied") : SshServerState.Running;
    }

    private sealed class FakeProbe(SshServerState state) : ISshServerProbe
    {
        private int _calls;

        public SshServerState State { get; set; } = state;

        public int Calls => Volatile.Read(ref _calls);

        public SshServerState Probe()
        {
            Interlocked.Increment(ref _calls);
            return State;
        }
    }
}
