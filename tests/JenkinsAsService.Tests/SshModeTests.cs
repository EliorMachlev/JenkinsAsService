// Copyright (c) 2024 All rights reserved
using System.Text.Json;
using FluentAssertions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NSubstitute;

namespace JenkinsAsService.Tests;

/// <summary><c>Connection:Mode = Ssh</c> (issue #113), phase 1: settings, validation, the health worker, update-secret.</summary>
[Collection(ConsoleCollection.Name)]
public sealed class SshModeTests : IDisposable
{
    private readonly TempDirectory _tempDir = new("JAS_Ssh_");

    public void Dispose() => _tempDir.Dispose();

    // ─── Setting ─────────────────────────────────────────────────────────────

    [Fact]
    public void Inbound_is_the_default_mode()
    {
        new ServiceSettings().Connection.Mode.Should().Be(ConnectionMode.Inbound);
    }

    [Fact]
    public void The_mode_binds_by_name()
    {
        TestSettings.Bind("""{"Jenkins":{"Connection":{"Mode":"ssh"}}}""").Connection.Mode.Should().Be(ConnectionMode.Ssh);
    }

    [Fact]
    public void The_shipped_config_names_the_default_mode()
    {
        var shipped = Path.Join(AppContext.BaseDirectory, ConfigKeys.FileName);
        using var doc = JsonDocument.Parse(File.ReadAllText(shipped));

        doc.RootElement.GetProperty("Jenkins").GetProperty("Connection").GetProperty("Mode").GetString()
            .Should().Be(nameof(ConnectionMode.Inbound));
    }

    // ─── Validation ──────────────────────────────────────────────────────────

    [Fact]
    public void Ssh_mode_needs_no_url_or_secret()
    {
        var settings = new ServiceSettings { Connection = new() { Mode = ConnectionMode.Ssh } };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().NotThrow();
    }

    [Fact]
    public void Ssh_mode_ignores_stale_inbound_settings()
    {
        // Left over from an Inbound install: a URL without a port, a bad thumbprint and a bad heap size.
        var settings = new ServiceSettings
        {
            Connection = new() { Mode = ConnectionMode.Ssh, Url = "https://jenkins", ControllerCertThumbprint = "zz" },
            Agent = new() { MaxHeap = "lots" },
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().NotThrow();
    }

    [Fact]
    public void Ssh_mode_still_checks_what_the_service_reads()
    {
        var relativeDataDir = new ServiceSettings
        {
            Connection = new() { Mode = ConnectionMode.Ssh },
            Agent = new() { DataDirectory = "relative\\data" },
        };
        var badRetention = new ServiceSettings
        {
            Connection = new() { Mode = ConnectionMode.Ssh },
            Logging = new() { RetainedLogs = -1 },
        };

        ((Action)(() => ServiceSettingsValidator.Validate(relativeDataDir))).Should().Throw<InvalidOperationException>();
        ((Action)(() => ServiceSettingsValidator.Validate(badRetention))).Should().Throw<InvalidOperationException>()
            .WithMessage($"*{ConfigKeys.Logging.RetainedLogsPath}*");
    }

    [Fact]
    public void Inbound_mode_still_needs_the_url()
    {
        var act = () => ServiceSettingsValidator.Validate(new ServiceSettings());

        act.Should().Throw<InvalidOperationException>().WithMessage($"*{ConfigKeys.Connection.UrlPath}*mandatory*");
    }

    // ─── Health worker ───────────────────────────────────────────────────────

    [Fact]
    public void A_healthy_machine_is_logged_once()
    {
        var java = JavaFolder();
        var (worker, logger, _) = Worker(new FakeProbe(SshServerState.Running), java);

        worker.CheckOnce();
        worker.CheckOnce();

        logger.Messages.Should().ContainSingle(m => m.Contains("is running"));
        logger.Messages.Should().ContainSingle(m => m.Contains("Java for SSH-launched agents"));
    }

    [Fact]
    public void Each_sshd_change_is_logged_when_it_happens()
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
    public void Missing_java_is_reported_and_its_return_too()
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
    public void A_check_that_throws_is_logged_and_the_worker_keeps_checking()
    {
        // An access or I/O error in either check must not escape: an unhandled exception stops the service with no
        // SCM recovery.
        var logger = new CapturingLogger<SshHealthWorker>();
        var fail = true;
        var probe = new ThrowingProbe(() => fail);
        var settings = Options.Create(new ServiceSettings { Connection = new() { Mode = ConnectionMode.Ssh } });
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
    public void Java_found_only_through_JAVA_HOME_is_a_problem()
    {
        var configured = Path.Join(_tempDir, "empty");
        Directory.CreateDirectory(configured);
        var (worker, logger, _) = Worker(new FakeProbe(SshServerState.Running), configured, javaHome: JavaFolder());

        worker.CheckOnce();

        logger.Messages.Should().ContainSingle(m => m.Contains(ConfigKeys.Agent.JavaPathPath) && m.Contains("JAVA_HOME"));
    }

    [Fact]
    public void With_no_java_path_configured_java_through_JAVA_HOME_is_fine()
    {
        // With no JDK named, the controller's SSH session finds Java through the machine JAVA_HOME it also sees.
        var (worker, logger, _) = Worker(new FakeProbe(SshServerState.Running), "", javaHome: JavaFolder());

        worker.CheckOnce();

        logger.Messages.Should().Contain(m => m.Contains("Java for SSH-launched agents"))
            .And.NotContain(m => m.Contains(ConfigKeys.Agent.JavaPathPath));
    }

    [Fact]
    public async Task A_refused_configuration_only_stops()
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
    public async Task The_loop_checks_until_stopped()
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
    public void The_option_parses_into_the_merge_fields(string option)
    {
        var state = UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--silent", "--merge", option, "Ssh"]);

        state.Should().NotBeNull();
        state!.Fields.ConnectionMode.Should().Be(ConnectionMode.Ssh);
        state.Mode.Should().BeNull("--connection-mode is not the secret's --mode");
    }

    [Fact]
    public void An_unknown_mode_is_refused()
    {
        UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--silent", "--merge", "--connection-mode", "Telnet"])
            .Should().BeNull();
    }

    [Fact]
    public void The_option_is_in_the_usage_text()
    {
        UpdateSecretOptions.UsageText.Should().Contain("--cm, --connection-mode");
    }

    [Fact]
    public void A_merge_switches_an_install_to_ssh_mode()
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Jenkins":{"Connection":{"Mode":"Inbound","Url":"https://jenkins:8443"},"Secret":{"Value":"s"}}}""");

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--merge", "--connection-mode", "Ssh"], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        settings.Connection.Mode.Should().Be(ConnectionMode.Ssh);
        settings.Connection.Url.Should().Be("https://jenkins:8443", "a merge changes only what it is given");
    }

    [Fact]
    public void A_silent_ssh_write_needs_no_url_or_secret()
    {
        // The installer's WriteConfig in Ssh mode: blank URL, secret and mode, as the MSI expands them.
        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--cm", "Ssh", "--secret", "", "--url", "", "--mode", ""], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        settings.Connection.Mode.Should().Be(ConnectionMode.Ssh);
        settings.Secret.Mode.Should().Be(SecretMode.Dpapi, "a proxy password merged next must not be plain text");
        settings.Secret.Value.Should().BeEmpty();
    }

    [Theory]
    [InlineData("Dpapi", "AQAA-stored-dpapi", "AQAA-stored-dpapi")]
    [InlineData("EnvironmentVariable", "JENKINS_SECRET", "JENKINS_SECRET")]
    public void A_silent_ssh_write_keeps_the_stored_protection_and_secret(string mode, string value, string expected)
    {
        // A DPAPI proxy password stays as it is: it is read back only when the mode changes.
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Jenkins":{"Connection":{"Mode":"Inbound","Url":"https://jenkins:8443","Proxy":"http://proxy:3128","ProxyUsername":"u","ProxyPassword":"AQAAblob"},"Secret":{"Mode":"MODE","Value":"VALUE"}}}"""
                .Replace("MODE", mode, StringComparison.Ordinal).Replace("VALUE", value, StringComparison.Ordinal));

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--cm", "Ssh", "--secret", "", "--url", "", "--mode", ""], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        settings.Connection.Mode.Should().Be(ConnectionMode.Ssh);
        settings.Secret.Mode.Should().Be(Enum.Parse<SecretMode>(mode));
        settings.Secret.Value.Should().Be(expected);
        settings.Connection.ProxyPassword.Should().Be("AQAAblob");
    }

    [Fact]
    public void A_silent_ssh_write_checks_its_impersonation_inputs_before_writing()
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
    public void A_silent_inbound_write_still_needs_a_url()
    {
        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--secret", "s", "--mode", "Unprotected"], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(1);
        File.Exists(SecretWriter.ConfigPath(_tempDir)).Should().BeFalse();
    }

    [Fact]
    public void A_silent_ssh_write_with_a_secret_still_needs_its_mode()
    {
        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--cm", "Ssh", "--secret", "s"], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(1);
        File.Exists(SecretWriter.ConfigPath(_tempDir)).Should().BeFalse();
    }

    [Fact]
    public void A_merge_back_to_inbound_is_refused_when_the_stored_settings_conflict()
    {
        // Ssh mode ignored the tunnel/WebSocket pair; Inbound would refuse it at start.
        const string config =
            """{"Jenkins":{"Connection":{"Mode":"Ssh","Url":"https://jenkins:8443","Method":"WebSocket","Tunnel":"relay:50000"},"Secret":{"Value":"s"}}}""";
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir), config);

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--merge", "--cm", "Inbound"], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(1);
        File.ReadAllText(SecretWriter.ConfigPath(_tempDir)).Should().Be(config, "nothing is written");
    }

    [Fact]
    public void A_merge_back_to_inbound_needs_a_stored_url_and_secret()
    {
        const string config = """{"Jenkins":{"Connection":{"Mode":"Ssh"}}}""";
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir), config);

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--merge", "--cm", "Inbound"], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(1);
        File.ReadAllText(SecretWriter.ConfigPath(_tempDir)).Should().Be(config);
    }

    [Fact]
    public void A_merge_back_to_inbound_judges_the_stored_jvm_arguments()
    {
        // Ssh start never judged Agent:JvmArguments; Inbound start refuses an unclosed quote.
        const string config =
            """{"Jenkins":{"Connection":{"Mode":"Ssh","Url":"https://jenkins:8443"},"Secret":{"Value":"s"},"Agent":{"JvmArguments":"-Dx=\"open"}}}""";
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
        stderr.ToString().Should().Contain("JvmArguments");
        File.ReadAllText(SecretWriter.ConfigPath(_tempDir)).Should().Be(config, "nothing is written");
    }

    [Theory]
    [InlineData("", "\"MaxHeap\":\"lots\"", "MaxHeap")]
    [InlineData("", "\"Encoding\":\"no such charset!\"", "Encoding")]
    [InlineData(",\"ControllerCertThumbprint\":\"xyz\"", "", "ControllerCertThumbprint")]
    public void A_merge_back_to_inbound_runs_the_whole_start_up_validation(string connection, string agent, string setting)
    {
        // Ssh start skipped these; the merge supplies the missing URL, so only the stored value can refuse it.
        var config = "{\"Jenkins\":{\"Connection\":{\"Mode\":\"Ssh\"" + connection + "},\"Secret\":{\"Value\":\"s\"},\"Agent\":{"
                     + agent + "}}}";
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
    public void An_interactive_switch_to_inbound_prompts_for_the_url_before_judging()
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir), """{"Jenkins":{"Connection":{"Mode":"Ssh"}}}""");

        var (code, _) = RunInteractive("https://jenkins:8443\n\n");

        code.Should().Be(0);
        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        settings.Connection.Mode.Should().Be(ConnectionMode.Inbound);
        settings.Connection.Url.Should().Be("https://jenkins:8443");
    }

    [Fact]
    public void An_interactive_switch_to_inbound_still_refuses_a_stored_value()
    {
        const string config = """{"Jenkins":{"Connection":{"Mode":"Ssh"},"Agent":{"MaxHeap":"lots"}}}""";
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir), config);

        var (code, stderr) = RunInteractive("https://jenkins:8443\n\n");

        code.Should().Be(1);
        stderr.Should().Contain("MaxHeap");
        File.ReadAllText(SecretWriter.ConfigPath(_tempDir)).Should().Be(config, "nothing is written");
    }

    [Theory]
    [InlineData(true, 0)]
    [InlineData(false, 1)]
    public void A_full_write_to_inbound_judges_the_thumbprint_it_writes(bool replaces, int expected)
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Jenkins":{"Connection":{"Mode":"Ssh","ControllerCertThumbprint":"xyz"}}}""");
        string[] args = [UpdateSecretCommand.Name, "--silent", "--cm", "Inbound", "--url", "https://jenkins:8443",
            "--secret", "s", "--mode", "Unprotected"];

        UpdateSecretCommand.Run(replaces ? [.. args, "--thumbprint", ""] : args, _tempDir,
            TestVerifiers.AlwaysReachable()).Should().Be(expected);
    }

    [Fact]
    public void A_full_write_to_inbound_judges_the_agent_name_it_writes()
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Jenkins":{"Connection":{"Mode":"Ssh","AgentName":"bad/name"}}}""");

        UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--cm", "Inbound", "--url", "https://jenkins:8443", "--secret", "s",
             "--mode", "Unprotected", "--agent-name", "good-name"], _tempDir,
            TestVerifiers.AlwaysReachable()).Should().Be(0);
    }

    [Theory]
    [InlineData(true, 0)]
    [InlineData(false, 1)]
    public void A_merge_to_inbound_judges_the_agent_name_it_writes(bool replaces, int expected)
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Jenkins":{"Connection":{"Mode":"Ssh","Url":"https://jenkins:8443","AgentName":"bad/name"},"Secret":{"Value":"s"}}}""");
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
    public void An_interactive_switch_to_inbound_judges_the_prompted_agent_name(string agentNameInput, int expected,
        bool urlGiven)
    {
        const string config = """{"Jenkins":{"Connection":{"Mode":"Ssh","AgentName":"bad/name"}}}""";
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir), config);

        var (code, stderr) = urlGiven
            ? RunInteractive($"{agentNameInput}\n", promptsAgentName: true, url: "https://jenkins:8443")
            : RunInteractive($"https://jenkins:8443\n{agentNameInput}\n", promptsAgentName: true);

        code.Should().Be(expected, stderr);
        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        if (expected == 0)
        {
            settings.Connection.AgentName.Should().Be("good-name");
        }
        else
        {
            stderr.Should().Contain(ConfigKeys.Connection.AgentNamePath, "the kept invalid name is refused");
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
    public void A_merge_that_stays_in_ssh_mode_ignores_stored_inbound_values()
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Jenkins":{"Connection":{"Mode":"Ssh"},"Agent":{"MaxHeap":"lots"}}}""");

        UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--merge", "--cm", "Ssh"], _tempDir,
            TestVerifiers.AlwaysReachable()).Should().Be(0);
    }

    [Fact]
    public void A_merge_back_to_inbound_accepts_the_url_it_supplies()
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Jenkins":{"Connection":{"Mode":"Ssh"},"Secret":{"Value":"s"}}}""");

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--merge", "--cm", "Inbound", "--url", "https://jenkins:8443"],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        settings.Connection.Mode.Should().Be(ConnectionMode.Inbound);
        settings.Connection.Url.Should().Be("https://jenkins:8443");
    }

    [Fact]
    public void A_merge_back_to_inbound_with_compatible_settings_is_written()
    {
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Jenkins":{"Connection":{"Mode":"Ssh","Url":"https://jenkins:8443","Method":"Https","Tunnel":"relay:50000"},"Secret":{"Value":"s"}}}""");

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--merge", "--cm", "Inbound"], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir))).Connection.Mode
            .Should().Be(ConnectionMode.Inbound);
    }

    [Fact]
    public void An_upgrade_keeps_an_ssh_config_that_has_no_secret()
    {
        // Without the mode, no secret means "repair-write from the arguments", which needs a URL and a secret.
        File.WriteAllText(SecretWriter.ConfigPath(_tempDir),
            """{"Jenkins":{"Connection":{"Mode":"Ssh"},"Agent":{"JavaPath":"C:\\jdk\\bin"}}}""");

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--upgrade", "--secret", "", "--url", "", "--mode", "Dpapi"], _tempDir,
            TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        settings.Connection.Mode.Should().Be(ConnectionMode.Ssh);
        settings.Agent.JavaPath.Should().Be("C:\\jdk\\bin");
        settings.Secret.Value.Should().BeEmpty();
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
            Connection = new() { Mode = ConnectionMode.Ssh },
            Agent = new() { JavaPath = javaPath },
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
