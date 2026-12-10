// Copyright (c) 2024 All rights reserved
using System.Text;
using System.Text.Json.Nodes;
using FluentAssertions;
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService.Tests;

/// <summary>
/// The native remoting settings (Agent:InternalDir / FailIfWorkDirIsMissing / NoReconnectAfter /
/// JarCacheDirectory / TempDirectory / HomeDirectory, Connection:Tunnel) through every layer that names them:
/// binding, the startup validator, the upgrade reconcile, the config writer and the update-secret CLI. Every
/// default is "as before": an upgraded config must launch the agent exactly as it did.
/// </summary>
[Collection(ConsoleCollection.Name)]
public sealed class AgentRemotingSettingsTests : IDisposable
{
    private readonly string _tempDir =
        Path.Combine(Path.GetTempPath(), "JAS_Rem_" + Guid.NewGuid().ToString("N")[..8]);

    public AgentRemotingSettingsTests() => Directory.CreateDirectory(_tempDir);

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    // ─── Binding and defaults ────────────────────────────────────────────────

    [Fact]
    public void The_home_folder_set_in_JvmArguments_is_the_last_one_resolved_against_the_work_directory()
    {
        var work = Path.Join(_tempDir, "work");

        JenkinsAgentWorker.EffectiveUserHome(work, null).Should().BeNull();
        JenkinsAgentWorker.EffectiveUserHome(work, "-Xmx1g -Duser.homeX=a -Duser.home=").Should().BeNull();
        JenkinsAgentWorker.EffectiveUserHome(work, "-Duser.home=a -Duser.home=../home")
            .Should().Be(Path.GetFullPath(Path.Join(_tempDir, "home")));
        var absolute = Path.Join(_tempDir, "abs home");
        JenkinsAgentWorker.EffectiveUserHome(work, $"\"-Duser.home={absolute}\"").Should().Be(absolute);
    }

    [Fact]
    public void FailIfWorkDirIsMissing_names_the_missing_work_or_internal_folder()
    {
        var work = Path.Join(_tempDir, "work");
        JenkinsAgentWorker.MissingWorkFolder(work, null).Should().Be(("work directory", work));

        Directory.CreateDirectory(work);
        JenkinsAgentWorker.MissingWorkFolder(work, null)!.Value.Path.Should().Be(Path.Join(work, "remoting"));
        JenkinsAgentWorker.MissingWorkFolder(work, "meta")!.Value.Kind.Should().Contain("Agent:InternalDir");

        Directory.CreateDirectory(Path.Join(work, "meta"));
        JenkinsAgentWorker.MissingWorkFolder(work, "meta").Should().BeNull();
        JenkinsAgentWorker.MissingWorkFolder(work, null).Should().NotBeNull();
    }

    [Fact]
    public void The_settings_bind_from_their_sections()
    {
        const string json = """
        { "Jenkins": {
            "Connection": { "Tunnel": "tunnel:50000" },
            "Agent": { "InternalDir": "meta", "FailIfWorkDirIsMissing": true, "NoReconnectAfter": "10m",
                       "JarCacheDirectory": "jar-cache", "TempDirectory": "temp", "HomeDirectory": "home" } } }
        """;

        var settings = Bind(json);

        settings.Connection.Tunnel.Should().Be("tunnel:50000");
        settings.Agent.InternalDir.Should().Be("meta");
        settings.Agent.FailIfWorkDirIsMissing.Should().BeTrue();
        settings.Agent.NoReconnectAfter.Should().Be("10m");
        settings.Agent.JarCacheDirectory.Should().Be("jar-cache");
        settings.Agent.TempDirectory.Should().Be("temp");
        settings.Agent.HomeDirectory.Should().Be("home");
    }

    [Fact]
    public void The_poco_and_shipped_defaults_change_nothing()
    {
        var shipped = new ConfigurationBuilder().AddJsonFile(FindRepoFile("src", "JenkinsAsService", "appsettings.json"))
            .Build().GetSection(ConfigKeys.Section).Get<ServiceSettings>()!;

        foreach (var settings in new[] { new ServiceSettings(), shipped })
        {
            settings.Connection.Tunnel.Should().BeEmpty();
            settings.Agent.InternalDir.Should().BeEmpty();
            settings.Agent.FailIfWorkDirIsMissing.Should().BeFalse();
            settings.Agent.NoReconnectAfter.Should().BeEmpty();
            settings.Agent.JarCacheDirectory.Should().BeEmpty();
            settings.Agent.TempDirectory.Should().BeEmpty();
            settings.Agent.HomeDirectory.Should().BeEmpty();
        }
    }

    [Fact]
    public void An_upgrade_adds_the_keys_at_their_defaults_and_keeps_set_values()
    {
        const string existing = """{"Jenkins":{"Connection":{"Url":"https://j:8443"},"Agent":{"TempDirectory":"temp"}}}""";

        var (merged, added, _) = ServiceSettingsNormalizer.NormalizeJson(existing);
        var jenkins = JsonNode.Parse(merged)!["Jenkins"]!;

        added.Should().Contain(["Jenkins:Connection:Tunnel", "Jenkins:Agent:InternalDir",
            "Jenkins:Agent:FailIfWorkDirIsMissing", "Jenkins:Agent:NoReconnectAfter",
            "Jenkins:Agent:JarCacheDirectory", "Jenkins:Agent:HomeDirectory"]);
        jenkins["Connection"]!["Tunnel"]!.GetValue<string>().Should().BeEmpty();
        jenkins["Agent"]!["FailIfWorkDirIsMissing"]!.GetValue<bool>().Should().BeFalse();
        jenkins["Agent"]!["TempDirectory"]!.GetValue<string>().Should().Be("temp");
    }

    // ─── Startup validation ──────────────────────────────────────────────────

    [Theory]
    [InlineData("InternalDir", "../escape", "Agent:InternalDir")]
    [InlineData("NoReconnectAfter", "600", "Agent:NoReconnectAfter")]
    [InlineData("JarCacheDirectory", @"..\outside", "Agent:JarCacheDirectory")]
    [InlineData("TempDirectory", "D:relative", "Agent:TempDirectory")]
    [InlineData("HomeDirectory", "ho|me", "Agent:HomeDirectory")]
    [InlineData("Tunnel", "no-port-separator", "Connection:Tunnel")]
    public void A_malformed_value_fails_startup_naming_the_setting_not_the_value(string key, string value, string setting)
    {
        var settings = ValidSettings();
        switch (key)
        {
            case "InternalDir": settings.Agent.InternalDir = value; break;
            case "NoReconnectAfter": settings.Agent.NoReconnectAfter = value; break;
            case "JarCacheDirectory": settings.Agent.JarCacheDirectory = value; break;
            case "TempDirectory": settings.Agent.TempDirectory = value; break;
            case "HomeDirectory": settings.Agent.HomeDirectory = value; break;
            default: settings.Connection.Tunnel = value; break;
        }

        var act = () => ServiceSettingsValidator.Validate(settings);

        var message = act.Should().Throw<InvalidOperationException>().Which.Message;
        message.Should().Contain(setting).And.NotContain(value);
    }

    [Theory]
    [InlineData("-internalDir a/b")]
    [InlineData("-jar-cache=\"ca\tche\"")]
    [InlineData("-workDir \"wo\0rk\"")]
    public void A_malformed_work_directory_option_in_CustomArguments_fails_startup_naming_the_setting(string custom)
    {
        // The worker resolves these itself to check and protect the folders the agent uses; a malformed one used to
        // fail there with a bare path error naming no setting.
        var settings = ValidSettings();
        settings.Agent.CustomArguments = custom;

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>().Which.Message
            .Should().Contain(ConfigKeys.Agent.CustomArgumentsPath);
    }

    [Fact]
    public void Usable_work_directory_options_in_CustomArguments_pass_startup_validation()
    {
        var settings = ValidSettings();
        settings.Agent.CustomArguments = @"-workDir ""D:\agent work"" -internalDir meta -jar-cache=..\cache";

        ((Action)(() => ServiceSettingsValidator.Validate(settings))).Should().NotThrow();
    }

    [Fact]
    public void A_tunnel_is_refused_with_the_websocket_method()
    {
        var settings = ValidSettings();
        settings.Connection.Tunnel = "tunnel:50000";
        settings.Connection.Method = ConnectionMethod.WebSocket;

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>().Which.Message
            .Should().Contain(ConfigKeys.Connection.TunnelPath).And.Contain("WebSocket").And.NotContain("tunnel:50000");
    }

    [Theory]
    [InlineData(ConnectionMethod.Auto)]
    [InlineData(ConnectionMethod.Https)]
    public void Valid_values_pass_startup_validation(ConnectionMethod method)
    {
        var settings = ValidSettings();
        settings.Connection.Method = method;
        settings.Connection.Tunnel = "tunnel:50000";
        settings.Agent.InternalDir = "meta";
        settings.Agent.NoReconnectAfter = "10m";
        settings.Agent.JarCacheDirectory = "jar-cache";
        settings.Agent.TempDirectory = @"C:\agent\temp";
        settings.Agent.HomeDirectory = "home";

        ((Action)(() => ServiceSettingsValidator.Validate(settings))).Should().NotThrow();
    }

    // ─── Config writer ───────────────────────────────────────────────────────

    [Fact]
    public void A_full_write_preserves_existing_values_and_defaults_missing_ones()
    {
        WriteJson("""{"Jenkins":{"Connection":{"Tunnel":"t:1"},"Agent":{"InternalDir":"meta","FailIfWorkDirIsMissing":true,"TempDirectory":"temp"}}}""");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        var settings = ReadSettings();
        settings.Connection.Tunnel.Should().Be("t:1");
        settings.Agent.InternalDir.Should().Be("meta");
        settings.Agent.FailIfWorkDirIsMissing.Should().BeTrue();
        settings.Agent.TempDirectory.Should().Be("temp");
        settings.Agent.NoReconnectAfter.Should().BeEmpty();
        settings.Agent.HomeDirectory.Should().BeEmpty();
    }

    [Fact]
    public void A_merge_applies_supplied_fields_and_leaves_the_rest()
    {
        WriteJson("""{"Jenkins":{"Agent":{"InternalDir":"meta","NoReconnectAfter":"10m"}}}""");

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields
        {
            NoReconnectAfter = "", FailIfWorkDirIsMissing = true, JarCacheDirectory = "jar-cache", Tunnel = ":50000",
        });

        var settings = ReadSettings();
        settings.Agent.InternalDir.Should().Be("meta", "not supplied, so unchanged");
        settings.Agent.NoReconnectAfter.Should().BeEmpty("an empty field value is a real value: the default");
        settings.Agent.FailIfWorkDirIsMissing.Should().BeTrue();
        settings.Agent.JarCacheDirectory.Should().Be("jar-cache");
        settings.Connection.Tunnel.Should().Be(":50000");
    }

    // ─── update-secret ───────────────────────────────────────────────────────

    [Fact]
    public void The_options_parse_into_their_fields()
    {
        var parsed = Parse("--internal-dir", "meta", "--fail-if-workdir-missing", "true", "--no-reconnect-after", "10m",
            "--jar-cache", "jar-cache", "--temp-dir", "temp", "--home-dir", @"C:\agent\home", "--tunnel", "tunnel:50000");

        parsed.Should().NotBeNull();
        parsed!.InternalDir.Should().Be("meta");
        parsed.FailIfWorkDirIsMissing.Should().BeTrue();
        parsed.NoReconnectAfter.Should().Be("10m");
        parsed.JarCacheDirectory.Should().Be("jar-cache");
        parsed.TempDirectory.Should().Be("temp");
        parsed.HomeDirectory.Should().Be(@"C:\agent\home");
        parsed.Tunnel.Should().Be("tunnel:50000");
    }

    [Fact]
    public void The_short_aliases_are_stable()
    {
        UpdateSecretCommand.Aliases["--internal-dir"].Should().Be("--in", "chosen, so --impersonate keeps --i");
        UpdateSecretCommand.Aliases["--impersonate"].Should().Be("--i");
        UpdateSecretCommand.Aliases["--fail-if-workdir-missing"].Should().Be("--f");
        UpdateSecretCommand.Aliases["--no-reconnect-after"].Should().Be("--n");
        UpdateSecretCommand.Aliases["--jar-cache"].Should().Be("--ja");
        UpdateSecretCommand.Aliases["--temp-dir"].Should().Be("--te");
        UpdateSecretCommand.Aliases["--home-dir"].Should().Be("--hom", "chosen, so --help keeps --h");
        UpdateSecretCommand.Aliases["--tunnel"].Should().Be("--tu");

        var parsed = Parse("--in", "meta", "--f", "1", "--n", "1h", "--ja", "jc", "--te", "t", "--hom", "h", "--tu", ":1");
        parsed!.InternalDir.Should().Be("meta");
        parsed.FailIfWorkDirIsMissing.Should().BeTrue();
        parsed.NoReconnectAfter.Should().Be("1h");
        parsed.JarCacheDirectory.Should().Be("jc");
        parsed.TempDirectory.Should().Be("t");
        parsed.HomeDirectory.Should().Be("h");
        parsed.Tunnel.Should().Be(":1");
    }

    [Fact]
    public void Empty_is_unset_and_default_clears()
    {
        var unset = Parse("--internal-dir", "", "--no-reconnect-after", "", "--temp-dir", "", "--tunnel", "");
        unset!.InternalDir.Should().BeNull();
        unset.NoReconnectAfter.Should().BeNull();
        unset.TempDirectory.Should().BeNull();
        unset.Tunnel.Should().BeNull();

        var cleared = Parse("--internal-dir", "default", "--no-reconnect-after", "Default", "--temp-dir", "DEFAULT", "--tunnel", "default");
        cleared!.InternalDir.Should().BeEmpty();
        cleared.NoReconnectAfter.Should().BeEmpty();
        cleared.TempDirectory.Should().BeEmpty();
        cleared.Tunnel.Should().BeEmpty();
    }

    [Fact]
    public void A_folder_from_an_installer_property_loses_its_stray_quote_and_trailing_separator()
    {
        // A folder property ending in a separator arrives as ...temp\" once msiexec quotes it. (Forward slashes
        // here: they are a separator on every host the suite runs on.)
        var parsed = Parse("--temp-dir", "C:/agent/temp/\"");

        parsed!.TempDirectory.Should().Be("C:/agent/temp");
    }

    [Theory]
    [InlineData("--internal-dir", "a/b")]
    [InlineData("--no-reconnect-after", "600")]
    [InlineData("--jar-cache", "..")]
    [InlineData("--temp-dir", "a|b")]
    [InlineData("--home-dir", @"\rooted")]
    [InlineData("--tunnel", "host")]
    [InlineData("--fail-if-workdir-missing", "maybe")]
    public void A_malformed_value_is_a_hard_error(string option, string value) =>
        Parse(option, value).Should().BeNull();

    [Theory]
    [InlineData("--internal-dir", "a/b", AgentRemotingOptions.InternalDirFormat)]
    [InlineData("--no-reconnect-after", "600", AgentRemotingOptions.NoReconnectAfterFormat)]
    [InlineData("--tunnel", "host", AgentRemotingOptions.TunnelFormat)]
    [InlineData("--temp-dir", "a|b", AgentDirectories.FolderFormat)]
    public void A_malformed_value_is_explained_in_the_words_the_service_uses(string option, string value, string format)
    {
        var original = Console.Error;
        using var stderr = new StringWriter();
        Console.SetError(stderr);
        try
        {
            Parse(option, value).Should().BeNull();
        }
        finally
        {
            Console.SetError(original);
        }

        stderr.ToString().Should().Contain(format + ", or default");
    }

    [Fact]
    public void The_service_refuses_a_malformed_tunnel_in_the_words_update_secret_uses()
    {
        var settings = ValidSettings();
        settings.Connection.Tunnel = "host";

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>().Which.Message.Should().Contain(AgentRemotingOptions.TunnelFormat);
    }

    [Fact]
    public void The_priority_names_in_messages_come_from_the_enum()
    {
        AgentJobLimits.PriorityNames.Should().Be("Normal, BelowNormal or Idle");
        UpdateSecretCommand.UsageText.Should().Contain($"Agent:PriorityClass - {AgentJobLimits.PriorityNames}");
    }

    [Fact]
    public void The_help_text_quotes_the_socket_timeout_default_the_service_uses()
    {
        UpdateSecretCommand.UsageText.Should().Contain(
            AgentRemotingProperties.DefaultSocketTimeoutMs.ToString(System.Globalization.CultureInfo.InvariantCulture)
            + ", 30 minutes");
    }

    [Fact]
    public void The_help_text_documents_every_option()
    {
        UpdateSecretCommand.UsageText.Should().Contain("--in, --internal-dir")
            .And.Contain("--f, --fail-if-workdir-missing")
            .And.Contain("--n, --no-reconnect-after")
            .And.Contain("--ja, --jar-cache")
            .And.Contain("--te, --temp-dir")
            .And.Contain("--hom, --home-dir")
            .And.Contain("--tu, --tunnel");
    }

    [Fact]
    public void A_merge_run_writes_the_settings()
    {
        WriteJson("""{"Jenkins":{"Agent":{"InternalDir":"keep"}}}""");

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--merge", "--fail-if-workdir-missing", "1", "--no-reconnect-after", "PT10M",
             "--temp-dir", "temp", "--internal-dir", "", "--tunnel", "tunnel:"],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var settings = ReadSettings();
        settings.Agent.FailIfWorkDirIsMissing.Should().BeTrue();
        settings.Agent.NoReconnectAfter.Should().Be("PT10M");
        settings.Agent.TempDirectory.Should().Be("temp");
        settings.Agent.InternalDir.Should().Be("keep", "an empty --internal-dir is unset, not cleared");
        settings.Connection.Tunnel.Should().Be("tunnel:");
    }

    [Theory]
    [InlineData("""{"Jenkins":{"Connection":{"Method":"WebSocket"}}}""", new[] { "--tunnel", "tunnel:50000" })]
    [InlineData("""{"Jenkins":{"Connection":{"Tunnel":"tunnel:50000"}}}""", new[] { "--method", "WebSocket" })]
    public void A_merge_that_would_pair_a_tunnel_with_WebSocket_writes_nothing(string existing, string[] options)
    {
        WriteJson(existing);

        var code = UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--merge", .. options],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(1, "the service would refuse to start with this pair");
        File.ReadAllText(SecretWriter.ConfigPath(_tempDir)).Should().Be(existing);
    }

    [Theory]
    [InlineData("""{"Jenkins":{"Connection":{"Method":"WebSocket","Tunnel":"tunnel:50000"}}}""", new[] { "--tunnel", "default" })]
    [InlineData("""{"Jenkins":{"Connection":{"Tunnel":"tunnel:50000"}}}""", new[] { "--method", "Https" })]
    [InlineData("""{"Jenkins":{"Connection":{"Method":"WebSocket"}}}""", new[] { "--tunnel", "" })]
    public void A_merge_that_leaves_a_usable_pair_is_written(string existing, string[] options)
    {
        WriteJson(existing);

        UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--merge", .. options],
            _tempDir, TestVerifiers.AlwaysReachable()).Should().Be(0);
    }

    [Theory]
    [InlineData("""{"Jenkins":{"Agent":{"UseWindowsTrustStore":true}}}""", new[] { "--ca-certificate", "ca.pem" })]
    [InlineData("""{"Jenkins":{"Agent":{"UseWindowsTrustStore":true}}}""", new[] { "--ca-certificate", "ca.pem", "--windows-trust-store", "" })]
    [InlineData("""{"Jenkins":{"Connection":{"CaCertificate":"ca.pem"},"Agent":{"UseWindowsTrustStore":false}}}""", new[] { "--windows-trust-store", "true" })]
    public void A_merge_that_would_pair_a_CA_certificate_with_the_Windows_trust_store_writes_nothing(string existing, string[] options)
    {
        WriteJson(existing);

        var code = UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--merge", .. options],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(1, "the service would refuse to start with this pair");
        File.ReadAllText(SecretWriter.ConfigPath(_tempDir)).Should().Be(existing);
    }

    [Theory]
    [InlineData("""{"Jenkins":{"Agent":{"UseWindowsTrustStore":true}}}""", new[] { "--ca-certificate", "ca.pem", "--windows-trust-store", "false" })]
    [InlineData("""{"Jenkins":{"Agent":{"UseWindowsTrustStore":false}}}""", new[] { "--ca-certificate", "ca.pem" })]
    [InlineData("""{"Jenkins":{"Connection":{"CaCertificate":"ca.pem"},"Agent":{"UseWindowsTrustStore":true}}}""", new[] { "--ca-certificate", "default" })]
    public void A_merge_that_leaves_the_CA_certificate_usable_is_written(string existing, string[] options)
    {
        WriteJson(existing);

        var code = UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--merge", .. options],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
    }

    [Fact]
    public void A_first_write_judges_the_CA_certificate_against_the_trust_store_a_new_config_turns_on()
    {
        // No config yet: the full write turns Agent:UseWindowsTrustStore on, which the CA certificate cannot go with.
        var code = UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--secret", "s", "--mode", "Unprotected",
                "--url", "https://jenkins:8443", "--ca-certificate", "ca.pem"],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(1, "the service would refuse to start with this pair");
        File.Exists(SecretWriter.ConfigPath(_tempDir)).Should().BeFalse();
    }

    [Fact]
    public void A_first_write_with_the_trust_store_off_keeps_the_CA_certificate()
    {
        UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--secret", "s", "--mode", "Unprotected",
                "--url", "https://jenkins:8443", "--ca-certificate", "ca.pem", "--windows-trust-store", "false"],
            _tempDir, TestVerifiers.AlwaysReachable()).Should().Be(0);
    }

    [Theory]
    [InlineData("3")]
    [InlineData("-1")]
    [InlineData("Realtime")]
    public void An_undefined_priority_class_is_rejected(string value) =>
        UpdateSecretCommand.ParsePriority(value).Should().BeNull();

    [Theory]
    [InlineData("Normal", AgentPriority.Normal)]
    [InlineData("belownormal", AgentPriority.BelowNormal)]
    [InlineData("Idle", AgentPriority.Idle)]
    public void A_named_priority_class_is_accepted(string value, AgentPriority expected) =>
        UpdateSecretCommand.ParsePriority(value).Should().Be(expected);

    // ─── Helpers ─────────────────────────────────────────────────────────────

    private static UpdateSecretCommand.ParseState? Parse(params string[] options) =>
        UpdateSecretCommand.ParseArgs([UpdateSecretCommand.Name, "--silent", "--merge", .. options]);

    private static ServiceSettings ValidSettings() => new()
    {
        Connection = new() { Url = "https://jenkins.example.com:8443" },
        Secret = new() { Value = "secret" }
    };

    private static ServiceSettings Bind(string json) =>
        new ConfigurationBuilder().AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json))).Build()
            .GetSection(ConfigKeys.Section).Get<ServiceSettings>() ?? new ServiceSettings();

    private void WriteJson(string json) => File.WriteAllText(SecretWriter.ConfigPath(_tempDir), json);

    private ServiceSettings ReadSettings() => Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));

    private static string FindRepoFile(params string[] segments)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Join([dir.FullName, .. segments]);
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new FileNotFoundException(string.Join('/', segments));
    }
}
