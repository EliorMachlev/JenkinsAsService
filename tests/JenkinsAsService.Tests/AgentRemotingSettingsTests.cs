// Copyright (c) 2024 All rights reserved
using System.Text.Json.Nodes;
using FluentAssertions;
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService.Tests;

/// <summary>
/// The native remoting settings (Folders:Internal / FailIfWorkDirIsMissing / NoReconnectAfter /
/// JarCacheDirectory / TempDirectory / HomeDirectory, Inbound:Tunnel) through every layer that names them:
/// binding, the startup validator, the upgrade reconcile, the config writer and the update-secret CLI. Every
/// default is "as before": an upgraded config must launch the agent exactly as it did.
/// </summary>
[Collection(ConsoleCollection.Name)]
public sealed class AgentRemotingSettingsTests : IDisposable
{
    private readonly TempDirectory _tempDir = new("JAS_Rem_");

    public void Dispose() => _tempDir.Dispose();

    // ─── Binding and defaults ────────────────────────────────────────────────

    [Fact]
    public void The_home_folder_set_in_JvmArguments_is_the_last_one_resolved_against_the_work_directory()
    {
        var work = Path.Join(_tempDir, "work");

        AgentFolderResolver.EffectiveUserHome(work, null).Should().BeNull();
        AgentFolderResolver.EffectiveUserHome(work, ["-Xmx1g", "-Duser.homeX=a", "-Duser.home="]).Should().BeNull();
        AgentFolderResolver.EffectiveUserHome(work, ["-Duser.home=a", "-Duser.home=../home"])
            .Should().Be(Path.GetFullPath(Path.Join(_tempDir, "home")));
        var absolute = Path.Join(_tempDir, "abs home");
        AgentFolderResolver.EffectiveUserHome(work, [$"-Duser.home={absolute}"]).Should().Be(absolute);
    }

    [Fact]
    public void FailIfWorkDirIsMissing_names_the_missing_work_or_internal_folder()
    {
        var work = Path.Join(_tempDir, "work");
        AgentFolderResolver.MissingWorkFolder(work, null).Should().Be(("work directory", work));

        Directory.CreateDirectory(work);
        AgentFolderResolver.MissingWorkFolder(work, null)!.Value.Path.Should().Be(Path.Join(work, "remoting"));
        AgentFolderResolver.MissingWorkFolder(work, "meta")!.Value.Kind.Should().Contain("Folders:Internal");

        Directory.CreateDirectory(Path.Join(work, "meta"));
        AgentFolderResolver.MissingWorkFolder(work, "meta").Should().BeNull();
        AgentFolderResolver.MissingWorkFolder(work, null).Should().NotBeNull();
    }

    [Fact]
    public void The_settings_bind_from_their_sections()
    {
        const string json = """
        { "Version": 2,
          "Inbound": { "Tunnel": "tunnel:50000" },
          "Remoting": { "FailIfWorkDirIsMissing": true, "NoReconnectAfter": "10m" },
          "Folders": { "Internal": "meta", "JarCache": "jar-cache", "Temp": "temp", "Home": "home" } }
        """;

        var settings = TestSettings.Bind(json);

        settings.Inbound.Tunnel.Should().Be("tunnel:50000");
        settings.Folders.Internal.Should().Be("meta");
        settings.Remoting.FailIfWorkDirIsMissing.Should().BeTrue();
        settings.Remoting.NoReconnectAfter.Should().Be("10m");
        settings.Folders.JarCache.Should().Be("jar-cache");
        settings.Folders.Temp.Should().Be("temp");
        settings.Folders.Home.Should().Be("home");
    }

    [Fact]
    public void The_poco_and_shipped_defaults_change_nothing()
    {
        var shipped = new ConfigurationBuilder().AddJenkinsConfigFile(RepoFiles.ShippedAppSettings, optional: false)
            .Build().GetSection(ConfigKeys.Section).Get<ServiceSettings>()!;

        foreach (var settings in new[] { new ServiceSettings(), shipped })
        {
            settings.Inbound.Tunnel.Should().BeEmpty();
            settings.Folders.Internal.Should().BeEmpty();
            settings.Remoting.FailIfWorkDirIsMissing.Should().BeFalse();
            settings.Remoting.NoReconnectAfter.Should().BeEmpty();
            settings.Folders.JarCache.Should().BeEmpty();
            settings.Folders.Temp.Should().BeEmpty();
            settings.Folders.Home.Should().BeEmpty();
        }
    }

    [Fact]
    public void An_upgrade_moves_version_1_keys_to_their_groups_and_leaves_unset_keys_out()
    {
        const string existing = """{"Jenkins":{"Connection":{"Url":"https://j:8443"},"Agent":{"TempDirectory":"temp"}}}""";

        var (merged, _, _) = ServiceSettingsNormalizer.NormalizeJson(existing, out var upgraded);
        var root = JsonNode.Parse(merged)!.AsObject();

        upgraded.Should().BeTrue();
        root["Url"]!.GetValue<string>().Should().Be("https://j:8443");
        root["Folders"]!["Temp"]!.GetValue<string>().Should().Be("temp");
        root["Folders"]!.AsObject().Count.Should().Be(1, "an unset key is left out and reads as its default");
        root.ContainsKey("Inbound").Should().BeFalse();
        root.ContainsKey("Remoting").Should().BeFalse();
    }

    // ─── Startup validation ──────────────────────────────────────────────────

    [Theory]
    [InlineData("InternalDir", "../escape", "Folders:Internal")]
    [InlineData("NoReconnectAfter", "600", "Remoting:NoReconnectAfter")]
    [InlineData("JarCacheDirectory", @"..\outside", "Folders:JarCache")]
    [InlineData("TempDirectory", "D:relative", "Folders:Temp")]
    [InlineData("HomeDirectory", "ho|me", "Folders:Home")]
    [InlineData("Tunnel", "no-port-separator", "Inbound:Tunnel")]
    public void A_malformed_value_fails_startup_naming_the_setting_not_the_value(string key, string value, string setting)
    {
        var settings = TestSettings.Valid();
        switch (key)
        {
            case "InternalDir": settings.Folders.Internal = value; break;
            case "NoReconnectAfter": settings.Remoting.NoReconnectAfter = value; break;
            case "JarCacheDirectory": settings.Folders.JarCache = value; break;
            case "TempDirectory": settings.Folders.Temp = value; break;
            case "HomeDirectory": settings.Folders.Home = value; break;
            default: settings.Inbound.Tunnel = value; break;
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
        var settings = TestSettings.Valid();
        settings.Remoting.Arguments = TestSettings.Args(custom);

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>().Which.Message
            .Should().Contain(ConfigKeys.Remoting.ArgumentsPath);
    }

    [Fact]
    public void Usable_work_directory_options_in_CustomArguments_pass_startup_validation()
    {
        var settings = TestSettings.Valid();
        settings.Remoting.Arguments = ["-workDir", @"D:\agent work", "-internalDir", "meta", @"-jar-cache=..\cache"];

        ((Action)(() => ServiceSettingsValidator.Validate(settings))).Should().NotThrow();
    }

    [Fact]
    public void A_tunnel_is_refused_with_the_websocket_method()
    {
        var settings = TestSettings.Valid();
        settings.Inbound.Tunnel = "tunnel:50000";
        settings.Inbound.Method = ConnectionMethod.WebSocket;

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>().Which.Message
            .Should().Contain(ConfigKeys.Inbound.TunnelPath).And.Contain("WebSocket").And.NotContain("tunnel:50000");
    }

    [Theory]
    [InlineData(ConnectionMethod.Auto)]
    [InlineData(ConnectionMethod.Https)]
    public void Valid_values_pass_startup_validation(ConnectionMethod method)
    {
        var settings = TestSettings.Valid();
        settings.Inbound.Method = method;
        settings.Inbound.Tunnel = "tunnel:50000";
        settings.Folders.Internal = "meta";
        settings.Remoting.NoReconnectAfter = "10m";
        settings.Folders.JarCache = "jar-cache";
        settings.Folders.Temp = @"C:\agent\temp";
        settings.Folders.Home = "home";

        ((Action)(() => ServiceSettingsValidator.Validate(settings))).Should().NotThrow();
    }

    // ─── Config writer ───────────────────────────────────────────────────────

    [Fact]
    public void A_full_write_preserves_existing_values_and_defaults_missing_ones()
    {
        WriteJson("""{"Version":2,"Inbound":{"Tunnel":"t:1"},"Folders":{"Internal":"meta","Temp":"temp"},"Remoting":{"FailIfWorkDirIsMissing":true}}""");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        var settings = ReadSettings();
        settings.Inbound.Tunnel.Should().Be("t:1");
        settings.Folders.Internal.Should().Be("meta");
        settings.Remoting.FailIfWorkDirIsMissing.Should().BeTrue();
        settings.Folders.Temp.Should().Be("temp");
        settings.Remoting.NoReconnectAfter.Should().BeEmpty();
        settings.Folders.Home.Should().BeEmpty();
    }

    [Fact]
    public void A_merge_applies_supplied_fields_and_leaves_the_rest()
    {
        WriteJson("""{"Version":2,"Folders":{"Internal":"meta"},"Remoting":{"NoReconnectAfter":"10m"}}""");

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields
        {
            NoReconnectAfter = "", FailIfWorkDirIsMissing = true, JarCacheDirectory = "jar-cache", Tunnel = ":50000",
        });

        var settings = ReadSettings();
        settings.Folders.Internal.Should().Be("meta", "not supplied, so unchanged");
        settings.Remoting.NoReconnectAfter.Should().BeEmpty("an empty field value is a real value: the default");
        settings.Remoting.FailIfWorkDirIsMissing.Should().BeTrue();
        settings.Folders.JarCache.Should().Be("jar-cache");
        settings.Inbound.Tunnel.Should().Be(":50000");
    }

    // ─── update-secret ───────────────────────────────────────────────────────

    [Fact]
    public void The_options_parse_into_their_fields()
    {
        var parsed = Parse("--internal-dir", "meta", "--fail-if-workdir-missing", "true", "--no-reconnect-after", "10m",
            "--jar-cache", "jar-cache", "--temp-dir", "temp", "--home-dir", @"C:\agent\home", "--tunnel", "tunnel:50000");

        parsed.Should().NotBeNull();
        parsed!.Fields.InternalDir.Should().Be("meta");
        parsed.Fields.FailIfWorkDirIsMissing.Should().BeTrue();
        parsed.Fields.NoReconnectAfter.Should().Be("10m");
        parsed.Fields.JarCacheDirectory.Should().Be("jar-cache");
        parsed.Fields.TempDirectory.Should().Be("temp");
        parsed.Fields.HomeDirectory.Should().Be(@"C:\agent\home");
        parsed.Fields.Tunnel.Should().Be("tunnel:50000");
    }

    [Fact]
    public void The_short_aliases_are_stable()
    {
        UpdateSecretOptions.Aliases["--internal-dir"].Should().Be("--in", "chosen, so --impersonate keeps --i");
        UpdateSecretOptions.Aliases["--impersonate"].Should().Be("--i");
        UpdateSecretOptions.Aliases["--fail-if-workdir-missing"].Should().Be("--f");
        UpdateSecretOptions.Aliases["--no-reconnect-after"].Should().Be("--n");
        UpdateSecretOptions.Aliases["--jar-cache"].Should().Be("--ja");
        UpdateSecretOptions.Aliases["--temp-dir"].Should().Be("--te");
        UpdateSecretOptions.Aliases["--home-dir"].Should().Be("--hom", "chosen, so --help keeps --h");
        UpdateSecretOptions.Aliases["--tunnel"].Should().Be("--tu");

        var parsed = Parse("--in", "meta", "--f", "true", "--n", "1h", "--ja", "jc", "--te", "t", "--hom", "h", "--tu", ":1");
        parsed!.Fields.InternalDir.Should().Be("meta");
        parsed.Fields.FailIfWorkDirIsMissing.Should().BeTrue();
        parsed.Fields.NoReconnectAfter.Should().Be("1h");
        parsed.Fields.JarCacheDirectory.Should().Be("jc");
        parsed.Fields.TempDirectory.Should().Be("t");
        parsed.Fields.HomeDirectory.Should().Be("h");
        parsed.Fields.Tunnel.Should().Be(":1");
    }

    [Fact]
    public void Empty_is_unset_and_default_clears()
    {
        var unset = Parse("--internal-dir", "", "--no-reconnect-after", "", "--temp-dir", "", "--tunnel", "");
        unset!.Fields.InternalDir.Should().BeNull();
        unset.Fields.NoReconnectAfter.Should().BeNull();
        unset.Fields.TempDirectory.Should().BeNull();
        unset.Fields.Tunnel.Should().BeNull();

        var cleared = Parse("--internal-dir", "default", "--no-reconnect-after", "Default", "--temp-dir", "DEFAULT", "--tunnel", "default");
        cleared!.Fields.InternalDir.Should().BeEmpty();
        cleared.Fields.NoReconnectAfter.Should().BeEmpty();
        cleared.Fields.TempDirectory.Should().BeEmpty();
        cleared.Fields.Tunnel.Should().BeEmpty();
    }

    [Fact]
    public void A_folder_from_an_installer_property_loses_its_stray_quote_and_trailing_separator()
    {
        // A folder property ending in a separator arrives as ...temp\" once msiexec quotes it. (Forward slashes
        // here: they are a separator on every host the suite runs on.)
        var parsed = Parse("--temp-dir", "C:/agent/temp/\"");

        parsed!.Fields.TempDirectory.Should().Be("C:/agent/temp");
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
        var settings = TestSettings.Valid();
        settings.Inbound.Tunnel = "host";

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>().Which.Message.Should().Contain(AgentRemotingOptions.TunnelFormat);
    }

    [Fact]
    public void The_priority_names_in_messages_come_from_the_enum()
    {
        AgentJobLimits.PriorityNames.Should().Be("Normal, BelowNormal or Idle");
        UpdateSecretOptions.UsageText.Should().Contain($"Limits:Priority - {AgentJobLimits.PriorityNames}");
    }

    [Fact]
    public void The_help_text_quotes_the_socket_timeout_default_the_service_uses()
    {
        UpdateSecretOptions.UsageText.Should().Contain(
            AgentRemotingProperties.DefaultSocketTimeoutMs.ToString(System.Globalization.CultureInfo.InvariantCulture)
            + ", 30 minutes");
    }

    [Fact]
    public void The_help_text_documents_every_option()
    {
        UpdateSecretOptions.UsageText.Should().Contain("--in, --internal-dir")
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
        WriteJson("""{"Version":2,"Folders":{"Internal":"keep"}}""");

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--merge", "--fail-if-workdir-missing", "true", "--no-reconnect-after", "PT10M",
             "--temp-dir", "temp", "--internal-dir", "", "--tunnel", "tunnel:"],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var settings = ReadSettings();
        settings.Remoting.FailIfWorkDirIsMissing.Should().BeTrue();
        settings.Remoting.NoReconnectAfter.Should().Be("PT10M");
        settings.Folders.Temp.Should().Be("temp");
        settings.Folders.Internal.Should().Be("keep", "an empty --internal-dir is unset, not cleared");
        settings.Inbound.Tunnel.Should().Be("tunnel:");
    }

    [Theory]
    [InlineData("""{"Version":2,"Inbound":{"Method":"WebSocket"}}""", new[] { "--tunnel", "tunnel:50000" })]
    [InlineData("""{"Version":2,"Inbound":{"Tunnel":"tunnel:50000"}}""", new[] { "--method", "WebSocket" })]
    public void A_merge_that_would_pair_a_tunnel_with_WebSocket_writes_nothing(string existing, string[] options)
    {
        WriteJson(existing);

        var code = UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--merge", .. options],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(1, "the service would refuse to start with this pair");
        File.ReadAllText(SecretWriter.ConfigPath(_tempDir)).Should().Be(existing);
    }

    [Theory]
    [InlineData("""{"Version":2,"Inbound":{"Method":"WebSocket","Tunnel":"tunnel:50000"}}""", new[] { "--tunnel", "default" })]
    [InlineData("""{"Version":2,"Inbound":{"Tunnel":"tunnel:50000"}}""", new[] { "--method", "Https" })]
    [InlineData("""{"Version":2,"Inbound":{"Method":"WebSocket"}}""", new[] { "--tunnel", "" })]
    public void A_merge_that_leaves_a_usable_pair_is_written(string existing, string[] options)
    {
        WriteJson(existing);

        UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--merge", .. options],
            _tempDir, TestVerifiers.AlwaysReachable()).Should().Be(0);
    }

    [Theory]
    [InlineData("""{"Version":2,"TrustStore":{"Type":"Windows-ROOT"}}""", new[] { "--ca-certificate", "ca.pem" })]
    [InlineData("""{"Version":2,"TrustStore":{"Type":"Windows-ROOT"}}""", new[] { "--ca-certificate", "ca.pem", "--trust-store", "" })]
    [InlineData("""{"Version":2,"CaCertificate":"ca.pem","TrustStore":{"Type":"Off"}}""", new[] { "--trust-store", "Windows-ROOT" })]
    [InlineData("""{"Version":2,"CaCertificate":"ca.pem"}""", new[] { "--trust-store", "Windows-ROOT-LOCALMACHINE" })]
    [InlineData("""{"Version":2,"CaCertificate":"ca.pem"}""", new[] { "--trust-store", "PKCS11" })]
    public void A_merge_that_would_pair_a_CA_certificate_with_a_system_trust_store_writes_nothing(string existing, string[] options)
    {
        WriteJson(existing);

        var code = UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--merge", .. options],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(1, "the service would refuse to start with this pair");
        File.ReadAllText(SecretWriter.ConfigPath(_tempDir)).Should().Be(existing);
    }

    [Theory]
    [InlineData("""{"Version":2}""", new[] { "--trust-store", "PKCS12" })] // a file type with no file
    [InlineData("""{"Version":2,"TrustStore":{"Type":"JKS","Path":"ca.jks"}}""", new[] { "--trust-store-path", "default" })]
    [InlineData("""{"Version":2,"TrustStore":{"Type":"Windows-ROOT"}}""", new[] { "--trust-store-path", "ca.p12" })]
    [InlineData("""{"Version":2,"TrustStore":{"Type":"JKS","Path":"ca.jks"}}""", new[] { "--trust-store", "Off" })]
    public void A_merge_leaving_a_trust_store_the_service_refuses_writes_nothing(string existing, string[] options)
    {
        WriteJson(existing);

        var code = UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--merge", .. options],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(1, "the service would refuse to start with this trust store");
        File.ReadAllText(SecretWriter.ConfigPath(_tempDir)).Should().Be(existing);
    }

    [Theory]
    [InlineData("""{"Version":2,"TrustStore":{"Type":"JKS","Path":"ca.jks"}}""", new[] { "--trust-store", "Off", "--trust-store-path", "default" })]
    [InlineData("""{"Version":2}""", new[] { "--trust-store", "PKCS12", "--trust-store-path", "ca.p12" })]
    public void A_merge_leaving_a_usable_trust_store_is_written(string existing, string[] options)
    {
        WriteJson(existing);

        UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--merge", .. options],
            _tempDir, TestVerifiers.AlwaysReachable()).Should().Be(0);
    }

    [Fact]
    public void A_first_write_judges_a_file_trust_store_without_its_file()
    {
        var code = UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--secret", "s", "--mode", "Unprotected",
                "--url", "https://jenkins:8443", "--trust-store", "JKS"],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(1, "the service would refuse to start without the file");
        File.Exists(SecretWriter.ConfigPath(_tempDir)).Should().BeFalse();
    }

    [Theory]
    [InlineData("""{"Version":2,"TrustStore":{"Type":"Windows-ROOT"}}""", new[] { "--ca-certificate", "ca.pem", "--trust-store", "Off" })]
    [InlineData("""{"Version":2,"TrustStore":{"Type":"Off"}}""", new[] { "--ca-certificate", "ca.pem" })]
    [InlineData("""{"Version":2}""", new[] { "--ca-certificate", "ca.pem" })] // unset reads as Off next to a CA
    [InlineData("""{"Version":2,"TrustStore":{"Type":"Windows-ROOT"}}""", new[] { "--ca-certificate", "ca.pem", "--trust-store", "JKS", "--trust-store-path", "ca.jks" })]
    [InlineData("""{"Version":2,"CaCertificate":"ca.pem","TrustStore":{"Type":"Windows-ROOT"}}""", new[] { "--ca-certificate", "default" })]
    public void A_merge_that_leaves_the_CA_certificate_usable_is_written(string existing, string[] options)
    {
        WriteJson(existing);

        var code = UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--merge", .. options],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
    }

    [Fact]
    public void A_first_write_judges_the_CA_certificate_against_an_explicit_Windows_trust_store()
    {
        var code = UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--secret", "s", "--mode", "Unprotected",
                "--url", "https://jenkins:8443", "--ca-certificate", "ca.pem", "--trust-store", "Windows-ROOT"],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(1, "the service would refuse to start with this pair");
        File.Exists(SecretWriter.ConfigPath(_tempDir)).Should().BeFalse();
    }

    [Fact]
    public void A_first_write_with_the_trust_store_off_keeps_the_CA_certificate()
    {
        UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--secret", "s", "--mode", "Unprotected",
                "--url", "https://jenkins:8443", "--ca-certificate", "ca.pem", "--trust-store", "Off"],
            _tempDir, TestVerifiers.AlwaysReachable()).Should().Be(0);
    }

    [Fact]
    public void A_first_write_with_a_CA_certificate_and_no_trust_store_type_leaves_the_type_unset()
    {
        // An unset TrustStore:Type reads as Off next to a CA certificate, so the pair is usable and nothing is added.
        UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--secret", "s", "--mode", "Unprotected",
                "--url", "https://jenkins:8443", "--ca-certificate", "ca.pem"],
            _tempDir, TestVerifiers.AlwaysReachable()).Should().Be(0);

        var settings = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        settings.TrustStore.Type.Should().BeNull();
        settings.TrustStore.For(settings.CaCertificate).IsOff.Should().BeTrue();
    }

    [Theory]
    [InlineData("3")]
    [InlineData("-1")]
    [InlineData("Realtime")]
    public void An_undefined_priority_class_is_rejected(string value) =>
        UpdateSecretOptions.ParsePriority(value).Should().BeNull();

    [Theory]
    [InlineData("Normal", AgentPriority.Normal)]
    [InlineData("belownormal", AgentPriority.BelowNormal)]
    [InlineData("Idle", AgentPriority.Idle)]
    public void A_named_priority_class_is_accepted(string value, AgentPriority expected) =>
        UpdateSecretOptions.ParsePriority(value).Should().Be(expected);

    // ─── Helpers ─────────────────────────────────────────────────────────────

    private static UpdateSecretOptions.ParseState? Parse(params string[] options) =>
        UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--silent", "--merge", .. options]);

    private void WriteJson(string json) => File.WriteAllText(SecretWriter.ConfigPath(_tempDir), json);

    private ServiceSettings ReadSettings() => TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));}
