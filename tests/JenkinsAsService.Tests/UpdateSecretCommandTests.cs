// Copyright (c) 2024 All rights reserved
using System.Text.Json;
using FluentAssertions;

namespace JenkinsAsService.Tests;

[Collection(ConsoleCollection.Name)]
public class UpdateSecretCommandTests : IDisposable
{
    private readonly TempDirectory _tempDir = new("JAS_CLI_Test_");

    public void Dispose() => _tempDir.Dispose();

    // Every write now verifies the URL first, including a TCP connect. These tests are about parsing and
    // writing, and their placeholder controller ("https://jenkins:8443") resolves nowhere, so they run with a
    // checker that always connects: no DNS, no network, the URL format rule still applied. Verification itself
    // is covered by UpdateSecretVerificationTests.
    private static int RunCommand(string[] args, string basePath) =>
        UpdateSecretCommand.Run(args, basePath, TestVerifiers.AlwaysReachable());

    // ─── Help ────────────────────────────────────────────────────────────────

    [Fact]
    public void Help_exits_zero()
    {
        RunCommand(["update-secret", "--help"], _tempDir).Should().Be(0);
    }

    // ─── Silent mode — required field validation ──────────────────────────────

    [Fact]
    public void Silent_missing_secret_returns_1()
    {
        var code = RunCommand(
            ["update-secret", "--silent", "--url", "https://jenkins:8443", "--mode", "Unprotected"],
            _tempDir);
        code.Should().Be(1);
    }

    [Fact]
    public void Silent_write_for_an_unresolvable_service_account_returns_1_without_writing()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // the config DACL, and so the account lookup, is Windows-only
        }

        var code = RunCommand(
            ["update-secret", "--silent", "--secret", "s3cr3t", "--url", "https://jenkins:8443", "--mode", "Unprotected",
             "--service-account", @"JasNoSuchDomain\JasNoSuchUser"],
            _tempDir);

        code.Should().Be(1);
        File.Exists(Path.Join(_tempDir, "appsettings.json")).Should().BeFalse();
    }

    [Fact]
    public void Silent_missing_url_returns_1()
    {
        var code = RunCommand(
            ["update-secret", "--silent", "--secret", "s3cr3t", "--mode", "Unprotected"],
            _tempDir);
        code.Should().Be(1);
    }

    [Fact]
    public void Silent_missing_mode_returns_1()
    {
        var code = RunCommand(
            ["update-secret", "--silent", "--secret", "s3cr3t", "--url", "https://jenkins:8443"],
            _tempDir);
        code.Should().Be(1);
    }

    [Fact]
    public void Silent_invalid_mode_returns_1()
    {
        // C4 fix: typo in --mode must fail rather than silently default to Dpapi
        var code = RunCommand(
            ["update-secret", "--silent", "--secret", "s3cr3t", "--url", "https://jenkins:8443", "--mode", "Dapi"],
            _tempDir);
        code.Should().Be(1);
    }

    // ─── ParseMode ────────────────────────────────────────────────────────────

    [Theory]
    [InlineData("Dpapi",               SecretMode.Dpapi)]
    [InlineData("dpapi",               SecretMode.Dpapi)]
    [InlineData("Unprotected",         SecretMode.Unprotected)]
    [InlineData("EnvironmentVariable", SecretMode.EnvironmentVariable)]
    [InlineData("CredentialManager",   SecretMode.CredentialManager)]
    public void ParseMode_recognises_all_valid_modes(string input, SecretMode expected)
    {
        UpdateSecretOptions.ParseMode(input).Should().Be(expected);
    }

    [Theory]
    [InlineData("Dapi")]
    [InlineData("plaintext")]
    [InlineData("DPAPI")] // exact-case variant already covered above; test a clearly wrong value
    public void ParseMode_returns_null_for_invalid_input(string input)
    {
        // Must return null, not silently default to Dpapi
        UpdateSecretOptions.ParseMode(input == "DPAPI" ? "NotAMode" : input).Should().BeNull();
    }

    [Theory]
    [InlineData("0")]                             // Unprotected by number: a plaintext secret nobody asked for
    [InlineData("3")]
    [InlineData("Dpapi,EnvironmentVariable")]     // OR'd to CredentialManager
    public void ParseMode_refuses_numbers_and_comma_lists(string input)
    {
        UpdateSecretOptions.ParseMode(input).Should().BeNull();
        InstalledConfig.ParseSecretMode(input).Should().BeNull();
    }

    [Theory]
    [InlineData("1")]
    [InlineData("Machine,User")]
    public void ParseDpapiScope_refuses_numbers_and_comma_lists(string input)
    {
        UpdateSecretOptions.ParseDpapiScope(input).Should().BeNull();
    }

    [Theory]
    [InlineData("-1", null)]
    [InlineData("-3", null)]
    [InlineData("0", 0)]
    [InlineData("5", 5)]
    public void ParseMaxRetries_refuses_a_negative_count(string input, int? expected)
    {
        UpdateSecretOptions.ParseMaxRetries(input).Should().Be(expected);
    }

    // ─── Silent mode — successful write ──────────────────────────────────────

    [Fact]
    public void Silent_unprotected_writes_config()
    {
        var code = RunCommand(
            ["update-secret", "--silent",
             "--secret", "my-secret",
             "--url", "https://jenkins:8443",
             "--mode", "Unprotected",
             "--agent-name", "build-agent-01"],
            _tempDir);

        code.Should().Be(0);

        var json = ReadConfig();
        var jenkins = json.RootElement.GetProperty("Jenkins");
        jenkins.GetProperty("Secret").GetProperty("Value").GetString().Should().Be("my-secret");
        jenkins.GetProperty("Connection").GetProperty("Url").GetString().Should().Be("https://jenkins:8443");
        jenkins.GetProperty("Connection").GetProperty("AgentName").GetString().Should().Be("build-agent-01");
        jenkins.GetProperty("Secret").GetProperty("Mode").GetString().Should().Be("Unprotected");
    }

    // ─── --secret-file ────────────────────────────────────────────────────────

    [Fact]
    public void SecretFile_reads_secret_and_deletes_file()
    {
        var secretFile = Path.Combine(_tempDir, "secret.tmp");
        File.WriteAllText(secretFile, "file-secret\n"); // trailing newline trimmed

        var code = RunCommand(
            ["update-secret", "--silent",
             "--secret-file", secretFile,
             "--url", "https://jenkins:8443",
             "--mode", "Unprotected"],
            _tempDir);

        code.Should().Be(0);
        File.Exists(secretFile).Should().BeFalse("file should be deleted after reading");

        var json = ReadConfig();
        json.RootElement.GetProperty("Jenkins").GetProperty("Secret").GetProperty("Value").GetString()
            .Should().Be("file-secret");
    }

    [Fact]
    public void SecretFile_missing_file_returns_1()
    {
        var code = RunCommand(
            ["update-secret", "--silent",
             "--secret-file", Path.Combine(_tempDir, "nonexistent.tmp"),
             "--url", "https://jenkins:8443",
             "--mode", "Unprotected"],
            _tempDir);

        code.Should().Be(1);
    }

    [Fact]
    public void Two_secret_sources_are_refused_and_the_secret_file_is_kept()
    {
        // --secret used to win silently, leaving the plaintext --secret-file on disk and the run reporting success.
        var secretFile = Path.Combine(_tempDir, "secret.tmp");
        File.WriteAllText(secretFile, "from-file");

        var stderr = CaptureStderr(() => RunCommand(
            ["update-secret", "--silent", "--secret", "from-arg", "--secret-file", secretFile,
             "--url", "https://jenkins:8443", "--mode", "Unprotected"],
            _tempDir).Should().Be(1));

        stderr.Should().Contain("mutually exclusive");
        File.Exists(secretFile).Should().BeTrue();
        File.Exists(Path.Combine(_tempDir, "appsettings.json")).Should().BeFalse();
    }

    [Fact]
    public void Impersonate_without_a_username_is_refused_and_the_secret_file_is_kept()
    {
        // The impersonation inputs used to be checked only after the secret file had been read and deleted.
        var secretFile = Path.Combine(_tempDir, "secret.tmp");
        File.WriteAllText(secretFile, "from-file");

        var stderr = CaptureStderr(() => RunCommand(
            ["update-secret", "--silent", "--svs", "--impersonate", "--secret-file", secretFile,
             "--url", "https://jenkins:8443", "--mode", "CredentialManager"],
            _tempDir).Should().Be(1));

        stderr.Should().Contain("--username is required");
        File.Exists(secretFile).Should().BeTrue();
        File.Exists(Path.Combine(_tempDir, "appsettings.json")).Should().BeFalse();
    }

    // ─── --secret-env ─────────────────────────────────────────────────────────

    [Fact]
    public void SecretEnv_reads_secret_from_env_var()
    {
        const string varName = "JAS_TEST_SECRET_TEMP";
        Environment.SetEnvironmentVariable(varName, "env-secret");
        try
        {
            var code = RunCommand(
                ["update-secret", "--silent",
                 "--secret-env", varName,
                 "--url", "https://jenkins:8443",
                 "--mode", "Unprotected"],
                _tempDir);

            code.Should().Be(0);
            var json = ReadConfig();
            json.RootElement.GetProperty("Jenkins").GetProperty("Secret").GetProperty("Value").GetString()
                .Should().Be("env-secret");
        }
        finally
        {
            Environment.SetEnvironmentVariable(varName, null);
        }
    }

    [Fact]
    public void SecretEnv_missing_env_var_returns_1()
    {
        const string varName = "JAS_TEST_SECRET_DEFINITELY_NOT_SET_XYZ";
        Environment.SetEnvironmentVariable(varName, null); // ensure not set

        var code = RunCommand(
            ["update-secret", "--silent",
             "--secret-env", varName,
             "--url", "https://jenkins:8443",
             "--mode", "Unprotected"],
            _tempDir);

        code.Should().Be(1);
    }

    // ─── Unknown option ───────────────────────────────────────────────────────

    [Fact]
    public void Unknown_option_returns_1()
    {
        var code = RunCommand(
            ["update-secret", "--not-a-real-option"],
            _tempDir);
        code.Should().Be(1);
    }

    // ─── Merge mode ───────────────────────────────────────────────────────────

    [Fact]
    public void Merge_applies_optional_fields_without_a_secret()
    {
        // Seed a config as WriteConfig would have.
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            "{\"Jenkins\":{\"Secret\":{\"Value\":\"pre-written\",\"Mode\":\"Dpapi\"}}}");

        var code = RunCommand(
            ["update-secret", "--silent", "--merge",
             "--method", "WebSocket",
             "--max-retries", "4",
             "--debug", "1",
             "--via-file", "0",
             "--custom-args", "-noCertificateCheck"],
            _tempDir);

        code.Should().Be(0);
        var j = ReadConfig().RootElement.GetProperty("Jenkins");
        j.GetProperty("Connection").GetProperty("Method").GetString().Should().Be("WebSocket");
        j.GetProperty("Recovery").GetProperty("MaxRetries").GetInt32().Should().Be(4);
        j.GetProperty("Logging").GetProperty("DebugMode").GetBoolean().Should().BeTrue();
        j.GetProperty("Secret").GetProperty("ViaFile").GetBoolean().Should().BeFalse();
        j.GetProperty("Agent").GetProperty("CustomArguments").GetString().Should().Be("-noCertificateCheck");
        j.GetProperty("Secret").GetProperty("Value").GetString().Should().Be("pre-written", "merge never touches the secret");
    }

    [Fact]
    public void Merge_with_empty_quoted_bool_treats_as_false()
    {
        // Mirrors an unchecked MSI checkbox: --debug "" arrives as an empty argument.
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), "{\"Jenkins\":{}}");

        var code = RunCommand(
            ["update-secret", "--silent", "--merge", "--debug", "", "--sanitize-env", "1"],
            _tempDir);

        code.Should().Be(0);
        var logging = ReadConfig().RootElement.GetProperty("Jenkins").GetProperty("Logging");
        logging.GetProperty("DebugMode").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public void Merge_writes_the_service_lifecycle_settings_in_their_stored_form()
    {
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), "{\"Jenkins\":{}}");

        var code = RunCommand(
            ["update-secret", "--silent", "--merge",
             "--stop-timeout", "45", "--delayed-auto-start", "1", "--dependencies", " Tcpip , Dnscache;tcpip "],
            _tempDir);

        code.Should().Be(0);
        var service = ReadConfig().RootElement.GetProperty("Jenkins").GetProperty("Service");
        service.GetProperty("StopTimeoutSeconds").GetInt32().Should().Be(45);
        service.GetProperty("DelayedAutoStart").GetBoolean().Should().BeTrue();
        service.GetProperty("Dependencies").GetString().Should().Be("Tcpip;Dnscache", "trimmed, ;-joined, deduplicated");
    }

    [Fact]
    public void Dependencies_none_clears_the_list_and_an_empty_value_leaves_it()
    {
        // Empty is "unset" (an untouched installer field), so clearing needs a word of its own.
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            "{\"Jenkins\":{\"Service\":{\"Dependencies\":\"Tcpip\"}}}");

        RunCommand(["update-secret", "--silent", "--merge", "--dependencies", ""], _tempDir).Should().Be(0);
        ReadConfig().RootElement.GetProperty("Jenkins").GetProperty("Service").GetProperty("Dependencies")
            .GetString().Should().Be("Tcpip");

        RunCommand(["update-secret", "--silent", "--merge", "--dependencies", "NONE"], _tempDir).Should().Be(0);
        ReadConfig().RootElement.GetProperty("Jenkins").GetProperty("Service").GetProperty("Dependencies")
            .GetString().Should().BeEmpty();
    }

    [Theory]
    [InlineData("0", 0)]
    [InlineData("600", 600)]
    public void Stop_timeout_accepts_its_bounds(string value, int expected)
    {
        UpdateSecretOptions.ParseStopTimeout(value).Should().Be(expected);
    }

    [Theory]
    [InlineData("-1")]
    [InlineData("601")]
    [InlineData("10s")]
    public void Stop_timeout_refuses_values_outside_its_range(string value)
    {
        UpdateSecretOptions.ParseStopTimeout(value).Should().BeNull();
    }

    [Theory]
    [InlineData("Auto", ConnectionMethod.Auto)]
    [InlineData("websocket", ConnectionMethod.WebSocket)]
    [InlineData("Https", ConnectionMethod.Https)]
    public void ParseMethod_recognises_valid_methods(string input, ConnectionMethod expected)
    {
        UpdateSecretOptions.ParseMethod(input).Should().Be(expected);
    }

    [Fact]
    public void ParseMethod_returns_null_for_invalid()
    {
        UpdateSecretOptions.ParseMethod("Carrier-Pigeon").Should().BeNull();
    }

    [Theory]
    [InlineData("1", true)]
    [InlineData("true", true)]
    [InlineData("YES", true)]
    [InlineData("0", false)]
    [InlineData("false", false)]
    [InlineData("", false)]
    public void ParseBool_maps_known_values(string input, bool expected)
    {
        UpdateSecretOptions.ParseBool(input).Should().Be(expected);
    }

    [Fact]
    public void ParseInt_parses_and_rejects()
    {
        UpdateSecretOptions.ParseInt("7").Should().Be(7);
        UpdateSecretOptions.ParseInt("nope").Should().BeNull();
        UpdateSecretOptions.ParseInt("").Should().BeNull();
    }

    // ─── SanitizePathArgument ────────────────────────────────────────────────
    // Guards the DATAFOLDER command-line escaping bug: a directory property resolves as "D:\Jenkins\", and
    // the quoted "\"" on the CA command line is parsed as an escaped quote, so the exe receives 'D:\Jenkins"'.

    [Theory]
    [InlineData("D:\\Jenkins\"", "D:\\Jenkins")]  // mangled: stray trailing quote from \"-escaping
    [InlineData("D:\\Jenkins\\", "D:\\Jenkins")]  // clean trailing separator normalised away
    [InlineData("D:\\Jenkins", "D:\\Jenkins")]    // already clean
    [InlineData("  D:\\My Data\"  ", "D:\\My Data")] // spaces in path + surrounding whitespace
    [InlineData("D:\\", "D:\\")]                    // drive root preserved
    public void SanitizePathArgument_recovers_mangled_paths(string input, string expected)
    {
        UpdateSecretOptions.SanitizePathArgument(input).Should().Be(expected);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("\"")]
    public void SanitizePathArgument_returns_null_for_empty(string? input)
    {
        UpdateSecretOptions.SanitizePathArgument(input).Should().BeNull();
    }

    [Fact]
    public void SetDataDir_with_escaped_trailing_quote_writes_clean_path()
    {
        // Reproduces the installer bug: the mangled 'D:\Jenkins"' must be stored as 'D:\Jenkins',
        // not 'D:\Jenkins"' (which serialised as "D:\\Jenkins""). A full path on this platform, as one is required.
        var dir = OperatingSystem.IsWindows() ? "D:\\Jenkins" : "/srv/Jenkins";
        var code = RunCommand(
            ["update-secret", "--silent", "--set-data-dir", dir + "\""],
            _tempDir);

        code.Should().Be(0);
        ReadConfig().RootElement.GetProperty("Jenkins").GetProperty("Agent")
            .GetProperty("DataDirectory").GetString().Should().Be(dir);
    }

    [Theory]
    [InlineData("Jenkins")]
    [InlineData("..\\Jenkins")]
    [InlineData("C:Jenkins")]
    public void SetDataDir_refuses_a_relative_path_and_writes_nothing(string dir)
    {
        var configPath = Path.Combine(_tempDir, "appsettings.json");
        File.WriteAllText(configPath, "{}");
        var code = 0;

        var stderr = CaptureStderr(() => code = RunCommand(["update-secret", "--silent", "--set-data-dir", dir], _tempDir));

        code.Should().Be(1);
        stderr.Should().Contain(ConfigKeys.Agent.DataDirectoryPath).And.Contain("full path");
        File.ReadAllText(configPath).Should().Be("{}");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SetDataDir_with_merge_is_refused_rather_than_dropping_one_of_them(bool upgrade)
    {
        var configPath = Path.Combine(_tempDir, "appsettings.json");
        File.WriteAllText(configPath, "{}");
        string[] args = ["update-secret", "--silent", "--merge", "--agent-name", "a", "--set-data-dir", @"D:\JenkinsData"];
        var code = 0;

        var stderr = CaptureStderr(() => code = RunCommand(upgrade ? [.. args, "--upgrade"] : args, _tempDir));

        code.Should().Be(1);
        stderr.Should().Contain("--set-data-dir cannot be combined with --merge");
        File.ReadAllText(configPath).Should().Be("{}");
    }

    [Theory]
    [InlineData("-workDir \"D:\\agent work\\\"", "never closed")]
    [InlineData("-internalDir a/b", "-internalDir")]
    public void A_merged_custom_args_the_service_would_refuse_is_not_written(string customArgs, string expected)
    {
        var configPath = Path.Combine(_tempDir, "appsettings.json");
        File.WriteAllText(configPath, "{}");
        var code = 0;

        var stderr = CaptureStderr(() => code = RunCommand(
            ["update-secret", "--silent", "--merge", "--custom-args", customArgs], _tempDir));

        code.Should().Be(1);
        stderr.Should().Contain(expected).And.Contain("Nothing was written");
        File.ReadAllText(configPath).Should().Be("{}");
    }

    // ─── Upgrade mode ─────────────────────────────────────────────────────────

    [Fact]
    public void Upgrade_with_existing_secret_reconciles_and_preserves()
    {
        // Config predating a new key, has extra/unknown keys, and carries a secret.
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            "{\"Jenkins\":{\"Secret\":{\"Value\":\"live-secret\",\"Mode\":\"Tpm\",\"LegacyFlag\":true}}}");

        var code = RunCommand(
            ["update-secret", "--silent", "--upgrade",
             "--secret", "", "--url", "", "--mode", "Dpapi"],
            _tempDir);

        code.Should().Be(0);
        var j = ReadConfig().RootElement.GetProperty("Jenkins");
        j.GetProperty("Secret").GetProperty("Value").GetString().Should().Be("live-secret", "the secret is preserved");
        j.GetProperty("Secret").TryGetProperty("LegacyFlag", out _).Should().BeFalse("unknown keys are pruned");
        j.GetProperty("Recovery").GetProperty("MaxRetries").GetInt32().Should().Be(0, "missing keys are added");
    }

    [Fact]
    public void Upgrade_without_secret_writes_from_args()
    {
        // No secret on disk → repair-write from supplied args.
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            "{\"Jenkins\":{\"Connection\":{\"Url\":\"https://old:8443\"}}}");

        var code = RunCommand(
            ["update-secret", "--silent", "--upgrade",
             "--secret", "repaired", "--url", "https://new:8443", "--mode", "Unprotected"],
            _tempDir);

        code.Should().Be(0);
        var j = ReadConfig().RootElement.GetProperty("Jenkins");
        j.GetProperty("Secret").GetProperty("Value").GetString().Should().Be("repaired");
        j.GetProperty("Connection").GetProperty("Url").GetString().Should().Be("https://new:8443");
    }

    [Fact]
    public void Upgrade_that_rebuilds_a_missing_config_writes_the_installers_data_folder()
    {
        // The installer's record and grant-data-access keep DATAFOLDER; a rebuilt config must not fall back to the default.
        var dataDir = Path.Combine(Path.GetTempPath(), "jas-upgrade-data-" + Guid.NewGuid().ToString("N"));

        var code = RunCommand(
            ["update-secret", "--silent", "--upgrade", "--secret", "repaired", "--url", "https://new:8443",
             "--mode", "Unprotected", "--set-data-dir", dataDir],
            _tempDir);

        code.Should().Be(0);
        var j = ReadConfig().RootElement.GetProperty("Jenkins");
        j.GetProperty("Secret").GetProperty("Value").GetString().Should().Be("repaired");
        j.GetProperty("Agent").GetProperty("DataDirectory").GetString().Should().Be(dataDir);
    }

    [Fact]
    public void Upgrade_keeps_the_data_folder_of_an_existing_config()
    {
        // MoveDataDir, not the upgrade, moves a recorded folder; an existing config's own value stays.
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            "{\"Jenkins\":{\"Connection\":{\"Url\":\"https://old:8443\"},\"Agent\":{\"DataDirectory\":\"kept\"}}}");
        var dataDir = Path.Combine(Path.GetTempPath(), "jas-upgrade-data-" + Guid.NewGuid().ToString("N"));

        var code = RunCommand(
            ["update-secret", "--silent", "--upgrade", "--secret", "repaired", "--url", "https://new:8443",
             "--mode", "Unprotected", "--set-data-dir", dataDir],
            _tempDir);

        code.Should().Be(0);
        ReadConfig().RootElement.GetProperty("Jenkins").GetProperty("Agent").GetProperty("DataDirectory").GetString()
            .Should().Be("kept");
    }

    [Fact]
    public void Upgrade_without_secret_and_no_args_fails()
    {
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            "{\"Jenkins\":{\"Connection\":{\"Url\":\"https://old:8443\"}}}");

        var code = RunCommand(
            ["update-secret", "--silent", "--upgrade", "--secret", "", "--url", "", "--mode", "Dpapi"],
            _tempDir);

        code.Should().Be(1, "no existing secret and none supplied must fail, as a fresh silent install does");
    }

    [Fact]
    public void Upgrade_against_corrupt_config_leaves_file_untouched()
    {
        // Corrupt JSON that would-be hold a secret: must never be repair-written over with defaults —
        // it may be unparseable but still carry a secret we simply cannot read.
        const string corrupt = "{ broken";
        var configPath = Path.Combine(_tempDir, "appsettings.json");
        File.WriteAllText(configPath, corrupt);

        var code = RunCommand(
            ["update-secret", "--silent", "--upgrade", "--secret", "repaired", "--url", "https://new:8443", "--mode", "Unprotected"],
            _tempDir);

        code.Should().Be(0, "an unreadable config must never fail or roll back the upgrade");
        File.ReadAllText(configPath).Should().Be(corrupt, "the corrupt file must not be overwritten with defaults");
    }

    [Theory]
    [InlineData("""{"Jenkins":{"Secret":{"Value":"SENTINEL-a","Mode":"Unprotected"},"Secret":{"Value":"SENTINEL-b","Mode":"Unprotected"}}}""")]
    [InlineData("""{"Jenkins":{"Connection":{"Url":"https://old:8443"},"Connection":{"Url":"https://old:8443"}}}""")]
    public void Upgrade_against_a_config_with_a_repeated_key_leaves_it_untouched_and_succeeds(string config)
    {
        // The service reads such a file (its configuration provider keeps the last value). The upgrade used to crash
        // in the reconcile (an ArgumentException past its handler) or fail the repair-write, rolling back the MSI.
        var configPath = Path.Combine(_tempDir, "appsettings.json");
        File.WriteAllText(configPath, config);

        var stderr = CaptureStderr(() => RunCommand(
            ["update-secret", "--silent", "--upgrade", "--secret", "repaired", "--url", "https://new:8443", "--mode", "Unprotected",
             "--svs"], _tempDir).Should().Be(0, "an unreadable config must never fail or roll back the upgrade"));

        File.ReadAllText(configPath).Should().Be(config);
        stderr.Should().NotContain("SENTINEL");
    }

    // A config the service cannot read either: one secret-bearing file that is no longer valid JSON. Every write
    // used to replace it whole (full write) or start a new file around the one value (merge, set-data-dir),
    // dropping the stored secret and every setting.
    private const string CorruptConfig = "{\"Jenkins\":{\"Secret\":{\"Value\":\"SENTINEL-stored\",\"Mode\":\"Unprotected\"}";

    public static TheoryData<string[]> WritesOverAConfig => new()
    {
        { ["update-secret", "--silent", "--secret", "s", "--url", "https://jenkins:8443", "--mode", "Unprotected"] },
        { ["update-secret", "--silent", "--merge", "--debug", "true"] },
        { ["update-secret", "--silent", "--set-data-dir", Path.Combine(Path.GetTempPath(), "JasData")] },
    };

    [Theory]
    [MemberData(nameof(WritesOverAConfig))]
    public void A_write_refuses_a_config_file_that_is_not_valid_json(string[] args)
    {
        var configPath = Path.Combine(_tempDir, "appsettings.json");
        File.WriteAllText(configPath, CorruptConfig);

        var stderr = CaptureStderr(() => RunCommand(args, _tempDir).Should().Be(1));

        stderr.Should().Contain(configPath).And.Contain("could not be parsed").And.NotContain("SENTINEL-stored");
        File.ReadAllText(configPath).Should().Be(CorruptConfig, "nothing was written");
    }

    [Fact]
    public void A_refused_config_file_does_not_consume_the_secret_file()
    {
        var configPath = Path.Combine(_tempDir, "appsettings.json");
        File.WriteAllText(configPath, CorruptConfig);
        var secretFile = Path.Combine(_tempDir, "secret.txt");
        File.WriteAllText(secretFile, "from-file");

        CaptureStderr(() => RunCommand(
            ["update-secret", "--silent", "--secret-file", secretFile, "--url", "https://jenkins:8443", "--mode", "Unprotected"],
            _tempDir).Should().Be(1));

        File.Exists(secretFile).Should().BeTrue("the run failed before the secret was resolved");
        File.ReadAllText(configPath).Should().Be(CorruptConfig);
    }

    [Fact]
    public void A_merge_into_a_config_with_comments_and_trailing_commas_keeps_the_secret()
    {
        // The service's configuration provider reads this file; the merge used to parse it strictly, fail, and
        // write a new file holding only the merged value.
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), """
            {
              // written by hand
              "Jenkins": {
                "Connection": { "Url": "https://jenkins:8443", },
                "Secret": { "Value": "keep-me", "Mode": "Unprotected" },
              },
            }
            """);

        RunCommand(["update-secret", "--silent", "--merge", "--debug", "true"], _tempDir).Should().Be(0);

        var jenkins = ReadConfig().RootElement.GetProperty("Jenkins");
        jenkins.GetProperty("Secret").GetProperty("Value").GetString().Should().Be("keep-me");
        jenkins.GetProperty("Connection").GetProperty("Url").GetString().Should().Be("https://jenkins:8443");
        jenkins.GetProperty("Logging").GetProperty("DebugMode").GetBoolean().Should().BeTrue();
    }

    // A SHA-1 thumbprint, as the Windows certificate dialog shows: it never matched the SHA-256 pin, so every
    // agent.jar download failed as if the controller were down.
    private const string Sha1Thumbprint = "0123456789ABCDEF0123456789ABCDEF01234567";

    [Fact]
    public void A_thumbprint_that_is_not_sha256_is_refused_by_name_and_nothing_is_written()
    {
        var stderr = CaptureStderr(() => RunCommand(
            ["update-secret", "--silent", "--secret", "s", "--url", "https://jenkins:8443", "--mode", "Unprotected",
             "--thumbprint", Sha1Thumbprint], _tempDir).Should().Be(1));

        stderr.Should().Contain("--thumbprint").And.Contain("SHA-256").And.NotContain(Sha1Thumbprint);
        File.Exists(Path.Combine(_tempDir, "appsettings.json")).Should().BeFalse("nothing was written");
    }

    [Theory]
    [InlineData("")]
    [InlineData("AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89")]
    public void An_empty_or_sha256_thumbprint_is_written_as_given(string thumbprint)
    {
        RunCommand(
            ["update-secret", "--silent", "--secret", "s", "--url", "https://jenkins:8443", "--mode", "Unprotected",
             "--thumbprint", thumbprint], _tempDir).Should().Be(0);

        ReadConfig().RootElement.GetProperty("Jenkins").GetProperty("Connection")
            .GetProperty("ControllerCertThumbprint").GetString().Should().Be(thumbprint);
    }

    [Fact]
    public void The_url_prompt_shows_a_stored_url_without_its_credentials()
    {
        // A config from before credentials in the URL were refused can still hold them; the prompt printed them.
        var output = new StringWriter();
        var originalIn = Console.In;
        var originalOut = Console.Out;
        Console.SetIn(new StringReader("\n"));
        Console.SetOut(output);
        string? server;
        try
        {
            server = InteractiveConfigPrompts.PromptServer(null, "https://ops:SENTINEL-pw@jenkins:8443/");
        }
        finally
        {
            Console.SetIn(originalIn);
            Console.SetOut(originalOut);
        }

        output.ToString().Should().Contain("jenkins:8443").And.NotContain("SENTINEL-pw").And.NotContain("ops:");
        server.Should().Be("https://ops:SENTINEL-pw@jenkins:8443/", "Enter keeps the stored value; verification refuses it");
    }

    // ─── Helpers ──────────────────────────────────────────────────────────────

    private JsonDocument ReadConfig()
    {
        var path = Path.Combine(_tempDir, "appsettings.json");
        path.Should().Match(p => File.Exists(p), "appsettings.json should have been written");
        return JsonDocument.Parse(File.ReadAllText(path));
    }

    [Theory]
    [InlineData("All")]
    [InlineData("BlockLowLabelDlls, PreferSystem32Dlls")]
    [InlineData("BlockRemoteDlls, PreferSystem32Dlls")]
    [InlineData("Off")]
    public void ParseExternalDllExeProtection_accepts_the_named_form(string value)
    {
        var parsed = UpdateSecretOptions.ParseExternalDllExeProtection(value);

        parsed.Should().NotBeNull();
        parsed!.Value.ToString().Should().Be(value);
    }

    [Theory]
    [InlineData("true")]
    [InlineData("Full")]
    [InlineData("111")]
    [InlineData("011")]
    [InlineData("7")]
    [InlineData("BlockRemoteDlls,")]
    [InlineData("None")]
    public void ParseExternalDllExeProtection_rejects_anything_but_the_named_form(string value) =>
        CaptureStderr(() => UpdateSecretOptions.ParseExternalDllExeProtection(value).Should().BeNull())
            .Should().Contain("--external-dll-exe-protection").And.Contain("BlockRemoteDlls").And.NotContain($"'{value}'");

    // An unset installer property reaches the custom action as "" - every [PROPERTY] expansion is quoted
    // for exactly that reason - so empty must mean "leave it alone" and must NOT write a parse error into
    // the MSI log of an install that did nothing wrong. Asserted for EVERY enum option, not just the newest:
    // they share one body now, and this is the property that made sharing it worthwhile.
    public static TheoryData<string, Func<string?, object?>> UnsetEnumOptions => new()
    {
        { "mode", v => UpdateSecretOptions.ParseMode(v) },
        { "dpapi-scope", v => UpdateSecretOptions.ParseDpapiScope(v) },
        { "method", v => UpdateSecretOptions.ParseMethod(v) },
        { "external-dll-exe-protection", v => UpdateSecretOptions.ParseExternalDllExeProtection(v) }
    };

    // Console.Error is process-wide, so every capture must restore it even when the assertion inside
    // throws - otherwise one failing test silently swallows the stderr of every test that runs after it.
    // Written once rather than as a set/try/finally at each site.
    private static string CaptureStderr(Action action)
    {
        var stderr = new StringWriter();
        var original = Console.Error;
        Console.SetError(stderr);
        try
        {
            action();
        }
        finally
        {
            Console.SetError(original);
        }

        return stderr.ToString();
    }

    [Theory]
    [MemberData(nameof(UnsetEnumOptions))]
    public void An_unset_enum_option_is_no_change_and_is_silent(string option, Func<string?, object?> parse)
    {
        foreach (var unset in new[] { null, "", "   " })
        {
            var stderr = CaptureStderr(() => parse(unset).Should().BeNull($"--{option} '{unset}' means unset"));

            stderr.Should().BeEmpty($"--{option} '{unset}' is not an error");
        }
    }

    [Theory]
    [MemberData(nameof(UnsetEnumOptions))]
    public void A_misspelled_enum_option_still_reports_the_valid_values(string option, Func<string?, object?> parse)
    {
        var stderr = CaptureStderr(() => parse("Carrier-Pigeon").Should().BeNull());

        // The silent-empty rule must not have made real typos silent too.
        stderr.Should().Contain(option).And.Contain("Valid:");
    }

    // ─── A supplied-but-unusable value is fatal ───────────────────────────────
    //
    // These parse paths run as MSI deferred custom actions whose Return is the default "check", so the
    // exit code decides whether a typo fails the install or is silently ignored. It used to be ignored:
    // `--max-retries fifty` installed a service with the default retry count and reported success. The
    // pair of theories below pins BOTH halves of the rule, because fixing one half alone is what would
    // break the installer - make empty fatal and every silent install dies on its first unset option.

    public static TheoryData<string, string> RejectedValues => new()
    {
        { "--mode", "Dapi" },
        { "--dpapi-scope", "Machyne" },
        { "--method", "Carrier-Pigeon" },
        { "--external-dll-exe-protection", "AllowNetworkImage" },
        { "--via-file", "maybe" },
        { "--sanitize-env", "sometimes" },
        { "--debug", "loud" },
        { "--compact-log", "ish" },
        { "--retained-logs", "several" },
        { "--retained-logs", "0" },
        { "--max-retries", "fifty" },
        { "--stop-timeout", "601" },
        { "--delayed-auto-start", "later" },
        { "--dependencies", "not/a/service" }
    };

    [Theory]
    [MemberData(nameof(RejectedValues))]
    public void A_supplied_value_that_cannot_be_used_fails_the_command(string option, string value)
    {
        var code = RunCommand(
            ["update-secret", "--silent", "--merge", option, value], _tempDir);

        code.Should().Be(1, $"{option} {value} is not usable");
        File.Exists(Path.Combine(_tempDir, "appsettings.json"))
            .Should().BeFalse("a rejected command must not half-write a config");
    }

    [Theory]
    [MemberData(nameof(RejectedValues))]
    public void An_empty_value_for_the_same_option_is_accepted_and_changes_nothing(string option, string _)
    {
        // The counterpart to the theory above: an untouched installer property arrives as "", and every
        // one of these options must tolerate that. Run them all in one command, exactly as WriteAdvanced
        // does, so the merge path is exercised the way the MSI actually calls it.
        var code = RunCommand(
            ["update-secret", "--silent", "--merge", option, ""], _tempDir);

        code.Should().Be(0, $"{option} \"\" means unset, not invalid");
    }

    [Fact]
    public void An_option_with_no_value_at_all_fails_the_command()
    {
        // --method consumes the next token; at the end of the argument list there is none. This reported
        // the problem and then exited 0 anyway.
        var code = RunCommand(["update-secret", "--silent", "--merge", "--method"], _tempDir);

        code.Should().Be(1);
    }

    [Fact]
    public void Every_bad_option_is_reported_before_the_command_gives_up()
    {
        var stderr = CaptureStderr(() => RunCommand(
            ["update-secret", "--silent", "--merge", "--method", "Pigeon", "--max-retries", "lots"],
            _tempDir).Should().Be(1));

        // Parsing deliberately continues past the first rejection: an operator fixing a scripted install
        // one message per run is the reason this is worth asserting. Each is reported by option name; the
        // rejected values themselves are never echoed.
        stderr.Should().Contain("--method");
        stderr.Should().Contain("--max-retries");
        stderr.Should().NotContain("Pigeon").And.NotContain("lots");
    }

    // ─── Invalid input is named, never echoed ─────────────────────────────────
    //
    // Requirement: an error or warning about an invalid value says which option failed and why, and never
    // prints the value. Asserted with a sentinel on every path that rejects a user-supplied value, across
    // stdout AND stderr, because a value that is only ever printed to the "other" stream still leaks.

    private const string Sentinel = "SENTINEL-9f3a7c";

    public static TheoryData<string[]> SentinelFailures => new()
    {
        // Rejected parser values (the shared ParseOrFail / ParseEnumOption / ParseExternalDllExeProtection messages).
        new[] { "--silent", "--merge", "--mode", Sentinel },
        new[] { "--silent", "--merge", "--dpapi-scope", Sentinel },
        new[] { "--silent", "--merge", "--method", Sentinel },
        new[] { "--silent", "--merge", "--external-dll-exe-protection", Sentinel },
        new[] { "--silent", "--merge", "--via-file", Sentinel },
        new[] { "--silent", "--merge", "--max-retries", Sentinel },
        new[] { "--silent", "--merge", "--max-heap", Sentinel },
        new[] { "--silent", "--merge", "--exit-on-oom", Sentinel },
        new[] { "--silent", "--merge", "--heap-dump-on-oom", Sentinel },
        new[] { "--silent", "--merge", "--encoding", Sentinel + " " + Sentinel }, // the bare sentinel is a valid charset name
        new[] { "--silent", "--merge", "--stop-timeout", Sentinel },
        // A bare sentinel is a valid service name; the slash makes it a rejected one.
        new[] { "--silent", "--merge", "--dependencies", "x/" + Sentinel },
        // An unrecognised argument may be a misplaced value - a secret given without its option.
        new[] { "--silent", Sentinel },
        // Secret-source pointers: neither the variable name nor the file path is echoed.
        new[] { "--silent", "--secret-env", Sentinel, "--url", "https://jenkins:8443", "--mode", "Unprotected" },
        new[] { "--silent", "--secret-file", Path.Combine(Path.GetTempPath(), Sentinel + ".tmp"),
                "--url", "https://jenkins:8443", "--mode", "Unprotected" },
    };

    [Theory]
    [MemberData(nameof(SentinelFailures))]
    public void A_rejected_value_is_never_echoed(string[] options)
    {
        Environment.SetEnvironmentVariable(Sentinel, null);

        var (code, stdout, stderr) = CaptureBoth(() =>
            RunCommand([UpdateSecretCommand.Name, .. options], _tempDir));

        code.Should().Be(1);
        stderr.Should().NotBeEmpty("the failure must still be reported");
        stderr.Should().NotContain(Sentinel);
        stdout.Should().NotContain(Sentinel);
    }

    [Fact]
    public void The_secret_env_message_names_the_option_and_the_reason()
    {
        Environment.SetEnvironmentVariable(Sentinel, null);

        var (_, _, stderr) = CaptureBoth(() => RunCommand(
            [UpdateSecretCommand.Name, "--silent", "--secret-env", Sentinel,
             "--url", "https://jenkins:8443", "--mode", "Unprotected"], _tempDir));

        stderr.Should().Contain("--secret-env").And.Contain("not set or empty");
    }

    [Fact]
    public void Other_commands_do_not_echo_a_rejected_argument()
    {
        ConfigureRecoveryCommand.ParseArguments([ConfigureRecoveryCommand.Name, Sentinel]).Error
            .Should().NotBeNull().And.NotContain(Sentinel);
        GrantDataAccessCommand.ParseArguments([GrantDataAccessCommand.Name, "--account", "svc", Sentinel]).Error
            .Should().NotBeNull().And.NotContain(Sentinel);
    }

    // ─── An earlier build's format is a hard failure on the command line ──────

    [Theory]
    [InlineData("Full")]
    [InlineData("AllowNetworkImages")]
    [InlineData("011")]
    public void A_legacy_level_name_on_the_command_line_is_rejected(string value)
    {
        // Migrated when READ from a stored config; a new command line (or msiexec JENKINS_EDEP) must
        // state the names. Rejection fails the custom action instead of installing a guess.
        var code = RunCommand(
            ["update-secret", "--silent", "--merge", "--external-dll-exe-protection", value], _tempDir);

        code.Should().Be(1);
        File.Exists(Path.Combine(_tempDir, "appsettings.json")).Should().BeFalse();
    }

    // ─── --external-dll-exe-protection (and the other optional fields) on a full write ─────────

    [Fact]
    public void Silent_full_write_applies_mitigations()
    {
        // Used to be parsed and then silently dropped outside --merge.
        var code = RunCommand(
            ["update-secret", "--silent", "--secret", "s", "--url", "https://jenkins:8443",
             "--mode", "Unprotected", "--external-dll-exe-protection", "blocklowlabeldlls,PreferSystem32Dlls"],
            _tempDir);

        code.Should().Be(0);
        ReadConfig().RootElement.GetProperty("Jenkins").GetProperty("Hardening")
            .GetProperty("ExternalDllExeProtection").GetString().Should().Be("BlockLowLabelDlls, PreferSystem32Dlls");
    }

    [Fact]
    public void Silent_full_write_applies_the_other_optional_fields_too()
    {
        var code = RunCommand(
            ["update-secret", "--silent", "--secret", "s", "--url", "https://jenkins:8443",
             "--mode", "Unprotected", "--method", "WebSocket", "--max-retries", "4", "--debug", "1"],
            _tempDir);

        code.Should().Be(0);
        var j = ReadConfig().RootElement.GetProperty("Jenkins");
        j.GetProperty("Connection").GetProperty("Method").GetString().Should().Be("WebSocket");
        j.GetProperty("Recovery").GetProperty("MaxRetries").GetInt32().Should().Be(4);
        j.GetProperty("Logging").GetProperty("DebugMode").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public void Silent_full_write_without_mitigations_keeps_the_existing_value()
    {
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            "{\"Jenkins\":{\"Hardening\":{\"ExternalDllExeProtection\":\"BlockRemoteDlls, PreferSystem32Dlls\"}}}");

        var code = RunCommand(
            ["update-secret", "--silent", "--secret", "s", "--url", "https://jenkins:8443", "--mode", "Unprotected"],
            _tempDir);

        code.Should().Be(0);
        ReadConfig().RootElement.GetProperty("Jenkins").GetProperty("Hardening")
            .GetProperty("ExternalDllExeProtection").GetString().Should().Be("BlockRemoteDlls, PreferSystem32Dlls");
    }

    [Fact]
    public void Silent_full_write_refuses_an_unreadable_stored_mitigation_value()
    {
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            "{\"Jenkins\":{\"Hardening\":{\"ExternalDllExeProtection\":\"SENTINEL-mit\"}}}");

        var stderr = CaptureStderr(() => RunCommand(
            ["update-secret", "--silent", "--secret", "s", "--url", "https://jenkins:8443", "--mode", "Unprotected"],
            _tempDir).Should().Be(1));

        stderr.Should().Contain("Hardening:ExternalDllExeProtection").And.NotContain("SENTINEL-mit");
        File.ReadAllText(Path.Combine(_tempDir, "appsettings.json")).Should().Contain("SENTINEL-mit", "nothing was written");
    }

    [Fact]
    public void A_value_that_reads_dash_dash_h_is_not_a_help_request()
    {
        // --custom-args consumes "--h": it is the value, not a request for usage. Before, WantsHelp scanned
        // every argument, so this printed usage and exited 0 without updating anything.
        UpdateSecretOptions.ParseArgs(["update-secret", "--merge", "--custom-args", "--h"])!
            .Fields.CustomArguments.Should().Be("--h");

        var (_, stdout, _) = CaptureBoth(() => RunCommand(
            ["update-secret", "--silent", "--merge", "--custom-args", "--h"], _tempDir));

        stdout.Should().NotContain(UpdateSecretOptions.UsageText);
    }

    [Theory]
    [InlineData("--url", "--help")]
    [InlineData("--url", "-h")]
    [InlineData("--mode", "--h")]
    public void A_help_token_as_the_value_of_a_non_free_form_option_is_still_help(string option, string token)
    {
        // A URL or a mode is never "--help": writing it as the value and reporting success was the regression.
        // Silent, it also fails: nothing was written, and an installer custom action must not read that as success.
        var (code, stdout, _) = CaptureBoth(() => RunCommand(
            ["update-secret", "--silent", option, token], _tempDir));

        code.Should().Be(1);
        stdout.Should().Contain(UpdateSecretOptions.UsageText);
        File.Exists(Path.Combine(_tempDir, "appsettings.json")).Should().BeFalse();
    }

    [Fact]
    public void A_help_token_as_a_secret_is_a_value_not_help()
    {
        UpdateSecretOptions.ParseArgs(["update-secret", "--secret", "--h"])!.SecretArg.Should().Be("--h");

        var (_, stdout, _) = CaptureBoth(() => RunCommand(
            ["update-secret", "--silent", "--merge", "--secret", "--h"], _tempDir));

        stdout.Should().NotContain(UpdateSecretOptions.UsageText);
    }

    [Fact]
    public void An_alias_option_consumes_its_value_for_help_detection_too()
    {
        // --cu is the alias of --custom-args, resolved the same way the parser resolves it.
        var alias = UpdateSecretOptions.Aliases["--custom-args"];

        var (_, stdout, _) = CaptureBoth(() => RunCommand(
            ["update-secret", "--silent", "--merge", alias, "--h"], _tempDir));

        stdout.Should().NotContain(UpdateSecretOptions.UsageText);
    }

    // #166 B12: a refused resource limit fails the run, names the option and writes nothing.
    [Theory]
    [InlineData("--priority-class", "Realtime", "priority-class")]
    [InlineData("--job-memory-limit-mb", "63", "job-memory-limit-mb")]
    [InlineData("--job-memory-limit-mb", "lots", "job-memory-limit-mb")]
    [InlineData("--cpu-rate-percent", "101", "cpu-rate-percent")]
    [InlineData("--cpu-rate-percent", "-5", "cpu-rate-percent")]
    public void A_refused_resource_limit_fails_the_run_and_writes_nothing(string option, string value, string named)
    {
        var (code, _, stderr) = CaptureBoth(() => RunCommand(
            [UpdateSecretCommand.Name, "--merge", option, value], _tempDir));

        code.Should().Be(1);
        stderr.Should().Contain(named);
        File.Exists(Path.Combine(_tempDir, "appsettings.json")).Should().BeFalse();
    }

    private static (int Code, string Stdout, string Stderr) CaptureBoth(Func<int> action)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var originalOut = Console.Out;
        var originalError = Console.Error;
        Console.SetOut(stdout);
        Console.SetError(stderr);
        try
        {
            var code = action();
            return (code, stdout.ToString(), stderr.ToString());
        }
        finally
        {
            Console.SetOut(originalOut);
            Console.SetError(originalError);
        }
    }

    [Fact]
    public void Grant_config_changes_nothing_in_the_file()
    {
        const string original = "{\"Jenkins\":{\"Secret\":{\"Value\":\"kept\",\"Mode\":\"Unprotected\"},\"LegacyFlag\":true}}";
        var configPath = Path.Combine(_tempDir, "appsettings.json");
        File.WriteAllText(configPath, original);
        if (OperatingSystem.IsWindows())
        {
            return; // the DACL needs an account Windows can resolve
        }

        var code = RunCommand(["update-secret", "--silent", "--grant-config", "--service-account", @"NT SERVICE\Jenkins"], _tempDir);

        code.Should().Be(0);
        File.ReadAllText(configPath).Should().Be(original, "only the DACL and the TPM key change, never the content");
    }

    [Fact]
    public void Grant_config_without_a_config_is_a_no_op()
    {
        var code = RunCommand(["update-secret", "--silent", "--grant-config", "--service-account", @"NT SERVICE\Jenkins"], _tempDir);

        code.Should().Be(0);
        File.Exists(Path.Combine(_tempDir, "appsettings.json")).Should().BeFalse("nothing is written");
    }

    [Fact]
    public void Grant_config_needs_an_account()
    {
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), "{}");
        var code = 0;

        var stderr = CaptureStderr(() => code = RunCommand(["update-secret", "--silent", "--grant-config"], _tempDir));

        code.Should().Be(1);
        stderr.Should().Contain("--grant-config needs --service-account");
    }

    [Theory]
    [InlineData("--merge")]
    [InlineData("--upgrade")]
    public void Grant_config_is_not_combined_with_a_write(string other)
    {
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), "{}");
        var code = 0;

        var stderr = CaptureStderr(() => code = RunCommand(
            ["update-secret", "--silent", "--grant-config", other, "--service-account", "x"], _tempDir));

        code.Should().Be(1);
        stderr.Should().Contain("cannot be combined");
        File.ReadAllText(Path.Combine(_tempDir, "appsettings.json")).Should().Be("{}");
    }

    [Fact]
    public void Grant_config_is_installer_only_and_gets_no_alias()
    {
        UpdateSecretOptions.Aliases.All.Should().NotContainKey(UpdateSecretOptions.GrantConfigOption);
        UpdateSecretOptions.UsageText.Should().Contain(UpdateSecretOptions.GrantConfigOption);
    }
}
