// Copyright (c) 2024 All rights reserved
using System.Text.Json;
using FluentAssertions;

namespace JenkinsAsService.Tests;

public sealed class SecretWriterMergeTests : IDisposable
{
    private readonly TempDirectory _tempDir = new("JAS_Merge_");

    public void Dispose() => _tempDir.Dispose();

    private JsonElement Config() =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(_tempDir, "appsettings.json")))
            .RootElement;

    private void Seed(string json) => File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), json);

    [Fact]
    public void Merge_sets_all_provided_fields_in_correct_groups()
    {
        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields
        {
            Method = ConnectionMethod.WebSocket,
            ViaFile = false,
            CustomArguments = "-noCertificateCheck",
            SanitizeEnvironment = false,
            AllowedEnvironmentVariables = "MAVEN_OPTS;GRADLE_USER_HOME",
            ExternalDllExeProtection = new ExternalDllExeProtectionMask(false, false, false),
            DebugMode = true,
            CompactLog = true,
            RetainedLogs = 7,
            MaxRetries = 5
        });

        var j = Config();
        j.GetProperty("Inbound").GetProperty("Method").GetString().Should().Be("WebSocket");
        j.GetProperty("Inbound").GetProperty("SecretViaFile").GetBoolean().Should().BeFalse();
        j.GetProperty("Remoting").GetProperty("Arguments")[0].GetString().Should().Be("-noCertificateCheck");
        j.GetProperty("Environment").GetProperty("Sanitize").GetBoolean().Should().BeFalse();
        j.GetProperty("Environment").GetProperty("Allowed").EnumerateArray().Select(e => e.GetString())
            .Should().Equal("MAVEN_OPTS", "GRADLE_USER_HOME");
        // The named form ExternalDllExeProtectionMask.TryParse reads back - not digits or a level name.
        j.GetProperty("ExternalDllExeProtection").GetString().Should().Be("Off");
        j.GetProperty("Logging").GetProperty("Level").GetString().Should().Be("Debug");
        j.GetProperty("Logging").GetProperty("Compact").GetBoolean().Should().BeTrue();
        j.GetProperty("Logging").GetProperty("Retained").GetInt32().Should().Be(7);
        j.GetProperty("Recovery").GetProperty("MaxRetries").GetInt32().Should().Be(5);
    }

    [Fact]
    public void Merge_preserves_secret_and_unset_fields()
    {
        Seed("""
            {"Version":2,"Url":"https://j:8443","Secret":"dpapi:keep-me",
             "Inbound":{"Method":"WebSocket"},"Jvm":{"Path":"C:\\jdk"},"Telemetry":{"Enabled":true}}
            """);

        // Only change one field.
        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { MaxRetries = 3 });

        var j = Config();
        j.GetProperty("Recovery").GetProperty("MaxRetries").GetInt32().Should().Be(3);
        j.GetProperty("Secret").GetString().Should().Be("dpapi:keep-me", "the secret must be untouched");
        j.GetProperty("Url").GetString().Should().Be("https://j:8443");
        j.GetProperty("Inbound").GetProperty("Method").GetString().Should().Be("WebSocket");
        j.GetProperty("Jvm").GetProperty("Path").GetString().Should().Be(@"C:\jdk");
        j.GetProperty("Telemetry").GetProperty("Enabled").GetBoolean().Should().BeTrue("other groups survive");
    }

    [Fact]
    public void Merge_on_missing_file_creates_a_sparse_config()
    {
        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { Method = ConnectionMethod.Https });

        var j = Config();
        j.GetProperty("Inbound").GetProperty("Method").GetString().Should().Be("Https");
        j.GetProperty("Version").GetInt32().Should().Be(ServiceSettings.CurrentVersion);
    }

    [Fact]
    public void Merge_of_a_default_value_removes_the_key()
    {
        Seed("""{"Version":2,"Inbound":{"Method":"Https"}}""");

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { Method = ConnectionMethod.Auto });

        Config().TryGetProperty("Inbound", out _).Should().BeFalse("a default is not written, so a new default carries");
    }

    // Every on/off option of update-secret, as the wizard's Default / On / Off lists send them (#190).
    private static readonly string[] Switches =
    [
        "--via-file", "--sanitize-env", "--debug", "--compact-log", "--use-connection-proxy", "--pass-proxy-credentials",
        "--exit-on-oom", "--heap-dump-on-oom", "--delayed-auto-start", "--fail-if-workdir-missing",
        "--fail-on-socket-timeout", "--disable-nio-hub", "--auto-update-jar",
    ];

    private static UpdateSecretOptions.ParseState ParseSwitches(string value) =>
        UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--silent", "--merge", .. Switches.SelectMany(o => new[] { o, value })])!;

    [Theory]
    [InlineData("default")]
    [InlineData("DEFAULT")]
    [InlineData(" Default ")]
    public void Every_on_off_option_takes_default_and_clears_its_key(string value)
    {
        Seed("""
            {"Version":2,"Url":"https://j:8443","Secret":"dpapi:keep-me",
             "Inbound":{"SecretViaFile":false},"Environment":{"Sanitize":false},
             "Logging":{"Level":"Debug","Compact":true},"Proxy":{"ForAgent":false,"PassCredentials":true},
             "Jvm":{"OnOutOfMemory":"Both"},"Service":{"DelayedAutoStart":true},
             "Remoting":{"FailIfWorkDirIsMissing":true,"FailOnSocketTimeout":true,"DisableNioChannelHub":true},
             "JarUpdate":{"Enabled":false}}
            """);

        var parsed = ParseSwitches(value);
        parsed.Failed.Should().BeFalse();
        parsed.Fields.Defaulted.Should().HaveCount(Switches.Length, "each option names its own member");

        SecretWriter.MergeConfig(_tempDir, parsed.Fields);

        var j = Config();
        foreach (var group in new[] { "Inbound", "Environment", "Logging", "Proxy", "Jvm", "Service", "Remoting", "JarUpdate" })
        {
            j.TryGetProperty(group, out var left).Should().BeFalse($"every key under {group} went back to the default, left {left}");
        }

        j.GetProperty("Secret").GetString().Should().Be("dpapi:keep-me");
    }

    [Fact]
    public void A_later_value_overrides_an_earlier_default_and_the_other_way_round()
    {
        var on = UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--silent", "--merge", "--via-file", "default", "--via-file", "false"])!;
        on.Fields.ViaFile.Should().BeFalse();
        on.Fields.Defaulted.Should().BeEmpty();

        var defaulted = UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--silent", "--merge", "--via-file", "false", "--via-file", "default"])!;
        defaulted.Fields.ViaFile.Should().BeNull();
        defaulted.Fields.Defaulted.Should().Equal(nameof(ConfigMergeFields.ViaFile));
    }

    [Fact]
    public void A_value_that_is_neither_on_off_nor_default_is_refused() =>
        UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--silent", "--merge", "--debug", "maybe"])
            .Should().BeNull("a refused value fails the parse");

    [Fact]
    public void Default_for_one_out_of_memory_switch_keeps_the_other()
    {
        Seed("""{"Version":2,"Jvm":{"OnOutOfMemory":"Both"}}""");

        SecretWriter.MergeConfig(_tempDir, ParseOne("--heap-dump-on-oom", "default"));

        Config().GetProperty("Jvm").GetProperty("OnOutOfMemory").GetString().Should().Be("Exit",
            "the heap dump goes back to its default (off) and the exit stays as stored");
    }

    [Fact]
    public void Default_for_both_out_of_memory_switches_clears_the_key()
    {
        Seed("""{"Version":2,"Jvm":{"OnOutOfMemory":"Both"}}""");

        var fields = UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--silent", "--merge",
            "--exit-on-oom", "default", "--heap-dump-on-oom", "default"])!.Fields;
        SecretWriter.MergeConfig(_tempDir, fields);

        Config().TryGetProperty("Jvm", out _).Should().BeFalse();
    }

    private static ConfigMergeFields ParseOne(string option, string value) =>
        UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--silent", "--merge", option, value])!.Fields;

    // A full write over a version 1 config (digits, or level names) migrates the value to the names with the same
    // effect - through the same helper the service uses at startup - instead of resetting it.
    [Theory]
    [InlineData("Full", "All")]
    [InlineData("AllowNetworkImages", "BlockLowLabelDlls, PreferSystem32Dlls")]
    [InlineData("Off", "Off")]
    [InlineData("101", "BlockRemoteDlls, PreferSystem32Dlls")]
    [InlineData("111", "All")]
    [InlineData("preferSystem32Dlls,blockRemoteDlls", "BlockRemoteDlls, PreferSystem32Dlls")]
    public void WriteConfig_migrates_a_legacy_mitigation_level(string stored, string expected)
    {
        Seed($"{{\"Jenkins\":{{\"Hardening\":{{\"ExternalDllExeProtection\":\"{stored}\"}}}}}}");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://j:8443", null, null);

        var j = Config();
        if (expected == "All")
        {
            j.TryGetProperty("ExternalDllExeProtection", out _).Should().BeFalse("All is the default");
        }
        else
        {
            j.GetProperty("ExternalDllExeProtection").GetString().Should().Be(expected);
        }

        j.TryGetProperty("Jenkins", out _).Should().BeFalse();
        ExternalDllExeProtection.Resolve(stored).ToString().Should().Be(expected, "runtime and writer must agree");
    }

    [Theory]
    [InlineData("011", "BlockLowLabelDlls, PreferSystem32Dlls")]
    [InlineData("Off", "Off")]
    public void WriteConfig_moves_the_settings_earlier_name(string stored, string expected)
    {
        Seed($"{{\"Jenkins\":{{\"Hardening\":{{\"ProcessMitigations\":\"{stored}\"}}}}}}");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://j:8443", null, null);

        var j = Config();
        j.GetProperty("ExternalDllExeProtection").GetString().Should().Be(expected);
        j.TryGetProperty("Hardening", out _).Should().BeFalse();
    }

    [Theory]
    [InlineData("dpapi:blob", DpapiScope.User)]
    [InlineData("dpapi-user:blob", DpapiScope.Machine)]
    public void A_merge_refuses_to_relabel_the_scope_of_a_dpapi_secret(string stored, DpapiScope requested)
    {
        var json = $"{{\"Version\":2,\"Secret\":\"{stored}\"}}";
        Seed(json);

        var merge = () => SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { DpapiScope = requested });

        merge.Should().Throw<InvalidOperationException>().WithMessage("*cannot be changed by a merge*");
        File.ReadAllText(Path.Combine(_tempDir, "appsettings.json")).Should().Be(json,
            "the secret is still encrypted with the old scope");
    }

    [Theory]
    [InlineData("dpapi:blob", DpapiScope.Machine)]
    [InlineData("DPAPI-USER:blob", DpapiScope.User)]
    [InlineData("tpm:blob", DpapiScope.User)]
    public void A_merge_accepts_the_scope_it_already_has_or_one_no_dpapi_secret_depends_on(
        string stored, DpapiScope requested)
    {
        Seed($"{{\"Version\":2,\"Secret\":\"{stored}\"}}");

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { DpapiScope = requested });

        Config().GetProperty("Secret").GetString().Should().Be(stored, "the scope is part of the stored value");
    }

    [Theory]
    [InlineData("credman:JenkinsAsService/AgentSecret")]
    [InlineData("dpapi-user:blob")]
    public void A_merged_password_is_refused_without_impersonation_when_only_the_writer_could_read_it(string stored)
    {
        // The caller's vault or profile key: the service account could never read the password back.
        Seed($"{{\"Version\":2,\"Secret\":\"{stored}\"}}");

        var merge = () => SecretWriter.MergeConfig(_tempDir,
            new ConfigMergeFields { Proxy = "http://proxy:3128", ProxyUsername = "u", ProxyPassword = "p" });

        merge.Should().Throw<InvalidOperationException>().WithMessage("*--impersonate*");
        File.ReadAllText(Path.Combine(_tempDir, "appsettings.json")).Should().NotContain("proxy:3128");
    }

    [Fact]
    public void WriteConfig_keeps_an_unreadable_mitigation_value_so_the_write_is_refused_on_it()
    {
        Seed("""{"Version":2,"ExternalDllExeProtection":"garbage"}""");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://j:8443", null, null);

        // Never silently reset to All: update-secret refuses before it gets here (PreviewTypeProblems).
        Config().GetProperty("ExternalDllExeProtection").GetString().Should().Be("garbage");
        SecretWriter.PreviewTypeProblems(_tempDir, new ConfigMergeFields(), fullWrite: true)
            .Should().ContainSingle(p => p.Key == "Jenkins:ExternalDllExeProtection");
        SecretWriter.PreviewTypeProblems(_tempDir,
                new ConfigMergeFields { ExternalDllExeProtection = ExternalDllExeProtectionMask.All }, fullWrite: true)
            .Should().BeEmpty("a value supplied in the run replaces it");
    }

    [Fact]
    public void WriteConfig_applies_a_supplied_mitigation_mask_over_the_stored_one()
    {
        Seed("""{"Version":2,"ExternalDllExeProtection":"Off"}""");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://j:8443", null, null,
            optionalFields: new ConfigMergeFields { ExternalDllExeProtection = new ExternalDllExeProtectionMask(false, true, true) });

        Config().GetProperty("ExternalDllExeProtection").GetString().Should().Be("BlockLowLabelDlls, PreferSystem32Dlls");
    }

    [Fact]
    public void WriteConfig_ignores_the_optional_dpapi_scope_in_favour_of_the_one_it_protected_with()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://j:8443", null, null,
            DpapiScope.Machine, optionalFields: new ConfigMergeFields { DpapiScope = DpapiScope.User });

        Config().GetProperty("Secret").GetString().Should().Be("s");
    }

    [Fact]
    public void Merge_with_all_null_fields_is_a_noop_write()
    {
        Seed("""{"Version":2,"Secret":"s"}""");

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields());

        Config().GetProperty("Secret").GetString().Should().Be("s");
    }
}
