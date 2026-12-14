// Copyright (c) 2024 All rights reserved
using System.Text.Json;
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class SecretWriterMergeTests : IDisposable
{
    private readonly TempDirectory _tempDir = new("JAS_Merge_");

    public void Dispose() => _tempDir.Dispose();

    private JsonElement Jenkins() =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(_tempDir, "appsettings.json")))
            .RootElement.GetProperty("Jenkins");

    [Fact]
    public void Merge_sets_all_provided_fields_in_correct_subsections()
    {
        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields
        {
            Method = ConnectionMethod.WebSocket,
            DpapiScope = DpapiScope.User,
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

        var j = Jenkins();
        j.GetProperty("Connection").GetProperty("Method").GetString().Should().Be("WebSocket");
        j.GetProperty("Secret").GetProperty("DpapiScope").GetString().Should().Be("User");
        j.GetProperty("Secret").GetProperty("ViaFile").GetBoolean().Should().BeFalse();
        j.GetProperty("Agent").GetProperty("CustomArguments").GetString().Should().Be("-noCertificateCheck");
        j.GetProperty("Hardening").GetProperty("SanitizeEnvironment").GetBoolean().Should().BeFalse();
        j.GetProperty("Hardening").GetProperty("AllowedEnvironmentVariables").GetString().Should().Be("MAVEN_OPTS;GRADLE_USER_HOME");
        // Written as the three-digit string (no-remote, no-low-label, prefer-System32), which is exactly
        // what ExternalDllExeProtectionMask.TryParse reads back - the named form, not digits or a level name.
        j.GetProperty("Hardening").GetProperty("ExternalDllExeProtection").GetString().Should().Be("Off");
        j.GetProperty("Logging").GetProperty("DebugMode").GetBoolean().Should().BeTrue();
        j.GetProperty("Logging").GetProperty("CompactLog").GetBoolean().Should().BeTrue();
        j.GetProperty("Logging").GetProperty("RetainedLogs").GetInt32().Should().Be(7);
        j.GetProperty("Recovery").GetProperty("MaxRetries").GetInt32().Should().Be(5);
    }

    [Fact]
    public void Merge_preserves_secret_and_unset_fields()
    {
        const string existingJson =
            "{\"Jenkins\":{" +
            "\"Connection\":{\"Url\":\"https://j:8443\",\"Method\":\"Auto\"}," +
            "\"Secret\":{\"Value\":\"keep-me\",\"Mode\":\"Dpapi\"}," +
            "\"Agent\":{\"JavaPath\":\"C:\\\\jdk\"}}," +
            "\"Telemetry\":{\"Enabled\":true}}";
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), existingJson);

        // Only change one field.
        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { MaxRetries = 3 });

        var root = JsonDocument.Parse(File.ReadAllText(Path.Combine(_tempDir, "appsettings.json"))).RootElement;
        var j = root.GetProperty("Jenkins");
        j.GetProperty("Recovery").GetProperty("MaxRetries").GetInt32().Should().Be(3);
        j.GetProperty("Secret").GetProperty("Value").GetString().Should().Be("keep-me", "the secret must be untouched");
        j.GetProperty("Secret").GetProperty("Mode").GetString().Should().Be("Dpapi");
        j.GetProperty("Connection").GetProperty("Url").GetString().Should().Be("https://j:8443");
        j.GetProperty("Agent").GetProperty("JavaPath").GetString().Should().Be(@"C:\jdk");
        root.GetProperty("Telemetry").GetProperty("Enabled").GetBoolean().Should().BeTrue("other sections survive");
    }

    [Fact]
    public void Merge_on_missing_file_creates_valid_section()
    {
        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { Method = ConnectionMethod.Https });

        Jenkins().GetProperty("Connection").GetProperty("Method").GetString().Should().Be("Https");
    }

    // A full write over a config from an earlier build (digits, or level names) migrates the value to the names
    // with the same effect - through the same helper the service uses at startup - instead of resetting it.
    [Theory]
    [InlineData("Full", "All")]
    [InlineData("AllowNetworkImages", "BlockLowLabelDlls, PreferSystem32Dlls")]
    [InlineData("Off", "Off")]
    [InlineData("101", "BlockRemoteDlls, PreferSystem32Dlls")]
    [InlineData("111", "All")]
    [InlineData("preferSystem32Dlls,blockRemoteDlls", "BlockRemoteDlls, PreferSystem32Dlls")]
    public void WriteConfig_migrates_a_legacy_mitigation_level(string stored, string expected)
    {
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            $"{{\"Jenkins\":{{\"Hardening\":{{\"ExternalDllExeProtection\":\"{stored}\"}}}}}}");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://j:8443", null, null);

        Jenkins().GetProperty("Hardening").GetProperty("ExternalDllExeProtection").GetString().Should().Be(expected);
        ExternalDllExeProtection.Resolve(stored).ToString().Should().Be(expected, "runtime and writer must agree");
    }

    [Theory]
    [InlineData("011", "BlockLowLabelDlls, PreferSystem32Dlls")]
    [InlineData("Off", "Off")]
    public void WriteConfig_moves_the_settings_earlier_name(string stored, string expected)
    {
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            $"{{\"Jenkins\":{{\"Hardening\":{{\"ProcessMitigations\":\"{stored}\"}}}}}}");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://j:8443", null, null);

        var hardening = Jenkins().GetProperty("Hardening");
        hardening.GetProperty("ExternalDllExeProtection").GetString().Should().Be(expected);
        hardening.TryGetProperty("ProcessMitigations", out _).Should().BeFalse();
    }

    [Theory]
    [InlineData(null, DpapiScope.User)]
    [InlineData("Machine", DpapiScope.User)]
    [InlineData("User", DpapiScope.Machine)]
    public void A_merge_refuses_to_relabel_the_scope_of_a_dpapi_secret(string? stored, DpapiScope requested)
    {
        var scope = stored is null ? "" : $",\"DpapiScope\":\"{stored}\"";
        var json = $"{{\"Jenkins\":{{\"Secret\":{{\"Mode\":\"Dpapi\",\"Value\":\"blob\"{scope}}}}}}}";
        var path = Path.Combine(_tempDir, "appsettings.json");
        File.WriteAllText(path, json);

        var merge = () => SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { DpapiScope = requested });

        merge.Should().Throw<InvalidOperationException>().WithMessage("*cannot be changed by a merge*");
        File.ReadAllText(path).Should().Be(json, "the secret is still encrypted with the old scope");
    }

    [Theory]
    [InlineData("Dpapi", null, DpapiScope.Machine)]
    [InlineData("Dpapi", "user", DpapiScope.User)]
    [InlineData("Tpm", "Machine", DpapiScope.User)]
    public void A_merge_accepts_the_scope_it_already_has_or_one_no_dpapi_secret_depends_on(
        string mode, string? stored, DpapiScope requested)
    {
        var scope = stored is null ? "" : $",\"DpapiScope\":\"{stored}\"";
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            $"{{\"Jenkins\":{{\"Secret\":{{\"Mode\":\"{mode}\",\"Value\":\"blob\"{scope}}}}}}}");

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { DpapiScope = requested });

        Jenkins().GetProperty("Secret").GetProperty("DpapiScope").GetString().Should().Be(requested.ToString());
    }

    [Theory]
    [InlineData("3")]
    [InlineData("Machnie")]
    public void A_merged_password_is_refused_under_a_scope_the_file_does_not_name(string stored)
    {
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            $"{{\"Jenkins\":{{\"Secret\":{{\"Mode\":\"Dpapi\",\"Value\":\"blob\",\"DpapiScope\":\"{stored}\"}}}}}}");

        var merge = () => SecretWriter.MergeConfig(_tempDir,
            new ConfigMergeFields { Proxy = "http://proxy:3128", ProxyUsername = "u", ProxyPassword = "p" });

        merge.Should().Throw<InvalidOperationException>().WithMessage("*not Machine or User*");
    }

    [Theory]
    [InlineData("CredentialManager", "")]
    [InlineData("Dpapi", ",\"DpapiScope\":\"User\"")]
    public void A_merged_password_is_refused_without_impersonation_when_only_the_writer_could_read_it(string mode, string scope)
    {
        // The caller's vault or profile key: the service account could never read the password back.
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            $"{{\"Jenkins\":{{\"Secret\":{{\"Mode\":\"{mode}\",\"Value\":\"blob\"{scope}}}}}}}");

        var merge = () => SecretWriter.MergeConfig(_tempDir,
            new ConfigMergeFields { Proxy = "http://proxy:3128", ProxyUsername = "u", ProxyPassword = "p" });

        merge.Should().Throw<InvalidOperationException>().WithMessage("*--impersonate*");
        File.ReadAllText(Path.Combine(_tempDir, "appsettings.json")).Should().NotContain("proxy:3128");
    }

    [Fact]
    public void WriteConfig_keeps_an_unreadable_mitigation_value_so_the_write_is_refused_on_it()
    {
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            "{\"Jenkins\":{\"Hardening\":{\"ExternalDllExeProtection\":\"garbage\"}}}");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://j:8443", null, null);

        // Never silently reset to All: update-secret refuses before it gets here (PreviewTypeProblems).
        Jenkins().GetProperty("Hardening").GetProperty("ExternalDllExeProtection").GetString().Should().Be("garbage");
        SecretWriter.PreviewTypeProblems(_tempDir, new ConfigMergeFields(), fullWrite: true)
            .Should().ContainSingle(p => p.Key == "Jenkins:Hardening:ExternalDllExeProtection");
        SecretWriter.PreviewTypeProblems(_tempDir,
                new ConfigMergeFields { ExternalDllExeProtection = ExternalDllExeProtectionMask.All }, fullWrite: true)
            .Should().BeEmpty("a value supplied in the run replaces it");
    }

    [Fact]
    public void WriteConfig_applies_a_supplied_mitigation_mask_over_the_stored_one()
    {
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            "{\"Jenkins\":{\"Hardening\":{\"ExternalDllExeProtection\":\"111\"}}}");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://j:8443", null, null,
            optionalFields: new ConfigMergeFields { ExternalDllExeProtection = new ExternalDllExeProtectionMask(false, true, true) });

        Jenkins().GetProperty("Hardening").GetProperty("ExternalDllExeProtection").GetString().Should().Be("BlockLowLabelDlls, PreferSystem32Dlls");
    }

    [Fact]
    public void WriteConfig_ignores_the_optional_dpapi_scope_in_favour_of_the_one_it_protected_with()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://j:8443", null, null,
            DpapiScope.Machine, optionalFields: new ConfigMergeFields { DpapiScope = DpapiScope.User });

        Jenkins().GetProperty("Secret").GetProperty("DpapiScope").GetString().Should().Be("Machine");
    }

    [Fact]
    public void Merge_with_all_null_fields_is_a_noop_write()
    {
        const string existingJson = "{\"Jenkins\":{\"Secret\":{\"Value\":\"s\"}}}";
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), existingJson);

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields());

        Jenkins().GetProperty("Secret").GetProperty("Value").GetString().Should().Be("s");
    }
}
