// Copyright (c) 2024 All rights reserved
using System.Security.AccessControl;
using System.Security.Cryptography; // NOSONAR — ProtectedData is from a NuGet package; standalone analysis can't resolve it
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService.Tests;

public class SecretWriterTests : IDisposable
{
    private const int TempDirSuffixLength = 8;
    private readonly TempDirectory _tempDir = new("JAS_Test_");

    public void Dispose() => _tempDir.Dispose();

    private JsonElement Jenkins() => ReadConfig().RootElement.GetProperty("Jenkins");

    [Fact]
    public void Dpapi_writes_base64_encrypted_secret()
    {
        SecretWriter.WriteConfig(_tempDir, "my-secret", SecretMode.Dpapi,
            "https://jenkins:8443", null, null);

        var agentSecret = Jenkins().GetProperty("Secret").GetProperty("Value").GetString()!;

        // Verify it's valid base64 and can be decrypted back
        var encrypted = Convert.FromBase64String(agentSecret);
        var decrypted = ProtectedData.Unprotect(encrypted, SecretResolver.DpapiEntropy, DataProtectionScope.LocalMachine);
        Encoding.UTF8.GetString(decrypted).Should().Be("my-secret");
    }

    [Fact]
    public void Dpapi_user_scope_writes_currentuser_encrypted_secret()
    {
        SecretWriter.WriteConfig(_tempDir, "user-secret", SecretMode.Dpapi,
            "https://jenkins:8443", null, null, DpapiScope.User);

        var secret = Jenkins().GetProperty("Secret");
        secret.GetProperty("DpapiScope").GetString().Should().Be("User");

        var encrypted = Convert.FromBase64String(secret.GetProperty("Value").GetString()!);
        var decrypted = ProtectedData.Unprotect(encrypted, SecretResolver.DpapiEntropy, DataProtectionScope.CurrentUser);
        Encoding.UTF8.GetString(decrypted).Should().Be("user-secret");
    }

    [Fact]
    public void Writes_dpapi_scope_and_controller_thumbprint_fields()
    {
        SecretWriter.WriteConfig(_tempDir, "secret", SecretMode.Unprotected,
            "https://jenkins:8443", null, null, DpapiScope.Machine, "AB:CD:EF");

        var jenkins = Jenkins();
        jenkins.GetProperty("Secret").GetProperty("DpapiScope").GetString().Should().Be("Machine");
        jenkins.GetProperty("Connection").GetProperty("ControllerCertThumbprint").GetString().Should().Be("AB:CD:EF");
    }

    // Every key a fresh write does not take from its arguments is the POCO default, apart from the documented
    // fresh-install choices - so the writer cannot drift from the defaults the service binds.
    [Fact]
    public void A_fresh_write_holds_the_POCO_defaults_apart_from_the_fresh_install_choices()
    {
        SecretWriter.WriteConfig(_tempDir, "plain-secret", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        var written = new ConfigurationBuilder()
            .AddJsonFile(SecretWriter.ConfigPath(_tempDir)).Build()
            .GetSection(ConfigKeys.Section).Get<ServiceSettings>();

        var expected = new ServiceSettings();
        expected.Connection.Url = "https://jenkins:8443";
        expected.Secret.Value = "plain-secret";
        expected.Agent.Encoding = SecretWriter.NewConfigEncoding;
        expected.Agent.UseWindowsTrustStore = SecretWriter.FreshInstallUseWindowsTrustStore;
        expected.Agent.UseConnectionProxy = SecretWriter.FreshInstallUseConnectionProxy;
        written.Should().BeEquivalentTo(expected);
    }

    [Fact]
    public void Unprotected_writes_plaintext_secret()
    {
        SecretWriter.WriteConfig(_tempDir, "plain-secret", SecretMode.Unprotected,
            "https://jenkins:8443", "my-agent", "/usr/lib/jvm");

        var jenkins = Jenkins();

        jenkins.GetProperty("Secret").GetProperty("Value").GetString().Should().Be("plain-secret");
        jenkins.GetProperty("Secret").GetProperty("Mode").GetString().Should().Be("Unprotected");
        jenkins.GetProperty("Connection").GetProperty("Url").GetString().Should().Be("https://jenkins:8443");
        jenkins.GetProperty("Connection").GetProperty("AgentName").GetString().Should().Be("my-agent");
        jenkins.GetProperty("Agent").GetProperty("JavaPath").GetString().Should().Be("/usr/lib/jvm");
    }

    [Fact]
    public void Preserves_existing_config_fields()
    {
        // Seed a nested config with custom values in sub-sections the writer does not explicitly set.
        const string existingJson =
            "{\"Jenkins\":{" +
            "\"Connection\":{\"Url\":\"https://old:8443\",\"AgentName\":\"\"}," +
            "\"Secret\":{\"Value\":\"old-secret\",\"Mode\":\"Unprotected\"}," +
            "\"Agent\":{\"CustomArguments\":\"-noCertificateCheck\",\"JvmArguments\":\"-Xmx256m\"}," +
            "\"Logging\":{\"DebugMode\":true,\"CompactLog\":true}," +
            "\"Recovery\":{\"MaxRetries\":5}}}";
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), existingJson);

        // Update secret — should preserve CustomArguments, DebugMode, CompactLog, MaxRetries
        SecretWriter.WriteConfig(_tempDir, "new-secret", SecretMode.Unprotected,
            "https://new:8443", null, null);

        var jenkins = Jenkins();

        jenkins.GetProperty("Connection").GetProperty("Url").GetString().Should().Be("https://new:8443");
        jenkins.GetProperty("Secret").GetProperty("Value").GetString().Should().Be("new-secret");
        jenkins.GetProperty("Agent").GetProperty("CustomArguments").GetString().Should().Be("-noCertificateCheck");
        jenkins.GetProperty("Agent").GetProperty("JvmArguments").GetString().Should().Be("-Xmx256m");
        jenkins.GetProperty("Logging").GetProperty("DebugMode").GetBoolean().Should().BeTrue();
        jenkins.GetProperty("Logging").GetProperty("CompactLog").GetBoolean().Should().BeTrue();
        jenkins.GetProperty("Recovery").GetProperty("MaxRetries").GetInt32().Should().Be(5);
    }

    [Fact]
    public void Writes_default_connection_method_when_absent()
    {
        SecretWriter.WriteConfig(_tempDir, "secret", SecretMode.Unprotected,
            "https://jenkins:8443", null, null);

        Jenkins().GetProperty("Connection").GetProperty("Method").GetString().Should().Be("Auto");
    }

    [Fact]
    public void Preserves_existing_connection_method()
    {
        const string existingJson =
            "{\"Jenkins\":{\"Connection\":{\"Url\":\"https://old:8443\",\"Method\":\"WebSocket\"}," +
            "\"Secret\":{\"Value\":\"old\",\"Mode\":\"Unprotected\"}}}";
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), existingJson);

        SecretWriter.WriteConfig(_tempDir, "new", SecretMode.Unprotected, "https://new:8443", null, null);

        Jenkins().GetProperty("Connection").GetProperty("Method").GetString().Should().Be("WebSocket");
    }

    [Fact]
    public void Writes_correct_SecretMode_string()
    {
        SecretWriter.WriteConfig(_tempDir, "secret", SecretMode.Dpapi,
            "https://jenkins:8443", null, null);

        Jenkins().GetProperty("Secret").GetProperty("Mode").GetString().Should().Be("Dpapi");
    }

    [Fact]
    public void WriteConfig_preserves_existing_data_directory()
    {
        const string existingJson =
            "{\"Jenkins\":{\"Connection\":{\"Url\":\"https://old:8443\"}," +
            "\"Secret\":{\"Value\":\"old\",\"Mode\":\"Unprotected\"}," +
            "\"Agent\":{\"DataDirectory\":\"D:\\\\JenkinsData\"}}}";
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), existingJson);

        SecretWriter.WriteConfig(_tempDir, "new", SecretMode.Unprotected, "https://new:8443", null, null);

        Jenkins().GetProperty("Agent").GetProperty("DataDirectory").GetString().Should().Be(@"D:\JenkinsData");
    }

    [Fact]
    public void WriteConfig_keeps_a_wrong_typed_existing_field_as_written_instead_of_replacing_it()
    {
        // A hand-edited config where RetainedLogs is a word, CustomArguments a number and DebugMode a list. The write
        // must not throw, and must not replace them with defaults without a word: a mistyped value stays as written
        // (update-secret refuses it before writing; the service refuses it at start), and a number where text
        // belongs is kept as the text the service binds.
        const string existingJson =
            "{\"Jenkins\":{\"Connection\":{\"Url\":\"https://old:8443\"}," +
            "\"Secret\":{\"Value\":\"old\",\"Mode\":\"Unprotected\"}," +
            "\"Agent\":{\"CustomArguments\":123}," +
            "\"Logging\":{\"RetainedLogs\":\"three\",\"DebugMode\":[true],\"CompactLog\":\"True\"}}}";
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), existingJson);

        var act = () => SecretWriter.WriteConfig(_tempDir, "new", SecretMode.Unprotected, "https://new:8443", null, null);

        act.Should().NotThrow();
        var jenkins = Jenkins();
        jenkins.GetProperty("Logging").GetProperty("RetainedLogs").GetString().Should().Be("three");
        jenkins.GetProperty("Logging").GetProperty("DebugMode")[0].GetBoolean().Should().BeTrue();
        jenkins.GetProperty("Logging").GetProperty("CompactLog").GetBoolean().Should().BeTrue("a value the binder reads is normalized");
        jenkins.GetProperty("Agent").GetProperty("CustomArguments").GetString().Should().Be("123");
        jenkins.GetProperty("Secret").GetProperty("Value").GetString().Should().Be("new");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void PreviewTypeProblems_reports_a_kept_mistyped_value_but_not_one_this_write_replaces(bool fullWrite)
    {
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            """{ "Jenkins": { "Logging": { "RetainedLogs": "three" }, "Recovery": { "MaxRetries": 7.5 } }, "Telemetry": { "Enabled": "on" } }""");

        SecretWriter.PreviewTypeProblems(_tempDir, new ConfigMergeFields(), fullWrite).Select(p => p.Key)
            .Should().BeEquivalentTo("Jenkins:Logging:RetainedLogs", "Jenkins:Recovery:MaxRetries", "Telemetry:Enabled");
        SecretWriter.PreviewTypeProblems(_tempDir, new ConfigMergeFields { RetainedLogs = 5, MaxRetries = 2 }, fullWrite)
            .Select(p => p.Key).Should().Equal("Telemetry:Enabled");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void PreviewTypeProblems_keeps_a_structured_enum_or_text_value_instead_of_its_default(bool fullWrite)
    {
        // A full write once read {"bad":true} as empty and wrote Auto in its place, so the write passed.
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"),
            """{ "Jenkins": { "Connection": { "Method": { "bad": true }, "ControllerCertThumbprint": ["AAAA"] } } }""");

        SecretWriter.PreviewTypeProblems(_tempDir, new ConfigMergeFields(), fullWrite).Select(p => p.Key)
            .Should().BeEquivalentTo("Jenkins:Connection:Method", "Jenkins:Connection:ControllerCertThumbprint");
        SecretWriter.PreviewTypeProblems(_tempDir, new ConfigMergeFields { Method = ConnectionMethod.WebSocket }, fullWrite)
            .Select(p => p.Key).Should().Equal("Jenkins:Connection:ControllerCertThumbprint");
    }

    [Fact]
    public void WriteConfig_fresh_install_emits_every_schema_key()
    {
        // A fresh install has no existing file: the hand-built section must still be reconciled to the full
        // POCO schema, so keys the writer doesn't set and the whole Telemetry section are present at their
        // defaults — matching what an MSI upgrade would produce.
        SecretWriter.WriteConfig(_tempDir, "fresh-secret", SecretMode.Unprotected,
            "https://jenkins:8443", "agent-x", @"C:\jdk");

        var root = ReadConfig().RootElement;
        var jenkins = root.GetProperty("Jenkins");

        var hardening = jenkins.GetProperty("Hardening");
        hardening.GetProperty("SanitizeEnvironment").GetBoolean().Should().BeTrue("default is deny-by-default");
        jenkins.GetProperty("Secret").GetProperty("ViaFile").GetBoolean().Should().BeTrue("default keeps the secret off argv");

        root.TryGetProperty("Telemetry", out _).Should().BeTrue("the Telemetry section is part of the schema");

        // The reconcile must not disturb the values the writer set — especially the secret.
        jenkins.GetProperty("Secret").GetProperty("Value").GetString().Should().Be("fresh-secret");
        jenkins.GetProperty("Connection").GetProperty("Url").GetString().Should().Be("https://jenkins:8443");
        jenkins.GetProperty("Connection").GetProperty("AgentName").GetString().Should().Be("agent-x");
    }

    [Fact]
    public void WriteConfig_fresh_install_output_binds_and_needs_no_further_reconcile()
    {
        // The fresh-install file should already be schema-complete: a follow-up NormalizeConfig must be a
        // no-op (nothing added, nothing removed), proving the writer and the upgrade path now agree.
        SecretWriter.WriteConfig(_tempDir, "secret", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        var (added, removed) = SecretWriter.NormalizeConfig(_tempDir);

        added.Should().BeEmpty("fresh install already emitted every schema key");
        removed.Should().BeEmpty("fresh install emitted no keys outside the schema");
    }

    [Fact]
    public void SetDataDirectory_sets_field_and_preserves_other_fields_and_sections()
    {
        const string existingJson =
            "{\"Jenkins\":{\"Connection\":{\"Url\":\"https://j:8443\"}," +
            "\"Secret\":{\"Value\":\"keep\"},\"Agent\":{\"CustomArguments\":\"-x\"}}," +
            "\"Telemetry\":{\"Enabled\":true}}";
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), existingJson);

        SecretWriter.SetDataDirectory(_tempDir, @"C:\ProgramData\JenkinsAsService");

        var root = ReadConfig().RootElement;
        var jenkins = root.GetProperty("Jenkins");
        jenkins.GetProperty("Agent").GetProperty("DataDirectory").GetString().Should().Be(@"C:\ProgramData\JenkinsAsService");
        jenkins.GetProperty("Secret").GetProperty("Value").GetString().Should().Be("keep", "the secret must be untouched");
        jenkins.GetProperty("Agent").GetProperty("CustomArguments").GetString().Should().Be("-x");
        root.GetProperty("Telemetry").GetProperty("Enabled").GetBoolean().Should().BeTrue("other sections survive");
    }

    [Fact]
    public void SetDataDirectory_creates_section_when_file_absent()
    {
        SecretWriter.SetDataDirectory(_tempDir, @"C:\Data");

        Jenkins().GetProperty("Agent").GetProperty("DataDirectory").GetString().Should().Be(@"C:\Data");
    }

    [Fact]
    public void A_write_for_a_virtual_service_account_creates_the_config_under_the_protected_DACL()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // DACLs are Windows-only
        }

        // The installer's default identity, before its service exists: the name cannot be translated yet.
        var account = @"NT SERVICE\JasNoSuchService" + Guid.NewGuid().ToString("N")[..TempDirSuffixLength];

        SecretWriter.WriteConfig(_tempDir, "my-secret", SecretMode.Unprotected, "https://jenkins:8443", null, null,
            serviceAccount: account);

        var security = new FileInfo(Path.Join(_tempDir, "appsettings.json")).GetAccessControl();
        security.AreAccessRulesProtected.Should().BeTrue("the secret must not sit under the folder's inherited ACL");
        var sids = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Select(r => ((SecurityIdentifier)r.IdentityReference).Value).ToList();
        sids.Should().Contain(AccountSid.Resolve(account).Value);
        sids.Should().NotContain(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null).Value);
        Directory.GetFiles(_tempDir, "*.tmp").Should().BeEmpty();
    }

    [Fact]
    public void A_write_for_an_unresolvable_service_account_is_refused_before_anything_is_written()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // DACLs are Windows-only
        }

        var act = () => SecretWriter.WriteConfig(_tempDir, "my-secret", SecretMode.Unprotected, "https://jenkins:8443",
            null, null, serviceAccount: @"JasNoSuchDomain\JasNoSuchUser");

        act.Should().Throw<InvalidOperationException>().WithMessage("*--service-account*");
        Directory.GetFiles(_tempDir).Should().BeEmpty("a config written anyway would hold the secret under the inherited ACL");
    }

    private JsonDocument ReadConfig()
    {
        var path = Path.Combine(_tempDir, "appsettings.json");
        File.Exists(path).Should().BeTrue("appsettings.json should have been created");
        return JsonDocument.Parse(File.ReadAllText(path));
    }
}
