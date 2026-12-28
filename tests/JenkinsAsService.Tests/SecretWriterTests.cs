// Copyright (c) 2024 All rights reserved
using System.Security.AccessControl;
using System.Security.Cryptography; // NOSONAR — ProtectedData is from a NuGet package; standalone analysis can't resolve it
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService.Tests;

public sealed class SecretWriterTests : IDisposable
{
    private const int TempDirSuffixLength = 8;
    private readonly TempDirectory _tempDir = new("JAS_Test_");

    public void Dispose() => _tempDir.Dispose();

    private JsonElement Config() => ReadConfig().RootElement;

    private string StoredSecret() => Config().GetProperty(ConfigKeys.Secret).GetString()!;

    private void Seed(string json) => File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), json);

    [Fact]
    public void Dpapi_writes_base64_encrypted_secret()
    {
        SecretWriter.WriteConfig(_tempDir, "my-secret", SecretMode.Dpapi,
            "https://jenkins:8443", null, null);

        var stored = SecretReference.Parse(StoredSecret());
        stored.Mode.Should().Be(SecretMode.Dpapi);
        stored.Scope.Should().Be(DpapiScope.Machine);

        // Verify it's valid base64 and can be decrypted back
        var encrypted = Convert.FromBase64String(stored.Payload);
        var decrypted = ProtectedData.Unprotect(encrypted, SecretResolver.DpapiEntropy, DataProtectionScope.LocalMachine);
        Encoding.UTF8.GetString(decrypted).Should().Be("my-secret");
    }

    [Fact]
    public void Dpapi_user_scope_writes_currentuser_encrypted_secret()
    {
        SecretWriter.WriteConfig(_tempDir, "user-secret", SecretMode.Dpapi,
            "https://jenkins:8443", null, null, DpapiScope.User);

        StoredSecret().Should().StartWith("dpapi-user:");
        var encrypted = Convert.FromBase64String(SecretReference.Parse(StoredSecret()).Payload);
        var decrypted = ProtectedData.Unprotect(encrypted, SecretResolver.DpapiEntropy, DataProtectionScope.CurrentUser);
        Encoding.UTF8.GetString(decrypted).Should().Be("user-secret");
    }

    [Fact]
    public void Writes_the_controller_thumbprint_at_the_root()
    {
        SecretWriter.WriteConfig(_tempDir, "secret", SecretMode.Unprotected,
            "https://jenkins:8443", null, null, DpapiScope.Machine, "AB:CD:EF");

        Config().GetProperty(ConfigKeys.ControllerCertThumbprint).GetString().Should().Be("AB:CD:EF");
    }

    // Every key a fresh write does not take from its arguments is the POCO default, so the writer cannot drift
    // from the defaults the service binds.
    [Fact]
    public void A_fresh_write_holds_the_POCO_defaults()
    {
        SecretWriter.WriteConfig(_tempDir, "plain-secret", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        var written = new ConfigurationBuilder()
            .AddJenkinsConfigFile(SecretWriter.ConfigPath(_tempDir), optional: false).Build()
            .GetSection(ConfigKeys.Section).Get<ServiceSettings>();

        var expected = new ServiceSettings();
        expected.Url = "https://jenkins:8443";
        expected.Secret = "plain-secret";
        written.Should().BeEquivalentTo(expected);
    }

    [Fact]
    public void Unprotected_writes_plaintext_secret()
    {
        SecretWriter.WriteConfig(_tempDir, "plain-secret", SecretMode.Unprotected,
            "https://jenkins:8443", "my-agent", "/usr/lib/jvm");

        var config = Config();

        config.GetProperty("Secret").GetString().Should().Be("plain-secret", "an unprotected secret carries no scheme");
        config.GetProperty("Url").GetString().Should().Be("https://jenkins:8443");
        config.GetProperty("AgentName").GetString().Should().Be("my-agent");
        config.GetProperty("Jvm").GetProperty("Path").GetString().Should().Be("/usr/lib/jvm");
    }

    [Fact]
    public void An_unprotected_secret_that_looks_like_a_scheme_is_written_with_plain()
    {
        SecretWriter.WriteConfig(_tempDir, "env:NOT_A_VARIABLE", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        SecretReference.Parse(StoredSecret()).Should().Be(
            new SecretReference(SecretMode.Unprotected, DpapiScope.Machine, "env:NOT_A_VARIABLE"));
    }

    [Fact]
    public void Preserves_existing_config_fields()
    {
        // Seed a config with custom values in groups the writer does not explicitly set.
        Seed("""
            {
              "Version": 2,
              "Url": "https://old:8443",
              "Secret": "old-secret",
              "Remoting": { "Arguments": ["-noCertificateCheck"] },
              "Jvm": { "Arguments": ["-Xmx256m"] },
              "Logging": { "Level": "Debug", "Compact": true },
              "Recovery": { "MaxRetries": 5 }
            }
            """);

        SecretWriter.WriteConfig(_tempDir, "new-secret", SecretMode.Unprotected, "https://new:8443", null, null);

        var config = Config();
        config.GetProperty("Url").GetString().Should().Be("https://new:8443");
        config.GetProperty("Secret").GetString().Should().Be("new-secret");
        config.GetProperty("Remoting").GetProperty("Arguments")[0].GetString().Should().Be("-noCertificateCheck");
        config.GetProperty("Jvm").GetProperty("Arguments")[0].GetString().Should().Be("-Xmx256m");
        config.GetProperty("Logging").GetProperty("Level").GetString().Should().Be("Debug");
        config.GetProperty("Logging").GetProperty("Compact").GetBoolean().Should().BeTrue();
        config.GetProperty("Recovery").GetProperty("MaxRetries").GetInt32().Should().Be(5);
    }

    [Fact]
    public void A_version_1_config_is_rewritten_in_the_version_2_layout_keeping_its_values()
    {
        Seed("{\"Jenkins\":{" +
             "\"Connection\":{\"Url\":\"https://old:8443\",\"Method\":\"WebSocket\"}," +
             "\"Secret\":{\"Value\":\"old\",\"Mode\":\"Unprotected\"}," +
             "\"Agent\":{\"DataDirectory\":\"D:\\\\JenkinsData\",\"CustomArguments\":\"-x -y\"}," +
             "\"Logging\":{\"DebugMode\":true,\"RetainedLogs\":3}}}");

        SecretWriter.WriteConfig(_tempDir, "new", SecretMode.Unprotected, "https://new:8443", null, null);

        var config = Config();
        config.TryGetProperty("Jenkins", out _).Should().BeFalse();
        config.GetProperty(ConfigKeys.Version).GetInt32().Should().Be(ServiceSettings.CurrentVersion);
        config.GetProperty("Inbound").GetProperty("Method").GetString().Should().Be("WebSocket");
        config.GetProperty("Folders").GetProperty("Data").GetString().Should().Be(@"D:\JenkinsData");
        config.GetProperty("Remoting").GetProperty("Arguments").EnumerateArray().Select(e => e.GetString())
            .Should().Equal("-x", "-y");
        config.GetProperty("Logging").GetProperty("Level").GetString().Should().Be("Debug");
        config.GetProperty("Logging").TryGetProperty("Retained", out _).Should().BeFalse("3 was the default, so it is left out");
    }

    [Fact]
    public void A_fresh_write_leaves_the_connection_method_out_so_it_reads_as_the_default()
    {
        SecretWriter.WriteConfig(_tempDir, "secret", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        Config().TryGetProperty("Inbound", out _).Should().BeFalse();
        TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir))).Inbound.Method.Should().Be(ConnectionMethod.Auto);
    }

    [Fact]
    public void Preserves_existing_connection_method()
    {
        Seed("""{ "Version": 2, "Url": "https://old:8443", "Secret": "old", "Inbound": { "Method": "WebSocket" } }""");

        SecretWriter.WriteConfig(_tempDir, "new", SecretMode.Unprotected, "https://new:8443", null, null);

        Config().GetProperty("Inbound").GetProperty("Method").GetString().Should().Be("WebSocket");
    }

    [Fact]
    public void Writes_correct_secret_scheme()
    {
        SecretWriter.WriteConfig(_tempDir, "secret", SecretMode.Dpapi,
            "https://jenkins:8443", null, null);

        StoredSecret().Should().StartWith("dpapi:");
    }

    [Fact]
    public void WriteConfig_preserves_existing_data_directory()
    {
        Seed("""{ "Version": 2, "Url": "https://old:8443", "Secret": "old", "Folders": { "Data": "D:\\JenkinsData" } }""");

        SecretWriter.WriteConfig(_tempDir, "new", SecretMode.Unprotected, "https://new:8443", null, null);

        Config().GetProperty("Folders").GetProperty("Data").GetString().Should().Be(@"D:\JenkinsData");
    }

    [Fact]
    public void WriteConfig_keeps_a_wrong_typed_existing_field_as_written_instead_of_replacing_it()
    {
        // A hand-edited config where Retained is a word, Arguments a number and Compact a list. The write must not
        // throw, and must not replace them with defaults without a word: a mistyped value stays as written
        // (update-secret refuses it before writing; the service refuses it at start).
        Seed("""
            {
              "Version": 2, "Url": "https://old:8443", "Secret": "old",
              "Logging": { "Retained": "three", "Compact": [true] },
              "Recovery": { "MaxRetries": "five" }
            }
            """);

        var act = () => SecretWriter.WriteConfig(_tempDir, "new", SecretMode.Unprotected, "https://new:8443", null, null);

        act.Should().NotThrow();
        var config = Config();
        config.GetProperty("Logging").GetProperty("Retained").GetString().Should().Be("three");
        config.GetProperty("Logging").GetProperty("Compact")[0].GetBoolean().Should().BeTrue();
        config.GetProperty("Recovery").GetProperty("MaxRetries").GetString().Should().Be("five");
        config.GetProperty("Secret").GetString().Should().Be("new");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void PreviewTypeProblems_reports_a_kept_mistyped_value_but_not_one_this_write_replaces(bool fullWrite)
    {
        Seed("""{ "Logging": { "Retained": "three" }, "Recovery": { "MaxRetries": 7.5 }, "Telemetry": { "Enabled": "on" } }""");

        SecretWriter.PreviewTypeProblems(_tempDir, new ConfigMergeFields(), fullWrite).Select(p => p.Key)
            .Should().BeEquivalentTo("Jenkins:Logging:Retained", "Jenkins:Recovery:MaxRetries", "Jenkins:Telemetry:Enabled");
        SecretWriter.PreviewTypeProblems(_tempDir, new ConfigMergeFields { RetainedLogs = 5, MaxRetries = 2 }, fullWrite)
            .Select(p => p.Key).Should().Equal("Jenkins:Telemetry:Enabled");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void PreviewTypeProblems_keeps_a_structured_enum_or_text_value_instead_of_its_default(bool fullWrite)
    {
        // A full write once read {"bad":true} as empty and wrote Auto in its place, so the write passed.
        Seed("""{ "Inbound": { "Method": { "bad": true } }, "ControllerCertThumbprint": ["AAAA"] }""");

        SecretWriter.PreviewTypeProblems(_tempDir, new ConfigMergeFields(), fullWrite).Select(p => p.Key)
            .Should().BeEquivalentTo("Jenkins:Inbound:Method", "Jenkins:ControllerCertThumbprint");
        SecretWriter.PreviewTypeProblems(_tempDir, new ConfigMergeFields { Method = ConnectionMethod.WebSocket }, fullWrite)
            .Select(p => p.Key).Should().Equal("Jenkins:ControllerCertThumbprint");
    }

    [Fact]
    public void WriteConfig_fresh_install_writes_only_what_it_was_given()
    {
        // Missing keys read as the release default, so a later release's default reaches this install too (#190).
        SecretWriter.WriteConfig(_tempDir, "fresh-secret", SecretMode.Unprotected,
            "https://jenkins:8443", "agent-x", @"C:\jdk");

        var root = ReadConfig().RootElement;

        root.EnumerateObject().Select(p => p.Name).Should().BeEquivalentTo(
            ConfigKeys.Schema, ConfigKeys.Version, "Url", "AgentName", "Secret", "Jvm");
        root.GetProperty(ConfigKeys.Schema).GetString().Should().Be(ConfigKeys.SchemaUrl);
        root.GetProperty("Secret").GetString().Should().Be("fresh-secret");
        root.GetProperty("Url").GetString().Should().Be("https://jenkins:8443");
        root.GetProperty("AgentName").GetString().Should().Be("agent-x");

        var bound = TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)));
        bound.Environment.Sanitize.Should().BeTrue("default is deny-by-default");
        bound.Inbound.SecretViaFile.Should().BeTrue("default keeps the secret off argv");
    }

    [Fact]
    public void WriteConfig_fresh_install_output_binds_and_needs_no_further_reconcile()
    {
        // A fresh write is already in the current layout: a follow-up NormalizeConfig must be a no-op
        // (nothing upgraded, nothing removed), proving the writer and the upgrade path agree.
        SecretWriter.WriteConfig(_tempDir, "secret", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        var (upgraded, removed) = SecretWriter.NormalizeConfig(_tempDir);

        upgraded.Should().BeFalse("a fresh write is already version 2");
        removed.Should().BeEmpty("fresh install emitted no keys outside the schema");
    }

    [Fact]
    public void SetDataDirectory_sets_field_and_preserves_other_fields_and_groups()
    {
        Seed("""{ "Version": 2, "Url": "https://j:8443", "Secret": "keep", "Remoting": { "Arguments": ["-x"] }, "Telemetry": { "Enabled": true } }""");

        SecretWriter.SetDataDirectory(_tempDir, @"C:\ProgramData\JenkinsAsService");

        var root = Config();
        root.GetProperty("Folders").GetProperty("Data").GetString().Should().Be(@"C:\ProgramData\JenkinsAsService");
        root.GetProperty("Secret").GetString().Should().Be("keep", "the secret must be untouched");
        root.GetProperty("Remoting").GetProperty("Arguments")[0].GetString().Should().Be("-x");
        root.GetProperty("Telemetry").GetProperty("Enabled").GetBoolean().Should().BeTrue("other groups survive");
    }

    [Fact]
    public void SetDataDirectory_creates_the_group_when_file_absent()
    {
        SecretWriter.SetDataDirectory(_tempDir, @"C:\Data");

        Config().GetProperty("Folders").GetProperty("Data").GetString().Should().Be(@"C:\Data");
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
