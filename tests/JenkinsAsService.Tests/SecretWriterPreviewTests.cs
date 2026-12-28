// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// <see cref="SecretWriter.PreviewSettings"/>: the settings a full write or a merge would leave, worked out in memory
/// with the writer's own rules, which update-secret judges its cross-field rules against before writing.
/// </summary>
public sealed class SecretWriterPreviewTests : IDisposable
{
    private const string Sentinel = "s3cr3t-SENTINEL";
    private readonly TempDirectory _tempDir = new("JAS_Preview_");

    public void Dispose() => _tempDir.Dispose();

    private string ConfigPath => SecretWriter.ConfigPath(_tempDir);

    private void WriteFile(string json) => File.WriteAllText(ConfigPath, json);

    private const string ExistingConfig = """
        {
          "Version": 2,
          "Inbound": { "Method": "Auto", "Tunnel": "tunnel.example:50000", "WebSocketHeaders": "plain:stored-headers" },
          "Proxy": { "Url": "proxy.example:8080", "Username": "agent", "Password": "plain:stored-form", "PassCredentials": true }
        }
        """;

    [Fact]
    public void A_merge_previews_the_supplied_values_over_the_file_and_writes_nothing()
    {
        WriteFile(ExistingConfig);
        var before = File.ReadAllText(ConfigPath);

        var settings = SecretWriter.PreviewSettings(_tempDir,
            new ConfigMergeFields { Method = ConnectionMethod.WebSocket, ProxyPassword = Sentinel }, fullWrite: false);

        settings.Inbound.Method.Should().Be(ConnectionMethod.WebSocket);
        settings.Inbound.Tunnel.Should().Be("tunnel.example:50000");
        settings.Proxy.Username.Should().Be("agent");
        settings.Proxy.Password.Should().NotBeNullOrWhiteSpace().And.NotContain(Sentinel);
        File.ReadAllText(ConfigPath).Should().Be(before);
    }

    [Fact]
    public void A_switch_to_direct_previews_the_stored_proxy_credentials_cleared()
    {
        WriteFile(ExistingConfig);

        var settings = SecretWriter.PreviewSettings(_tempDir, new ConfigMergeFields { Proxy = "direct" }, fullWrite: false);

        settings.Proxy.Username.Should().BeEmpty();
        settings.Proxy.Password.Should().BeEmpty();
        settings.Proxy.PassCredentials.Should().BeFalse();
    }

    [Fact]
    public void A_cleared_protected_value_previews_empty()
    {
        WriteFile(ExistingConfig);

        var settings = SecretWriter.PreviewSettings(_tempDir, new ConfigMergeFields { WebSocketHeaders = "" }, fullWrite: true);

        settings.Inbound.WebSocketHeaders.Should().BeEmpty();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void A_missing_config_previews_as_the_release_defaults(bool fullWrite)
    {
        // A fresh install writes no default (#190), so a full write and a merge preview the same settings.
        var settings = SecretWriter.PreviewSettings(_tempDir, new ConfigMergeFields(), fullWrite);

        settings.Should().BeEquivalentTo(new ServiceSettings());
        settings.TrustStore.EffectiveType.Should().Be(TrustStoreSettings.DefaultType);
        settings.Proxy.ForAgent.Should().BeTrue();
        settings.Jvm.EffectiveEncoding.Should().Be(JvmSettings.DefaultEncoding);
        File.Exists(ConfigPath).Should().BeFalse();
    }

    [Theory]
    [InlineData("""{ "Version": 2, "Url": "https://jenkins.example", "TrustStore": { "Type": "Off" } }""")]
    [InlineData("""{ "Jenkins": { "Connection": { "Url": "https://jenkins.example" }, "Agent": { "UseWindowsTrustStore": false } } }""")]
    public void A_full_write_over_an_existing_config_keeps_the_trust_store_it_was_written_with(string existing)
    {
        WriteFile(existing);

        var settings = SecretWriter.PreviewSettings(_tempDir, new ConfigMergeFields(), fullWrite: true);

        settings.TrustStore.Type.Should().Be(SettingValues.Off);
    }

    [Fact]
    public void A_corrupt_file_previews_as_no_config_at_all_and_is_reported_as_unreadable()
    {
        WriteFile("{ not json");

        var settings = SecretWriter.PreviewSettings(_tempDir, new ConfigMergeFields(), fullWrite: true);

        settings.Should().BeEquivalentTo(new ServiceSettings());
        // The preview never throws, but the write is refused on the file first (CheckTypesBeforeWrite).
        SecretWriter.ConfigReadProblem(_tempDir).Should().Contain(ConfigPath).And.Contain("could not be parsed");
    }

    [Theory]
    [InlineData("{ // a comment\n \"Jenkins\": { \"Connection\": { \"Url\": \"https://jenkins.example:8443\" }, }, }")]
    [InlineData("")]
    [InlineData("  \r\n ")]
    public void A_file_the_service_itself_reads_is_no_read_problem(string content)
    {
        WriteFile(content);

        SecretWriter.ConfigReadProblem(_tempDir).Should().BeNull();
    }

    [Theory]
    [InlineData("{ \"Jenkins\": { \"Secret\": { \"Value\": \"s3cr3t-value\" ", "could not be parsed")]
    [InlineData("[ \"s3cr3t-value\" ]", "does not hold a JSON object")]
    [InlineData("{ \"Version\": 2, \"Proxy\": \"s3cr3t-value\" }", "group of the config file")]
    [InlineData("{ \"Jenkins\": {}, \"Jenkins\": { \"Secret\": { \"Value\": \"s3cr3t-value\" } } }", "could not be parsed")]
    [InlineData("{ \"Version\": 3, \"Url\": \"s3cr3t-value\" }", "declares format version 3")]
    [InlineData("{ \"Version\": 1, \"Jenkins\": { \"Secret\": { \"Value\": \"s3cr3t-value\" } } }", "declares format version 1")]
    [InlineData("{ \"Version\": \"s3cr3t-value\" }", "Version that is not a number")]
    public void A_file_no_write_can_start_from_is_named_but_its_content_never_echoed(string content, string reason)
    {
        WriteFile(content);

        var problem = SecretWriter.ConfigReadProblem(_tempDir);

        problem.Should().Contain(ConfigPath).And.Contain(reason).And.NotContain("s3cr3t-value");
    }

    [Fact]
    public void A_value_of_the_wrong_type_costs_only_its_own_section()
    {
        WriteFile("""
            {
              "Version": 2,
              "Inbound": { "Tunnel": "tunnel.example:50000" },
              "Logging": { "Retained": "many" }
            }
            """);

        var settings = SecretWriter.PreviewSettings(_tempDir, new ConfigMergeFields(), fullWrite: false);

        settings.Inbound.Tunnel.Should().Be("tunnel.example:50000");
        settings.Logging.Retained.Should().Be(LoggingSettings.DefaultRetained);
        // Previewed at its default only so the other rules can be judged: the write is refused on it first.
        SecretWriter.PreviewTypeProblems(_tempDir, new ConfigMergeFields(), fullWrite: false)
            .Should().ContainSingle(p => p.Key == ConfigKeys.Section + ":" + ConfigKeys.Logging.RetainedPath);
    }
}
