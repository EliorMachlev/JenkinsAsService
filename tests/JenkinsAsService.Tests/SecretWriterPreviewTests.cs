// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// <see cref="SecretWriter.PreviewSettings"/>: the settings a full write or a merge would leave, worked out in memory
/// with the writer's own rules, which update-secret judges its cross-field rules against before writing.
/// </summary>
public class SecretWriterPreviewTests : IDisposable
{
    private const string Sentinel = "s3cr3t-SENTINEL";
    private readonly TempDirectory _tempDir = new("JAS_Preview_");

    public void Dispose() => _tempDir.Dispose();

    private string ConfigPath => SecretWriter.ConfigPath(_tempDir);

    private void WriteFile(string json) => File.WriteAllText(ConfigPath, json);

    private const string ExistingConfig = """
        {
          "Jenkins": {
            "Connection": {
              "Method": "Auto",
              "Tunnel": "tunnel.example:50000",
              "Proxy": "proxy.example:8080",
              "ProxyUsername": "agent",
              "ProxyPassword": "stored-form",
              "WebSocketHeaders": "stored-headers"
            },
            "Agent": { "PassProxyCredentials": true }
          }
        }
        """;

    [Fact]
    public void A_merge_previews_the_supplied_values_over_the_file_and_writes_nothing()
    {
        WriteFile(ExistingConfig);
        var before = File.ReadAllText(ConfigPath);

        var settings = SecretWriter.PreviewSettings(_tempDir,
            new ConfigMergeFields { Method = ConnectionMethod.WebSocket, ProxyPassword = Sentinel }, fullWrite: false);

        settings.Connection.Method.Should().Be(ConnectionMethod.WebSocket);
        settings.Connection.Tunnel.Should().Be("tunnel.example:50000");
        settings.Connection.ProxyUsername.Should().Be("agent");
        settings.Connection.ProxyPassword.Should().NotBeNullOrWhiteSpace().And.NotContain(Sentinel);
        File.ReadAllText(ConfigPath).Should().Be(before);
    }

    [Fact]
    public void A_switch_to_direct_previews_the_stored_proxy_credentials_cleared()
    {
        WriteFile(ExistingConfig);

        var settings = SecretWriter.PreviewSettings(_tempDir, new ConfigMergeFields { Proxy = "direct" }, fullWrite: false);

        settings.Connection.ProxyUsername.Should().BeEmpty();
        settings.Connection.ProxyPassword.Should().BeEmpty();
        settings.Agent.PassProxyCredentials.Should().BeFalse();
    }

    [Fact]
    public void A_cleared_protected_value_previews_empty()
    {
        WriteFile(ExistingConfig);

        var settings = SecretWriter.PreviewSettings(_tempDir, new ConfigMergeFields { WebSocketHeaders = "" }, fullWrite: true);

        settings.Connection.WebSocketHeaders.Should().BeEmpty();
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public void Only_a_full_write_gives_a_missing_config_the_fresh_install_defaults(bool fullWrite, bool freshDefaults)
    {
        var settings = SecretWriter.PreviewSettings(_tempDir, new ConfigMergeFields(), fullWrite);

        settings.Agent.UseWindowsTrustStore.Should().Be(freshDefaults && SecretWriter.FreshInstallUseWindowsTrustStore);
        settings.Agent.UseConnectionProxy.Should().Be(freshDefaults && SecretWriter.FreshInstallUseConnectionProxy);
        settings.Agent.Encoding.Should().Be(freshDefaults ? SecretWriter.NewConfigEncoding : "");
        File.Exists(ConfigPath).Should().BeFalse();
    }

    [Fact]
    public void A_full_write_over_an_existing_config_keeps_the_defaults_it_was_written_with()
    {
        WriteFile("""{ "Jenkins": { "Connection": { "Url": "https://jenkins.example" } } }""");

        var settings = SecretWriter.PreviewSettings(_tempDir, new ConfigMergeFields(), fullWrite: true);

        settings.Agent.UseWindowsTrustStore.Should().Be(new AgentSettings().UseWindowsTrustStore);
    }

    [Fact]
    public void A_corrupt_file_previews_as_no_config_at_all_and_is_reported_as_unreadable()
    {
        WriteFile("{ not json");

        var settings = SecretWriter.PreviewSettings(_tempDir, new ConfigMergeFields(), fullWrite: true);

        settings.Agent.UseWindowsTrustStore.Should().Be(SecretWriter.FreshInstallUseWindowsTrustStore);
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
    [InlineData("{ \"Jenkins\": \"s3cr3t-value\" }", "section of the config file")]
    [InlineData("{ \"Jenkins\": {}, \"Jenkins\": { \"Secret\": { \"Value\": \"s3cr3t-value\" } } }", "could not be parsed")]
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
              "Jenkins": {
                "Connection": { "Tunnel": "tunnel.example:50000" },
                "Logging": { "RetainedLogs": "many" }
              }
            }
            """);

        var settings = SecretWriter.PreviewSettings(_tempDir, new ConfigMergeFields(), fullWrite: false);

        settings.Connection.Tunnel.Should().Be("tunnel.example:50000");
        settings.Logging.RetainedLogs.Should().Be(LoggingSettings.DefaultRetainedLogs);
        // Previewed at its default only so the other rules can be judged: the write is refused on it first.
        SecretWriter.PreviewTypeProblems(_tempDir, new ConfigMergeFields(), fullWrite: false)
            .Should().ContainSingle(p => p.Key == ConfigKeys.Section + ":" + ConfigKeys.Logging.RetainedLogsPath);
    }
}
