// Copyright (c) 2024 All rights reserved
using System.Text.Json;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// How the writer handles the agent trust-store / proxy settings (#128, #129) and the protected proxy password
/// (#122): fresh-install defaults versus upgrade safety, protection at rest, and preservation across writes.
/// </summary>
public sealed class SecretWriterAgentNetworkTests : IDisposable
{
    private const string Url = "https://jenkins:8443";
    private const string Sentinel = "S3ntinel-Pr0xy-Pa55";
    private readonly string _tempDir;

    public SecretWriterAgentNetworkTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "JAS_Net_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private string ConfigPath => Path.Combine(_tempDir, "appsettings.json");

    private JsonElement Jenkins() =>
        JsonDocument.Parse(File.ReadAllText(ConfigPath)).RootElement.GetProperty("Jenkins");

    private void Seed(string json) => File.WriteAllText(ConfigPath, json);

    // ─── Fresh install vs upgrade ───────────────────────────────────────

    [Fact]
    public void A_fresh_config_turns_both_agent_settings_on()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, Url, null, null);

        var agent = Jenkins().GetProperty("Agent");
        agent.GetProperty("UseWindowsTrustStore").GetBoolean().Should().BeTrue();
        agent.GetProperty("UseConnectionProxy").GetBoolean().Should().BeTrue();
        agent.GetProperty("PassProxyCredentials").GetBoolean().Should().BeFalse("handing credentials to the agent JVM is opt-in, fresh installs included");
    }

    [Fact]
    public void A_full_write_keeps_an_operators_credentials_opt_in()
    {
        Seed("{\"Jenkins\":{\"Agent\":{\"PassProxyCredentials\":true},\"Secret\":{\"Value\":\"x\",\"Mode\":\"Unprotected\"}}}");

        SecretWriter.WriteConfig(_tempDir, "rotated", SecretMode.Unprotected, Url, null, null);

        Jenkins().GetProperty("Agent").GetProperty("PassProxyCredentials").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public void A_full_write_over_an_existing_config_without_the_keys_keeps_them_off()
    {
        Seed("{\"Jenkins\":{\"Connection\":{\"Url\":\"https://old:8443\"},\"Secret\":{\"Value\":\"x\",\"Mode\":\"Unprotected\"}}}");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, Url, null, null);

        var agent = Jenkins().GetProperty("Agent");
        agent.GetProperty("UseWindowsTrustStore").GetBoolean().Should().BeFalse("an existing install keeps its agent launch unchanged");
        agent.GetProperty("UseConnectionProxy").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public void Explicit_values_override_the_fresh_defaults()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, Url, null, null,
            optionalFields: new ConfigMergeFields { UseWindowsTrustStore = false, UseConnectionProxy = false });

        var agent = Jenkins().GetProperty("Agent");
        agent.GetProperty("UseWindowsTrustStore").GetBoolean().Should().BeFalse();
        agent.GetProperty("UseConnectionProxy").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public void Normalizing_an_upgraded_config_adds_the_keys_off()
    {
        Seed("{\"Jenkins\":{\"Connection\":{\"Url\":\"https://old:8443\"},\"Secret\":{\"Value\":\"x\",\"Mode\":\"Dpapi\"}}}");

        SecretWriter.NormalizeConfig(_tempDir);

        var j = Jenkins();
        j.GetProperty("Agent").GetProperty("UseWindowsTrustStore").GetBoolean().Should().BeFalse();
        j.GetProperty("Agent").GetProperty("UseConnectionProxy").GetBoolean().Should().BeFalse();
        j.GetProperty("Connection").GetProperty("ProxyUsername").GetString().Should().BeEmpty();
        j.GetProperty("Connection").GetProperty("ProxyPassword").GetString().Should().BeEmpty();
    }

    // ─── Preservation ───────────────────────────────────────────────────

    [Fact]
    public void A_full_write_preserves_the_proxy_settings()
    {
        Seed("{\"Jenkins\":{\"Connection\":{\"Url\":\"https://old:8443\",\"Proxy\":\"proxy:3128\",\"ProxyBypass\":\"*.corp\","
             + "\"ProxyUsername\":\"svc\",\"ProxyPassword\":\"stored\"},\"Secret\":{\"Value\":\"x\",\"Mode\":\"Unprotected\"}}}");

        SecretWriter.WriteConfig(_tempDir, "rotated", SecretMode.Unprotected, Url, null, null);

        var connection = Jenkins().GetProperty("Connection");
        connection.GetProperty("Proxy").GetString().Should().Be("proxy:3128", "rotating the secret used to drop the proxy");
        connection.GetProperty("ProxyBypass").GetString().Should().Be("*.corp");
        connection.GetProperty("ProxyUsername").GetString().Should().Be("svc");
        connection.GetProperty("ProxyPassword").GetString().Should().Be("stored");
    }

    // ─── Protection at rest ─────────────────────────────────────────────

    [Fact]
    public void A_merged_password_is_protected_with_the_files_secret_mode()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Dpapi, Url, null, null);

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields
        {
            Proxy = "proxy:3128", ProxyUsername = "svc", ProxyPassword = Sentinel
        });

        File.ReadAllText(ConfigPath).Should().NotContain(Sentinel);
        var stored = Jenkins().GetProperty("Connection").GetProperty("ProxyPassword").GetString()!;
        SecretResolver.ResolveValue(stored, SecretMode.Dpapi, DpapiScope.Machine, "test").Should().Be(Sentinel);
    }

    [Theory]
    [InlineData("direct")]
    [InlineData("none")]
    [InlineData("")] // the CLI turns "system" into this before it reaches the writer
    public void Moving_to_no_explicit_proxy_clears_the_stored_credentials(string proxy)
    {
        Seed("{\"Jenkins\":{\"Connection\":{\"Proxy\":\"http://p:3128\",\"ProxyUsername\":\"u\",\"ProxyPassword\":\"x\"},"
             + "\"Agent\":{\"PassProxyCredentials\":true},\"Secret\":{\"Value\":\"x\",\"Mode\":\"Unprotected\"}}}");

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { Proxy = proxy });

        var connection = Jenkins().GetProperty("Connection");
        connection.GetProperty("ProxyUsername").GetString().Should().BeEmpty();
        connection.GetProperty("ProxyPassword").GetString().Should().BeEmpty();
        Jenkins().GetProperty("Agent").GetProperty("PassProxyCredentials").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public void A_merged_password_is_refused_without_a_secret_mode_in_the_file()
    {
        Seed("{\"Jenkins\":{\"Connection\":{\"Url\":\"https://old:8443\"}}}");

        var act = () => SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { ProxyPassword = Sentinel });

        act.Should().Throw<InvalidOperationException>().WithMessage("*Secret:Mode*")
            .Which.Message.Should().NotContain(Sentinel);
        File.ReadAllText(ConfigPath).Should().NotContain(Sentinel, "nothing is written in clear text");
    }

    [Fact]
    public void A_full_write_with_a_password_protects_it_with_the_new_mode()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Dpapi, Url, null, null,
            optionalFields: new ConfigMergeFields { Proxy = "proxy:3128", ProxyUsername = "svc", ProxyPassword = Sentinel });

        File.ReadAllText(ConfigPath).Should().NotContain(Sentinel);
    }

    [Fact]
    public void Changing_the_secret_mode_reprotects_the_stored_password()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, Url, null, null,
            optionalFields: new ConfigMergeFields { Proxy = "proxy:3128", ProxyUsername = "svc", ProxyPassword = Sentinel });
        Jenkins().GetProperty("Connection").GetProperty("ProxyPassword").GetString().Should().Be(Sentinel);

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Dpapi, Url, null, null);

        File.ReadAllText(ConfigPath).Should().NotContain(Sentinel);
        var stored = Jenkins().GetProperty("Connection").GetProperty("ProxyPassword").GetString()!;
        SecretResolver.ResolveValue(stored, SecretMode.Dpapi, DpapiScope.Machine, "test").Should().Be(Sentinel);
    }

    [Fact]
    public void A_stored_password_that_cannot_be_read_fails_a_mode_change_instead_of_going_stale()
    {
        Seed("{\"Jenkins\":{\"Connection\":{\"Url\":\"https://old:8443\",\"ProxyUsername\":\"svc\",\"ProxyPassword\":\"not-base64!!\"},"
             + "\"Secret\":{\"Value\":\"x\",\"Mode\":\"Dpapi\"}}}");

        var act = () => SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, Url, null, null);

        act.Should().Throw<InvalidOperationException>().WithMessage("*Connection:ProxyPassword*--proxy-password-env*");
    }

    [Fact]
    public void The_merge_record_never_prints_the_password()
    {
        new ConfigMergeFields { ProxyPassword = Sentinel }.ToString().Should().NotContain(Sentinel);
    }
}
