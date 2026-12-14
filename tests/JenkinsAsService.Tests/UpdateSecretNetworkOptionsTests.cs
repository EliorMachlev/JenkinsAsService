// Copyright (c) 2024 All rights reserved
using System.Text.Json;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// The <c>update-secret</c> options for the agent trust store and proxy (#128, #129) and the proxy credentials
/// (#122): parsing, the unset rule, the cross-field credential rule before any write, and no echo of a credential.
/// </summary>
[Collection(ConsoleCollection.Name)]
public sealed class UpdateSecretNetworkOptionsTests : IDisposable
{
    private const string Sentinel = "S3ntinel-Pr0xy-Pa55";
    private readonly TempDirectory _tempDir = new("JAS_CLI_Net_");

    public void Dispose() => _tempDir.Dispose();

    private string ConfigPath => Path.Combine(_tempDir, "appsettings.json");

    private JsonElement Jenkins() =>
        JsonDocument.Parse(File.ReadAllText(ConfigPath)).RootElement.GetProperty("Jenkins");

    private void SeedDpapiConfig(string connectionExtra = "") =>
        File.WriteAllText(ConfigPath,
            "{\"Jenkins\":{\"Connection\":{\"Url\":\"https://jenkins:8443\"" + connectionExtra + "},"
            + "\"Secret\":{\"Value\":\"pre-written\",\"Mode\":\"Dpapi\",\"DpapiScope\":\"Machine\"}}}");

    private int Run(params string[] args) =>
        UpdateSecretCommand.Run(["update-secret", .. args], _tempDir, TestVerifiers.AlwaysReachable());

    private static (int Code, string Stderr) Capture(Func<int> action)
    {
        var stderr = new StringWriter();
        var stdout = new StringWriter();
        var originalError = Console.Error;
        var originalOut = Console.Out;
        Console.SetError(stderr);
        Console.SetOut(stdout);
        try
        {
            return (action(), stderr.ToString() + stdout);
        }
        finally
        {
            Console.SetError(originalError);
            Console.SetOut(originalOut);
        }
    }

    // ─── Parsing ────────────────────────────────────────────────────────

    [Theory]
    [InlineData("--windows-trust-store", "--w")]
    [InlineData("--use-connection-proxy", "--ucp")]
    [InlineData("--proxy", "--px")]
    [InlineData("--proxy-bypass", "--pb")]
    [InlineData("--proxy-username", "--pu")]
    [InlineData("--pass-proxy-credentials", "--ppc")]
    public void Each_option_has_its_alias(string option, string alias)
    {
        UpdateSecretOptions.Aliases.Resolve(alias).Should().Be(option);
    }

    [Theory]
    [InlineData("--p")]
    [InlineData("--pr")]
    [InlineData("--pro")]
    public void The_proxy_password_prefixes_are_not_aliases(string prefix)
    {
        UpdateSecretOptions.Aliases.Resolve(prefix).Should().Be(prefix);
    }

    [Theory]
    [InlineData(null, null)]
    [InlineData("", null)]
    [InlineData("  ", null)]
    [InlineData("1", true)]
    [InlineData("false", false)]
    [InlineData("0", false)]
    public void Optional_bool_treats_empty_as_unset(string? raw, bool? expected)
    {
        UpdateSecretOptions.ParseOptionalBool(raw).Should().Be(expected);
    }

    [Theory]
    [InlineData("", null)]
    [InlineData("system", "")]
    [InlineData("SYSTEM", "")]
    [InlineData("direct", "direct")]
    [InlineData("proxy:3128", "proxy:3128")]
    [InlineData(" http://proxy:3128 ", "http://proxy:3128")]
    public void Proxy_option_maps_keywords_and_addresses(string raw, string? expected)
    {
        var state = new UpdateSecretOptions.ParseState();
        UpdateSecretOptions.ParseProxyOption(state, "--proxy", raw).Should().Be(expected);
        state.Failed.Should().BeFalse();
    }

    [Theory]
    [InlineData(" ")]
    [InlineData("\t")]
    public void A_blank_proxy_is_refused_rather_than_read_as_unset(string raw)
    {
        var state = new UpdateSecretOptions.ParseState();
        UpdateSecretOptions.ParseProxyOption(state, "--proxy", raw).Should().BeNull();
        state.Failed.Should().BeTrue();
    }

    [Fact]
    public void A_proxy_with_credentials_in_it_is_refused_without_echoing_them()
    {
        var (code, output) = Capture(() => Run("--silent", "--merge", "--proxy", $"http://svc:{Sentinel}@proxy:3128"));

        code.Should().Be(1);
        output.Should().Contain("--proxy").And.NotContain(Sentinel);
    }

    [Theory]
    [InlineData("--proxy-password", "badä" + Sentinel)]
    [InlineData("--proxy-username", "us:er" + Sentinel)]
    public void A_rejected_credential_is_never_echoed(string option, string value)
    {
        SeedDpapiConfig();

        var (code, output) = Capture(() => Run("--silent", "--merge", option, value));

        code.Should().Be(1);
        output.Should().Contain(option).And.NotContain(Sentinel);
    }

    // ─── Merge (the installer's path) ───────────────────────────────────

    [Theory]
    [InlineData("none")]
    [InlineData("NONE")]
    public void The_bypass_list_is_emptied_by_none(string clear)
    {
        SeedDpapiConfig(",\"Proxy\":\"proxy:3128\",\"ProxyBypass\":\"*.corp\"");

        Run("--silent", "--merge", "--proxy-bypass", clear).Should().Be(0);

        Jenkins().GetProperty("Connection").GetProperty("ProxyBypass").GetString().Should().BeEmpty();
    }

    [Fact]
    public void An_empty_bypass_value_leaves_the_list_unchanged()
    {
        // The installer passes [JENKINS_PROXY_BYPASS] even when the property is unset.
        SeedDpapiConfig(",\"Proxy\":\"proxy:3128\",\"ProxyBypass\":\"*.corp\"");

        Run("--silent", "--merge", "--proxy-bypass", "").Should().Be(0);

        Jenkins().GetProperty("Connection").GetProperty("ProxyBypass").GetString().Should().Be("*.corp");
    }

    [Fact]
    public void Merge_writes_the_agent_settings_and_proxy()
    {
        SeedDpapiConfig();

        Run("--silent", "--merge", "--proxy", "proxy:3128", "--proxy-bypass", "*.corp",
            "--windows-trust-store", "0", "--use-connection-proxy", "1").Should().Be(0);

        var j = Jenkins();
        j.GetProperty("Connection").GetProperty("Proxy").GetString().Should().Be("proxy:3128");
        j.GetProperty("Connection").GetProperty("ProxyBypass").GetString().Should().Be("*.corp");
        j.GetProperty("Agent").GetProperty("UseWindowsTrustStore").GetBoolean().Should().BeFalse();
        j.GetProperty("Agent").GetProperty("UseConnectionProxy").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public void Empty_quoted_values_change_nothing()
    {
        // What WriteNetwork1/2 pass when every network property is unset.
        File.WriteAllText(ConfigPath,
            "{\"Jenkins\":{\"Connection\":{\"Proxy\":\"keep:1\"},\"Agent\":{\"UseWindowsTrustStore\":true,\"UseConnectionProxy\":true},"
            + "\"Secret\":{\"Value\":\"x\",\"Mode\":\"Dpapi\"}}}");

        Run("--silent", "--merge", "--proxy", "", "--proxy-bypass", "", "--use-connection-proxy", "",
            "--windows-trust-store", "", "--proxy-username", "", "--proxy-password", "").Should().Be(0);

        var j = Jenkins();
        j.GetProperty("Connection").GetProperty("Proxy").GetString().Should().Be("keep:1");
        j.GetProperty("Agent").GetProperty("UseWindowsTrustStore").GetBoolean().Should().BeTrue("empty is unset, not false");
        j.GetProperty("Agent").GetProperty("UseConnectionProxy").GetBoolean().Should().BeTrue();
        j.GetProperty("Connection").TryGetProperty("ProxyPassword", out _).Should().BeFalse();
    }

    [Fact]
    public void Merge_protects_the_proxy_password_with_the_configs_mode()
    {
        SeedDpapiConfig(",\"Proxy\":\"proxy:3128\"");

        Run("--silent", "--merge", "--proxy-username", "svc", "--proxy-password", Sentinel).Should().Be(0);

        File.ReadAllText(ConfigPath).Should().NotContain(Sentinel);
        var stored = Jenkins().GetProperty("Connection").GetProperty("ProxyPassword").GetString()!;
        SecretResolver.ResolveValue(stored, SecretMode.Dpapi, DpapiScope.Machine, "test").Should().Be(Sentinel);
    }

    [Fact]
    public void Password_from_an_environment_variable()
    {
        SeedDpapiConfig(",\"Proxy\":\"proxy:3128\"");
        var name = "JAS_TEST_PROXY_PW_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(name, Sentinel);
        try
        {
            Run("--silent", "--merge", "--proxy-username", "svc", "--proxy-password-env", name).Should().Be(0);
        }
        finally
        {
            Environment.SetEnvironmentVariable(name, null);
        }

        var stored = Jenkins().GetProperty("Connection").GetProperty("ProxyPassword").GetString()!;
        SecretResolver.ResolveValue(stored, SecretMode.Dpapi, DpapiScope.Machine, "test").Should().Be(Sentinel);
    }

    [Fact]
    public void An_empty_password_variable_fails_without_naming_it()
    {
        SeedDpapiConfig(",\"Proxy\":\"proxy:3128\"");
        var name = "JAS_TEST_UNSET_" + Guid.NewGuid().ToString("N")[..8];

        var (code, output) = Capture(() => Run("--silent", "--merge", "--proxy-username", "svc", "--proxy-password-env", name));

        code.Should().Be(1);
        output.Should().Contain("--proxy-password-env").And.NotContain(name);
    }

    [Fact]
    public void Password_and_password_env_together_are_refused()
    {
        // Everything else valid (proxy, user name, a set variable), so only the conflict can fail the run.
        SeedDpapiConfig(",\"Proxy\":\"proxy:3128\"");
        var before = File.ReadAllText(ConfigPath);
        var name = "JAS_TEST_PW_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(name, "Valid-Pa55");
        try
        {
            var (code, output) = Capture(() => Run("--silent", "--merge", "--proxy-username", "svc",
                "--proxy-password", Sentinel, "--proxy-password-env", name));

            code.Should().Be(1);
            output.Should().Contain("--proxy-password and --proxy-password-env are mutually exclusive")
                .And.NotContain(Sentinel).And.NotContain(name);
            File.ReadAllText(ConfigPath).Should().Be(before);
        }
        finally
        {
            Environment.SetEnvironmentVariable(name, null);
        }
    }

    [Fact]
    public void Credentials_without_an_explicit_proxy_are_refused_and_nothing_is_written()
    {
        SeedDpapiConfig();
        var before = File.ReadAllText(ConfigPath);

        var (code, output) = Capture(() => Run("--silent", "--merge", "--proxy-username", "svc", "--proxy-password", Sentinel));

        code.Should().Be(1);
        output.Should().Contain("explicit Connection:Proxy").And.NotContain(Sentinel);
        File.ReadAllText(ConfigPath).Should().Be(before);
    }

    [Fact]
    public void A_user_name_without_a_password_is_refused()
    {
        SeedDpapiConfig(",\"Proxy\":\"proxy:3128\"");

        var (code, output) = Capture(() => Run("--silent", "--merge", "--proxy-username", "svc"));

        code.Should().Be(1);
        output.Should().Contain("must be set together");
    }

    [Fact]
    public void The_proxy_and_credentials_can_arrive_in_the_same_merge()
    {
        SeedDpapiConfig();

        Run("--silent", "--merge", "--proxy", "proxy:3128", "--proxy-username", "svc", "--proxy-password", Sentinel)
            .Should().Be(0);

        Jenkins().GetProperty("Connection").GetProperty("ProxyUsername").GetString().Should().Be("svc");
    }

    [Theory]
    [InlineData("1", true)]
    [InlineData("", false)] // an unticked MSI checkbox: off, which is also the default
    public void Merge_writes_the_credentials_opt_in(string raw, bool expected)
    {
        SeedDpapiConfig();

        Run("--silent", "--merge", "--pass-proxy-credentials", raw).Should().Be(0);

        Jenkins().GetProperty("Agent").GetProperty("PassProxyCredentials").GetBoolean().Should().Be(expected);
    }

    // ─── Full silent write ──────────────────────────────────────────────

    [Fact]
    public void A_silent_full_write_applies_the_network_options()
    {
        Run("--silent", "--secret", "agent-secret", "--mode", "Dpapi", "--url", "https://jenkins:8443",
            "--proxy", "proxy:3128", "--proxy-username", "svc", "--proxy-password", Sentinel,
            "--windows-trust-store", "false").Should().Be(0);

        var j = Jenkins();
        j.GetProperty("Agent").GetProperty("UseWindowsTrustStore").GetBoolean().Should().BeFalse();
        j.GetProperty("Agent").GetProperty("UseConnectionProxy").GetBoolean().Should().BeTrue("fresh-install default");
        File.ReadAllText(ConfigPath).Should().NotContain(Sentinel);
    }
}
