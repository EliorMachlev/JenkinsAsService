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
    private readonly TempDirectory _tempDir = new("JAS_Net_");

    public void Dispose() => _tempDir.Dispose();

    private string ConfigPath => Path.Combine(_tempDir, "appsettings.json");

    private JsonElement Config() =>
        JsonDocument.Parse(File.ReadAllText(ConfigPath)).RootElement;

    private void Seed(string json) => File.WriteAllText(ConfigPath, json);

    private ServiceSettings Bound() => TestSettings.Bind(File.ReadAllText(ConfigPath));

    private JsonElement Proxy() => Config().GetProperty("Proxy");

    private static string V2(string body) => "{\"Version\":2," + body + "}";

    // ─── Defaults ───────────────────────────────────────────────────────

    [Fact]
    public void A_fresh_config_leaves_the_agent_network_keys_out_so_they_read_as_the_release_defaults()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, Url, null, null);

        Config().TryGetProperty("TrustStore", out _).Should().BeFalse();
        Config().TryGetProperty("Proxy", out _).Should().BeFalse();
        var settings = Bound();
        settings.TrustStore.EffectiveType.Should().Be(TrustStoreSettings.DefaultType);
        settings.Proxy.ForAgent.Should().BeTrue();
        settings.Proxy.PassCredentials.Should().BeFalse("handing credentials to the agent JVM is opt-in, fresh installs included");
    }

    [Fact]
    public void A_full_write_keeps_an_operators_credentials_opt_in()
    {
        Seed(V2("\"Secret\":\"x\",\"Proxy\":{\"PassCredentials\":true}"));

        SecretWriter.WriteConfig(_tempDir, "rotated", SecretMode.Unprotected, Url, null, null);

        Proxy().GetProperty("PassCredentials").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public void Explicit_values_override_the_defaults()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, Url, null, null,
            optionalFields: new ConfigMergeFields { TrustStoreType = SettingValues.Off, UseConnectionProxy = false });

        Config().GetProperty("TrustStore").GetProperty("Type").GetString().Should().Be("Off");
        Proxy().GetProperty("ForAgent").GetBoolean().Should().BeFalse();
    }

    [Theory]
    [InlineData("true", "Windows-ROOT")]
    [InlineData("false", "Off")]
    public void Normalizing_a_version_1_config_maps_the_trust_store_switch_to_a_type(string value, string type)
    {
        Seed("{\"Jenkins\":{\"Connection\":{\"Url\":\"https://old:8443\"},\"Agent\":{\"UseWindowsTrustStore\":" + value
             + ",\"UseConnectionProxy\":false},\"Secret\":{\"Value\":\"x\",\"Mode\":\"Dpapi\"}}}");

        SecretWriter.NormalizeConfig(_tempDir);

        Config().GetProperty("TrustStore").GetProperty("Type").GetString().Should().Be(type);
        Proxy().GetProperty("ForAgent").GetBoolean().Should().BeFalse();
        Config().GetProperty("Secret").GetString().Should().Be("dpapi:x");
    }

    // ─── Preservation ───────────────────────────────────────────────────

    [Fact]
    public void A_full_write_preserves_the_proxy_settings()
    {
        Seed(V2("\"Url\":\"https://old:8443\",\"Secret\":\"x\",\"Proxy\":{\"Url\":\"proxy:3128\",\"Bypass\":[\"*.corp\"],"
             + "\"Username\":\"svc\",\"Password\":\"stored\"}"));

        SecretWriter.WriteConfig(_tempDir, "rotated", SecretMode.Unprotected, Url, null, null);

        var proxy = Proxy();
        proxy.GetProperty("Url").GetString().Should().Be("proxy:3128", "rotating the secret used to drop the proxy");
        proxy.GetProperty("Bypass")[0].GetString().Should().Be("*.corp");
        proxy.GetProperty("Username").GetString().Should().Be("svc");
        proxy.GetProperty("Password").GetString().Should().Be("stored");
    }

    // ─── Protection at rest ─────────────────────────────────────────────

    [Fact]
    public void A_merged_password_is_protected_like_the_agent_secret()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Dpapi, Url, null, null);

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields
        {
            Proxy = "proxy:3128", ProxyUsername = "svc", ProxyPassword = Sentinel
        });

        File.ReadAllText(ConfigPath).Should().NotContain(Sentinel);
        var stored = SecretReference.Parse(Proxy().GetProperty("Password").GetString());
        stored.Mode.Should().Be(SecretMode.Dpapi);
        SecretResolver.ResolveValue(stored.Payload, stored.Mode, stored.Scope, "test").Should().Be(Sentinel);
    }

    [Fact]
    public void A_merged_password_follows_the_protection_of_an_unprotected_agent_secret()
    {
        Seed(V2("\"Url\":\"https://old:8443\",\"Secret\":\"x\""));

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { Proxy = "proxy:3128", ProxyUsername = "svc", ProxyPassword = "env:LOOKS" });

        Proxy().GetProperty("Password").GetString().Should().Be("plain:env:LOOKS",
            "a plaintext that starts like a scheme is marked as plain so it is not read as a pointer");
    }

    [Theory]
    [InlineData("direct")]
    [InlineData("none")]
    [InlineData("")] // the CLI turns "system" into this before it reaches the writer
    public void Moving_to_no_explicit_proxy_clears_the_stored_credentials(string proxy)
    {
        Seed(V2("\"Secret\":\"x\",\"Proxy\":{\"Url\":\"http://p:3128\",\"Username\":\"u\",\"Password\":\"x\",\"PassCredentials\":true}"));

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { Proxy = proxy });

        var settings = Bound();
        settings.Proxy.Username.Should().BeEmpty();
        settings.Proxy.Password.Should().BeEmpty();
        settings.Proxy.PassCredentials.Should().BeFalse();
    }

    [Fact]
    public void A_cleared_password_is_removed_rather_than_protected()
    {
        // As for the other protected settings: nothing is left to resolve. Protected, the empty value was a pointer
        // in this mode, to a variable that setting it empty had removed, so the service could not start.
        Seed(V2("\"Secret\":\"env:VAR\",\"Proxy\":{\"Url\":\"http://p:3128\",\"Username\":\"u\",\"Password\":\"x\"}"));

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { ProxyPassword = "" });

        Proxy().TryGetProperty("Password", out _).Should().BeFalse();
    }

    [Fact]
    public void A_full_write_with_a_password_protects_it_with_the_new_mode()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Dpapi, Url, null, null,
            optionalFields: new ConfigMergeFields { Proxy = "proxy:3128", ProxyUsername = "svc", ProxyPassword = Sentinel });

        File.ReadAllText(ConfigPath).Should().NotContain(Sentinel);
        var stored = SecretReference.Parse(Proxy().GetProperty("Password").GetString());
        stored.Mode.Should().Be(SecretMode.Dpapi);
        SecretResolver.ResolveValue(stored.Payload, stored.Mode, stored.Scope, "test").Should().Be(Sentinel);
    }

    [Fact]
    public void A_move_to_direct_does_not_need_the_stored_password_to_be_readable()
    {
        // Unreadable under the old mode, but this write discards it: nothing is left to reprotect.
        Seed(V2("\"Url\":\"https://old:8443\",\"Secret\":\"dpapi:x\",\"Proxy\":{\"Url\":\"proxy:3128\",\"Username\":\"svc\","
             + "\"Password\":\"dpapi:not-base64!!\"}"));

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, Url, null, null,
            optionalFields: new ConfigMergeFields { Proxy = "direct" });

        var settings = Bound();
        settings.Proxy.Username.Should().BeEmpty();
        settings.Proxy.Password.Should().BeEmpty();
    }

    [Fact]
    public void A_plaintext_password_is_protected_on_a_mode_change()
    {
        // No scheme reads as plaintext, so the stored value must be protected - not relabelled as ciphertext the
        // service cannot decrypt.
        Seed(V2("\"Url\":\"https://old:8443\",\"Secret\":\"x\",\"Proxy\":{\"Url\":\"proxy:3128\",\"Username\":\"svc\","
             + "\"Password\":\"" + Sentinel + "\"}"));

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Dpapi, Url, null, null);

        File.ReadAllText(ConfigPath).Should().NotContain(Sentinel);
        var stored = SecretReference.Parse(Proxy().GetProperty("Password").GetString());
        SecretResolver.ResolveValue(stored.Payload, stored.Mode, stored.Scope, "test").Should().Be(Sentinel);
    }

    [Theory]
    [InlineData(SecretMode.CredentialManager, DpapiScope.Machine, true)]
    [InlineData(SecretMode.Dpapi, DpapiScope.User, true)]
    [InlineData(SecretMode.Dpapi, DpapiScope.Machine, false)]
    [InlineData(SecretMode.Tpm, DpapiScope.Machine, false)]
    [InlineData(SecretMode.EnvironmentVariable, DpapiScope.Machine, false)]
    [InlineData(SecretMode.Unprotected, DpapiScope.Machine, false)]
    public void Only_per_identity_stores_are_identity_bound(SecretMode mode, DpapiScope scope, bool bound)
    {
        SecretWriter.IsIdentityBound(mode, scope).Should().Be(bound);
    }

    [Fact]
    public void An_identity_bound_password_the_writer_cannot_read_is_refused_even_under_the_same_mode()
    {
        // Same mode and scope, but user DPAPI is bound to whoever wrote it; this write may run as another account.
        Seed(V2("\"Url\":\"https://old:8443\",\"Secret\":\"dpapi-user:x\",\"Proxy\":{\"Url\":\"proxy:3128\",\"Username\":\"svc\","
             + "\"Password\":\"dpapi-user:not-base64!!\"}"));

        var act = () => SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Dpapi, Url, null, null, DpapiScope.User);

        act.Should().Throw<InvalidOperationException>().WithMessage($"*{ConfigKeys.Proxy.PasswordPath}*--proxy-password-env*");
    }

    [Theory]
    [InlineData("")]
    [InlineData("direct")]
    public void A_move_to_system_or_direct_clears_the_opt_in_even_when_the_same_write_sets_it(string proxy)
    {
        Seed(V2("\"Url\":\"https://old:8443\",\"Secret\":\"x\",\"Proxy\":{\"Url\":\"proxy:3128\"}"));

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { Proxy = proxy, PassProxyCredentials = true });

        Bound().Proxy.PassCredentials.Should().BeFalse();
    }

    [Fact]
    public void Changing_the_secret_mode_reprotects_the_stored_password()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, Url, null, null,
            optionalFields: new ConfigMergeFields { Proxy = "proxy:3128", ProxyUsername = "svc", ProxyPassword = Sentinel });
        Proxy().GetProperty("Password").GetString().Should().Be(Sentinel);

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Dpapi, Url, null, null);

        File.ReadAllText(ConfigPath).Should().NotContain(Sentinel);
        var stored = SecretReference.Parse(Proxy().GetProperty("Password").GetString());
        SecretResolver.ResolveValue(stored.Payload, stored.Mode, stored.Scope, "test").Should().Be(Sentinel);
    }

    [Fact]
    public void A_stored_password_that_cannot_be_read_fails_a_mode_change_instead_of_going_stale()
    {
        Seed(V2("\"Url\":\"https://old:8443\",\"Secret\":\"dpapi:x\",\"Proxy\":{\"Username\":\"svc\",\"Password\":\"dpapi:not-base64!!\"}"));

        var act = () => SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, Url, null, null);

        act.Should().Throw<InvalidOperationException>().WithMessage($"*{ConfigKeys.Proxy.PasswordPath}*--proxy-password-env*");
    }

    [Fact]
    public void The_merge_record_never_prints_the_password()
    {
        new ConfigMergeFields { ProxyPassword = Sentinel }.ToString().Should().NotContain(Sentinel);
    }
}
