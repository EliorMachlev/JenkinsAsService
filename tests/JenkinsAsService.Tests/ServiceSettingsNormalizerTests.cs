// Copyright (c) 2024 All rights reserved
using System.Text.Json.Nodes;
using FluentAssertions;
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService.Tests;

public class ServiceSettingsNormalizerTests
{
    private static JsonObject Merged(string existing) =>
        JsonNode.Parse(ServiceSettingsNormalizer.NormalizeJson(existing).mergedJson)!.AsObject();

    [Fact]
    public void Adds_missing_leaf_with_its_default_value()
    {
        const string existing = """{"Jenkins":{"Connection":{"Url":"https://j:8443"}}}""";

        var (_, added, _) = ServiceSettingsNormalizer.NormalizeJson(existing);

        added.Should().Contain("Jenkins:Connection:Method");
        Merged(existing)["Jenkins"]!["Connection"]!["Method"]!.GetValue<string>().Should().Be("Auto");
    }

    [Fact]
    public void Adds_missing_whole_section()
    {
        const string existing = """{"Jenkins":{"Secret":{"Value":"s"}}}""";

        var (_, added, _) = ServiceSettingsNormalizer.NormalizeJson(existing);

        added.Should().Contain("Telemetry:ServiceName");
        Merged(existing)["Telemetry"]!["ServiceName"]!.GetValue<string>().Should().Be("JenkinsAsService");
    }

    [Fact]
    public void Preserves_existing_in_schema_value()
    {
        const string existing = """{"Jenkins":{"Secret":{"Value":"keep-me","Mode":"Tpm"}}}""";

        var merged = Merged(existing);

        merged["Jenkins"]!["Secret"]!["Value"]!.GetValue<string>().Should().Be("keep-me");
        merged["Jenkins"]!["Secret"]!["Mode"]!.GetValue<string>().Should().Be("Tpm");
    }

    [Fact]
    public void Keys_spelled_in_another_case_keep_their_values_under_the_schema_spelling()
    {
        // The configuration binder is case-insensitive, so these are the settings the service runs with.
        const string existing = """{"jenkins":{"connection":{"URL":"https://j:8443"},"SECRET":{"value":"keep-me"}}}""";

        var (_, added, removed) = ServiceSettingsNormalizer.NormalizeJson(existing);
        var merged = Merged(existing);

        merged["Jenkins"]!["Connection"]!["Url"]!.GetValue<string>().Should().Be("https://j:8443");
        merged["Jenkins"]!["Secret"]!["Value"]!.GetValue<string>().Should().Be("keep-me");
        merged.ContainsKey("jenkins").Should().BeFalse("the key is canonicalised, not duplicated");
        added.Should().NotContain(["Jenkins:Connection:Url", "Jenkins:Secret:Value"]);
        removed.Should().BeEmpty();
    }

    [Fact]
    public void An_exact_spelling_wins_over_a_variant_which_is_pruned()
    {
        const string existing = """{"Jenkins":{"Connection":{"url":"https://old:8443","Url":"https://new:8443"}}}""";

        var (_, _, removed) = ServiceSettingsNormalizer.NormalizeJson(existing);

        Merged(existing)["Jenkins"]!["Connection"]!["Url"]!.GetValue<string>().Should().Be("https://new:8443");
        removed.Should().Equal("Jenkins:Connection:url");
    }

    [Fact]
    public void Prunes_unknown_key_within_a_known_section()
    {
        const string existing = """{"Jenkins":{"Secret":{"Value":"s","LegacyFlag":true}}}""";

        var (_, _, removed) = ServiceSettingsNormalizer.NormalizeJson(existing);

        removed.Should().Contain("Jenkins:Secret:LegacyFlag");
        Merged(existing)["Jenkins"]!["Secret"]!.AsObject().ContainsKey("LegacyFlag").Should().BeFalse();
    }

    [Fact]
    public void Prunes_unknown_top_level_section()
    {
        const string existing = """{"Jenkins":{"Secret":{"Value":"s"}},"Serilog":{"MinimumLevel":"Debug"}}""";

        var (_, _, removed) = ServiceSettingsNormalizer.NormalizeJson(existing);

        removed.Should().Contain("Serilog");
        Merged(existing).ContainsKey("Serilog").Should().BeFalse();
        Merged(existing).ContainsKey("Jenkins").Should().BeTrue();
    }

    [Fact]
    public void No_changes_when_already_schema_shaped()
    {
        // A full, in-schema config (built by normalizing an empty doc) must reconcile to no changes.
        var full = ServiceSettingsNormalizer.NormalizeJson("{}").mergedJson;

        var (_, added, removed) = ServiceSettingsNormalizer.NormalizeJson(full);

        added.Should().BeEmpty();
        removed.Should().BeEmpty();
    }

    [Fact]
    public void Shipped_appsettings_reconciles_to_no_changes()
    {
        var shipped = File.ReadAllText(FindShipped());

        var (_, added, removed) = ServiceSettingsNormalizer.NormalizeJson(shipped);

        added.Should().BeEmpty("the shipped appsettings.json must already equal the schema");
        removed.Should().BeEmpty("the shipped appsettings.json must not carry keys outside the schema");
    }

    // Keys match (above); so must values. The POCO is the one source of the defaults, and the shipped file differs
    // from it only where a new configuration is meant to: Agent:Encoding.
    [Fact]
    public void Shipped_appsettings_holds_the_POCO_defaults()
    {
        var shipped = new ConfigurationBuilder().AddJsonFile(FindShipped()).Build()
            .GetSection(ConfigKeys.Section).Get<ServiceSettings>();

        var expected = new ServiceSettings();
        expected.Agent.Encoding = SecretWriter.NewConfigEncoding;
        shipped.Should().BeEquivalentTo(expected);
    }

    [Fact]
    public void Invalid_json_is_a_no_op()
    {
        const string existing = "{ not json";

        var (mergedJson, added, removed) = ServiceSettingsNormalizer.NormalizeJson(existing);

        mergedJson.Should().Be(existing);
        added.Should().BeEmpty();
        removed.Should().BeEmpty();
    }

    [Fact]
    public void Top_level_array_is_a_no_op()
    {
        const string existing = "[]";

        var (mergedJson, added, removed) = ServiceSettingsNormalizer.NormalizeJson(existing);

        mergedJson.Should().Be(existing);
        added.Should().BeEmpty();
        removed.Should().BeEmpty();
    }

    private static string FindShipped()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "src", "JenkinsAsService", "appsettings.json");
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException("shipped appsettings.json not found from test base dir");
    }

    // Issue #82 acceptance: an install predating the setting must gain it at Full on upgrade, and an
    // operator who already chose a level must keep it. The normalizer is schema-driven so both fall out of
    // the POCO, but that is exactly why they are asserted - the day the key is renamed on one side only,
    // an upgrade silently resets every agent to Full and nothing else would notice.
    [Fact]
    public void Upgrade_adds_the_mitigation_level_at_its_default_when_absent()
    {
        const string existing = """
            { "Jenkins": { "Hardening": { "SanitizeEnvironment": true } } }
            """;

        var (_, added, _) = ServiceSettingsNormalizer.NormalizeJson(existing);

        added.Should().Contain("Jenkins:Hardening:ProcessMitigations");
        Merged(existing)["Jenkins"]!["Hardening"]!["ProcessMitigations"]!.GetValue<string>().Should().Be("111");
    }

    [Fact]
    public void Upgrade_preserves_an_explicitly_chosen_mitigation_level()
    {
        const string existing = """
            { "Jenkins": { "Hardening": { "ProcessMitigations": "101" } } }
            """;

        var (_, added, _) = ServiceSettingsNormalizer.NormalizeJson(existing);

        added.Should().NotContain("Jenkins:Hardening:ProcessMitigations");
        Merged(existing)["Jenkins"]!["Hardening"]!["ProcessMitigations"]!.GetValue<string>()
            .Should().Be("101");
    }
}
