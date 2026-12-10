// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Each <see cref="ProtectedSetting"/> reads the stored value and the merged plaintext of its own key, so the
/// resolver, the writer and <c>purge</c> can treat every protected setting alike.
/// </summary>
public class ProtectedSettingTests
{
    public static TheoryData<string> Keys() => new(ProtectedSetting.All.Select(s => s.Key));

    private static ProtectedSetting Setting(string key) => ProtectedSetting.All.Single(s => s.Key == key);

    [Theory]
    [MemberData(nameof(Keys))]
    public void The_stored_value_is_the_connection_property_named_by_the_key(string key)
    {
        var connection = new ConnectionSettings();
        foreach (var other in ProtectedSetting.All)
        {
            typeof(ConnectionSettings).GetProperty(other.Key)!.SetValue(connection, "stored-" + other.Key);
        }

        Setting(key).StoredValue(connection).Should().Be("stored-" + key);
    }

    [Theory]
    [MemberData(nameof(Keys))]
    public void The_supplied_value_is_the_merge_field_named_by_the_key(string key)
    {
        var fields = new ConfigMergeFields();
        foreach (var other in ProtectedSetting.All)
        {
            typeof(ConfigMergeFields).GetProperty(other.Key)!.SetValue(fields, "plain-" + other.Key);
        }

        Setting(key).SuppliedValue(fields).Should().Be("plain-" + key);
        Setting(key).SuppliedValue(new ConfigMergeFields()).Should().BeNull("an unset field leaves the setting unchanged");
    }

    [Theory]
    [MemberData(nameof(Keys))]
    public void Each_setting_is_resolved_from_its_own_stored_value(string key)
    {
        var settings = new ServiceSettings { Secret = new() { Mode = SecretMode.Unprotected } };
        foreach (var other in ProtectedSetting.All)
        {
            typeof(ConnectionSettings).GetProperty(other.Key)!.SetValue(settings.Connection, "plain-" + other.Key);
        }

        new SecretResolver().ResolveProtected(settings, Setting(key)).Should().Be("plain-" + key);
    }

    [Fact]
    public void Each_setting_has_its_own_path_and_store_names()
    {
        ProtectedSetting.All.Select(s => s.Path).Should().OnlyHaveUniqueItems();
        ProtectedSetting.All.Select(s => s.EnvironmentVariable).Should().OnlyHaveUniqueItems();
        ProtectedSetting.All.Select(s => s.CredentialTarget).Should().OnlyHaveUniqueItems();
        ProtectedSetting.All.Should().OnlyContain(s => s.Path == $"{ConfigKeys.Connection.Name}:{s.Key}");
    }
}
