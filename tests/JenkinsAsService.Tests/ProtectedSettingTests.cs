// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Each <see cref="ProtectedSetting"/> reads the stored value and the merged plaintext of its own key, so the
/// resolver, the writer and <c>purge</c> can treat every protected setting alike.
/// </summary>
public class ProtectedSettingTests
{
    public static TheoryData<string> Paths() => new(ProtectedSetting.All.Select(s => s.Path));

    private static ProtectedSetting Setting(string path) => ProtectedSetting.All.Single(s => s.Path == path);

    /// <summary>The <see cref="ConfigMergeFields"/> property that supplies each setting.</summary>
    private static string FieldName(ProtectedSetting setting) => setting.Path.Replace(":", "") switch
    {
        "ProxyPassword" => nameof(ConfigMergeFields.ProxyPassword),
        "InboundWebSocketHeaders" => nameof(ConfigMergeFields.WebSocketHeaders),
        "HttpAuthPassword" => nameof(ConfigMergeFields.HttpPassword),
        "TrustStorePassword" => nameof(ConfigMergeFields.TrustStorePassword),
        var other => throw new InvalidOperationException("No merge field for " + other),
    };

    /// <summary>Sets the bound property a <c>Group:Key</c> path names.</summary>
    private static void SetAtPath(ServiceSettings settings, string path, string value)
    {
        var parts = path.Split(':');
        var group = typeof(ServiceSettings).GetProperty(parts[0])!.GetValue(settings)!;
        group.GetType().GetProperty(parts[1])!.SetValue(group, value);
    }

    [Theory]
    [MemberData(nameof(Paths))]
    public void TheStoredValueIsTheSettingsPropertyNamedByThePath(string path)
    {
        var settings = new ServiceSettings();
        foreach (var other in ProtectedSetting.All)
        {
            SetAtPath(settings, other.Path, "stored-" + other.Path);
        }

        Setting(path).StoredValue(settings).Should().Be("stored-" + path);
    }

    [Theory]
    [MemberData(nameof(Paths))]
    public void TheSuppliedValueIsTheMergeFieldForTheSetting(string path)
    {
        var fields = new ConfigMergeFields();
        foreach (var other in ProtectedSetting.All)
        {
            typeof(ConfigMergeFields).GetProperty(FieldName(other))!.SetValue(fields, "plain-" + other.Path);
        }

        Setting(path).SuppliedValue(fields).Should().Be("plain-" + path);
        Setting(path).SuppliedValue(new ConfigMergeFields()).Should().BeNull("an unset field leaves the setting unchanged");
    }

    [Theory]
    [MemberData(nameof(Paths))]
    public void EachSettingIsResolvedFromItsOwnStoredValue(string path)
    {
        var settings = new ServiceSettings { Secret = "" };
        foreach (var other in ProtectedSetting.All)
        {
            SetAtPath(settings, other.Path, "plain-" + other.Path);
        }

        new SecretResolver().ResolveProtected(settings, Setting(path)).Should().Be("plain-" + path);
    }

    [Fact]
    public void EachSettingHasItsOwnPathAndStoreNames()
    {
        ProtectedSetting.All.Select(s => s.Path).Should().OnlyHaveUniqueItems();
        ProtectedSetting.All.Select(s => s.EnvironmentVariable).Should().OnlyHaveUniqueItems();
        ProtectedSetting.All.Select(s => s.CredentialTarget).Should().OnlyHaveUniqueItems();
        ProtectedSetting.All.Should().OnlyContain(s => s.Path.EndsWith(":" + s.Key, StringComparison.Ordinal));
    }
}
