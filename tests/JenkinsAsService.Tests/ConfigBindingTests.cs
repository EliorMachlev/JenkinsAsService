// Copyright (c) 2024 All rights reserved

using FluentAssertions;
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService.Tests;

/// <summary>
/// Verifies the appsettings schema round-trips through <see cref="IConfiguration"/>
/// binding — the path production actually uses (<c>Configure&lt;ServiceSettings&gt;</c>) but which the
/// direct-construction unit tests never exercise, so an enum-name or sub-section typo would slip through.
/// </summary>
public class ConfigBindingTests
{
    private static ServiceSettings Bind(string json)
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(JenkinsConfigFile.Flatten(JenkinsConfigFile.Parse(json, out _)))
            .Build();

        var settings = new ServiceSettings();
        config.GetSection(ConfigKeys.Section).Bind(settings);
        return settings;
    }

    [Fact]
    public void FullNestedSectionBindsEverySubSectionAndEnum()
    {
        const string json = """
        {
          "Version": 2,
          "Url": "https://ci.example.com:8443",
          "AgentName": "node-1",
          "ControllerCertThumbprint": "AABB",
          "Secret": "dpapi-user:cipher",
          "Proxy": { "Url": "proxy.corp:3128", "Bypass": ["*.corp.local"] },
          "Inbound": { "Method": "Https", "SecretViaFile": false },
          "Jvm": { "Path": "C:/jdk/bin", "Arguments": ["-Xmx256m"] },
          "Remoting": { "Arguments": ["-noCertificateCheck"] },
          "Folders": { "Data": "D:/data" },
          "Environment": { "Sanitize": false, "Allowed": ["MAVEN_OPTS"] },
          "ExternalDllExeProtection": "BlockRemoteDlls, PreferSystem32Dlls",
          "Logging": { "Level": "Debug", "Compact": true, "Retained": 7 },
          "Recovery": { "MaxRetries": 5 },
          "OrphanCleanup": { "Enabled": false, "After": "0" }
        }
        """;

        var s = Bind(json);

        s.Url.Should().Be("https://ci.example.com:8443");
        s.Inbound.Method.Should().Be(ConnectionMethod.Https);
        s.AgentName.Should().Be("node-1");
        s.ControllerCertThumbprint.Should().Be("AABB");
        // Binding is by name and a typo is silent, so the proxy keys are asserted rather than assumed.
        s.Proxy.Url.Should().Be("proxy.corp:3128");
        s.Proxy.Bypass.Should().Equal("*.corp.local");
        s.Secret.Should().Be("dpapi-user:cipher");
        SecretReference.Parse(s.Secret).Mode.Should().Be(SecretMode.Dpapi);
        SecretReference.Parse(s.Secret).Scope.Should().Be(DpapiScope.User);
        SecretReference.Parse(s.Secret).Payload.Should().Be("cipher");
        s.Inbound.SecretViaFile.Should().BeFalse();
        s.Jvm.Path.Should().Be("C:/jdk/bin");
        s.Remoting.Arguments.Should().Equal("-noCertificateCheck");
        s.Jvm.Arguments.Should().Equal("-Xmx256m");
        s.Folders.Data.Should().Be("D:/data");
        s.Environment.Sanitize.Should().BeFalse();
        s.Environment.Allowed.Should().Equal("MAVEN_OPTS");
        s.ExternalDllExeProtection.Should().Be("BlockRemoteDlls, PreferSystem32Dlls");
        s.Logging.DebugMode.Should().BeTrue();
        s.Logging.Compact.Should().BeTrue();
        s.Logging.Retained.Should().Be(7);
        s.Recovery.MaxRetries.Should().Be(5);
        s.OrphanCleanup.Enabled.Should().BeFalse();
        s.OrphanCleanup.After.Should().Be(default(Duration));
    }

    [Fact]
    public void BlankEnumAndBoolValuesKeepThePocoDefaults()
    {
        // Mirrors the shipped appsettings.json, which leaves every optional key out.
        const string json = """
        {
          "Version": 2,
          "Url": "https://ci.example.com:8443",
          "Secret": "s"
        }
        """;

        var s = Bind(json);

        s.Inbound.Method.Should().Be(ConnectionMethod.Auto, "Auto is the POCO default when Method is absent");
        SecretReference.Parse(s.Secret).Mode.Should().Be(SecretMode.Unprotected);
        SecretReference.Parse(s.Secret).Scope.Should().Be(DpapiScope.Machine);
        s.Inbound.SecretViaFile.Should().BeTrue();
        s.Proxy.Url.Should().BeEmpty("an absent proxy means 'inherit the system proxy'");
        s.Proxy.Bypass.Should().BeEmpty();
        s.Logging.Retained.Should().Be(3);
        s.Recovery.MaxRetries.Should().Be(0);
        s.OrphanCleanup.Enabled.Should().BeTrue();
        s.OrphanCleanup.After.Should().Be(Duration.FromMinutes(6));
    }

    [Fact]
    public void ShippedAppsettingsJsonBindsWithoutError()
    {
        var shippedPath = RepoFiles.ShippedAppSettings;

        var config = new ConfigurationBuilder()
            .AddJenkinsConfigFile(shippedPath, optional: false)
            .Build();

        var settings = new ServiceSettings();
        var act = () => config.GetSection(ConfigKeys.Section).Bind(settings);

        act.Should().NotThrow("the shipped schema must bind cleanly to ServiceSettings");
        settings.Inbound.Method.Should().Be(ConnectionMethod.Auto);
        SecretReference.Parse(settings.Secret).Mode.Should().Be(SecretMode.Unprotected);
    }

    [Fact]
    public void GeneratedFullConfigBindsToServiceSettingsWithAllEnums()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "JAS_Bind_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        try
        {
            // Simulate the installer: WriteConfig then the merge CAs.
            // The scope comes from the full write: a merge may not relabel a Dpapi secret's scope.
            SecretWriter.WriteConfig(tempDir, "secret", SecretMode.Dpapi, "https://jenkins:8443", "agent-x", @"C:\jdk",
                DpapiScope.User);
            SecretWriter.MergeConfig(tempDir, new ConfigMergeFields
            {
                Method = ConnectionMethod.WebSocket,
                DpapiScope = DpapiScope.User,
                ViaFile = false,
                CustomArguments = "-noCertificateCheck",
                SanitizeEnvironment = false,
                AllowedEnvironmentVariables = "MAVEN_OPTS",
                DebugMode = true,
                CompactLog = true,
                RetainedLogs = 9,
                MaxRetries = 6
            });

            var config = new ConfigurationBuilder()
                .AddJenkinsConfigFile(Path.Combine(tempDir, ConfigKeys.FileName), optional: false)
                .Build();
            var settings = config.GetSection(ConfigKeys.Section).Get<ServiceSettings>()!;

            settings.Inbound.Method.Should().Be(ConnectionMethod.WebSocket);
            settings.AgentName.Should().Be("agent-x");
            SecretReference.Parse(settings.Secret).Mode.Should().Be(SecretMode.Dpapi);
            SecretReference.Parse(settings.Secret).Scope.Should().Be(DpapiScope.User);
            settings.Inbound.SecretViaFile.Should().BeFalse();
            settings.Remoting.Arguments.Should().Equal("-noCertificateCheck");
            settings.Environment.Sanitize.Should().BeFalse();
            settings.Environment.Allowed.Should().Equal("MAVEN_OPTS");
            settings.Logging.DebugMode.Should().BeTrue();
            settings.Logging.Compact.Should().BeTrue();
            settings.Logging.Retained.Should().Be(9);
            settings.Recovery.MaxRetries.Should().Be(6);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }
}
