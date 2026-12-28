// Copyright (c) 2024 All rights reserved
using System.Text.Json;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// SecretWriter builds the config path with Path.Join instead of Path.Combine (Combine drops everything
/// before a rooted later segment; Join never does). These pin that the switch changed nothing for the
/// inputs that actually occur: the base directory with or without a trailing separator, and empty.
/// </summary>
public sealed class SecretWriterConfigPathTests : IDisposable
{
    private readonly TempDirectory _tempDir = new("JAS_CfgPath_");

    public void Dispose() => _tempDir.Dispose();

    [Theory]
    [InlineData(@"C:\Program Files\JenkinsAsService")]
    [InlineData(@"C:\Program Files\JenkinsAsService\")]
    [InlineData("C:/Program Files/JenkinsAsService/")]
    [InlineData(@"\\server\share\JenkinsAsService\")]
    [InlineData("relative")]
    [InlineData("")]
    public void ConfigPathMatchesWhatPathCombineProduced(string basePath)
    {
        SecretWriter.ConfigPath(basePath).Should().Be(Path.Combine(basePath, ConfigKeys.FileName));
    }

    [Fact]
    public void ConfigPathOfTheApplicationBaseDirectoryIsUnchanged()
    {
        // AppContext.BaseDirectory, the only base production passes, always ends in a separator.
        var basePath = AppContext.BaseDirectory;

        SecretWriter.ConfigPath(basePath).Should().Be(Path.Combine(basePath, ConfigKeys.FileName));
    }

    [Fact]
    public void ConfigPathRejectsNullAsPathCombineDid()
    {
        var act = () => SecretWriter.ConfigPath(null!);

        act.Should().Throw<ArgumentNullException>();
    }

    public static TheoryData<bool> TrailingSeparator => new() { false, true };

    private string Base(bool trailingSeparator) =>
        trailingSeparator ? _tempDir + Path.DirectorySeparatorChar : _tempDir;

    private string ExpectedConfig => Path.Combine(_tempDir, ConfigKeys.FileName);

    private JsonElement Config() =>
        JsonDocument.Parse(File.ReadAllText(ExpectedConfig)).RootElement;

    [Theory]
    [MemberData(nameof(TrailingSeparator))]
    public void WriteConfigWritesTheConfigInTheBaseDirectory(bool trailingSeparator)
    {
        SecretWriter.WriteConfig(Base(trailingSeparator), "s3cret", SecretMode.Unprotected,
            "https://ci.example.com:8443/", "agent-1", javaPath: null);

        File.Exists(ExpectedConfig).Should().BeTrue();
        Directory.GetFiles(_tempDir).Should().ContainSingle();
    }

    [Theory]
    [MemberData(nameof(TrailingSeparator))]
    public void SetDataDirectoryAndMergeConfigUpdateTheSameFile(bool trailingSeparator)
    {
        SecretWriter.SetDataDirectory(Base(trailingSeparator), @"D:\JenkinsData");
        SecretWriter.MergeConfig(Base(trailingSeparator), new ConfigMergeFields { MaxRetries = 3 });

        Directory.GetFiles(_tempDir).Should().ContainSingle().Which.Should().Be(ExpectedConfig);
        Config().GetProperty(ConfigKeys.Folders.Name).GetProperty(ConfigKeys.Folders.Data).GetString()
            .Should().Be(@"D:\JenkinsData");
        Config().GetProperty(ConfigKeys.Recovery.Name).GetProperty(ConfigKeys.Recovery.MaxRetries).GetInt32()
            .Should().Be(3);
    }

    [Theory]
    [MemberData(nameof(TrailingSeparator))]
    public void NormalizeConfigReconcilesTheConfigInTheBaseDirectory(bool trailingSeparator)
    {
        File.WriteAllText(ExpectedConfig, """{"Jenkins":{"Secret":{"Value":"keep"}}}""");

        var (upgraded, _) = SecretWriter.NormalizeConfig(Base(trailingSeparator));

        upgraded.Should().BeTrue("a version 1 file is rewritten in the version 2 layout");
        Directory.GetFiles(_tempDir).Should().ContainSingle().Which.Should().Be(ExpectedConfig);
        Config().GetProperty(ConfigKeys.Secret).GetString()
            .Should().Be("keep");
    }
}
