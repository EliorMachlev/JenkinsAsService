// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class ConfigSnapshotCommandTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "jas-snapshot-" + Guid.NewGuid().ToString("N"));

    public ConfigSnapshotCommandTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        if (Directory.Exists(_root))
        {
            Directory.Delete(_root, recursive: true);
        }

        GC.SuppressFinalize(this);
    }

    private string ConfigPath => Path.Join(_root, ConfigKeys.FileName);

    private int Run(string option) => ConfigSnapshotCommand.Run([ConfigSnapshotCommand.Name, option], _root);

    [Fact]
    public void RestorePutsAnUpgradesConfigBackByteForByte()
    {
        byte[] before = [0xEF, 0xBB, 0xBF, .. "{ \"Jenkins\": { \"Connection\": { \"Url\": \"old\" } } }"u8];
        File.WriteAllBytes(ConfigPath, before);

        Run(ConfigSnapshotCommand.SaveOption).Should().Be(0);
        File.WriteAllText(ConfigPath, "{ \"Jenkins\": { \"Connection\": { \"Url\": \"new\" } } }");
        Run(ConfigSnapshotCommand.RestoreOption).Should().Be(0);

        File.ReadAllBytes(ConfigPath).Should().Equal(before);
        File.Exists(Path.Join(_root, ConfigSnapshotCommand.SnapshotFileName)).Should().BeFalse();
    }

    [Fact]
    public void RestoreRemovesTheConfigAFreshInstallWrote()
    {
        Run(ConfigSnapshotCommand.SaveOption).Should().Be(0);
        File.WriteAllText(ConfigPath, "{}");

        Run(ConfigSnapshotCommand.RestoreOption).Should().Be(0);

        File.Exists(ConfigPath).Should().BeFalse();
        File.Exists(Path.Join(_root, ConfigSnapshotCommand.NoConfigMarkerFileName)).Should().BeFalse();
    }

    [Fact]
    public void RestoreWithoutASnapshotLeavesTheConfigAlone()
    {
        File.WriteAllText(ConfigPath, "{}");

        Run(ConfigSnapshotCommand.RestoreOption).Should().Be(0);

        File.ReadAllText(ConfigPath).Should().Be("{}");
    }

    [Fact]
    public void DiscardAfterASuccessfulInstallKeepsTheNewConfig()
    {
        File.WriteAllText(ConfigPath, "old");
        Run(ConfigSnapshotCommand.SaveOption).Should().Be(0);
        File.WriteAllText(ConfigPath, "new");

        Run(ConfigSnapshotCommand.DiscardOption).Should().Be(0);
        Run(ConfigSnapshotCommand.RestoreOption).Should().Be(0);

        File.ReadAllText(ConfigPath).Should().Be("new");
    }

    [Fact]
    public void SaveReplacesWhatACrashedAttemptLeftBehind()
    {
        // A stale "there was no config" marker must not let this install's rollback delete an existing config.
        File.WriteAllBytes(Path.Join(_root, ConfigSnapshotCommand.NoConfigMarkerFileName), []);
        File.WriteAllText(ConfigPath, "kept");

        Run(ConfigSnapshotCommand.SaveOption).Should().Be(0);
        File.WriteAllText(ConfigPath, "written");
        Run(ConfigSnapshotCommand.RestoreOption).Should().Be(0);

        File.ReadAllText(ConfigPath).Should().Be("kept");
    }

    [Theory]
    [InlineData]
    [InlineData("--bogus")]
    [InlineData("--save", "--restore")]
    public void NeedsExactlyOneKnownOption(params string[] options)
    {
        ConfigSnapshotCommand.Run([ConfigSnapshotCommand.Name, .. options], _root).Should().Be(1);
    }

    [Fact]
    public void PurgeRemovesALeftOverSnapshotWithTheConfig()
    {
        File.WriteAllText(ConfigPath, "{}");
        Run(ConfigSnapshotCommand.SaveOption).Should().Be(0);

        PurgeCommand.Run([PurgeCommand.Name, PurgeCommand.ConfigOnlyOption], _root);

        File.Exists(Path.Join(_root, ConfigSnapshotCommand.SnapshotFileName)).Should().BeFalse();
        File.Exists(ConfigPath).Should().BeFalse();
    }
}
