// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Agent:JarCacheDirectory / TempDirectory / HomeDirectory: the shared path rule, resolution under the data
/// directory, and the guard and best-effort delete behind emptying the temp folder at each service start.
/// </summary>
public sealed class AgentDirectoriesTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "JAS_Dirs_" + Guid.NewGuid().ToString("N")[..8]);
    private readonly string _data;

    public AgentDirectoriesTests()
    {
        _data = Path.Join(_root, "data");
        Directory.CreateDirectory(_data);
    }

    public void Dispose()
    {
        if (Directory.Exists(_root))
        {
            Directory.Delete(_root, recursive: true);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("temp")]
    [InlineData("agent/temp")]
    [InlineData(@"agent\temp\")]
    [InlineData("a/../b")]
    [InlineData(@"C:\agent\temp")]
    [InlineData(@"\\server\share\cache")]
    public void Valid_folders(string? value) => AgentDirectories.IsValid(value).Should().BeTrue();

    [Theory]
    [InlineData("..", "the data directory's parent")]
    [InlineData(@"..\elsewhere", "climbs out")]
    [InlineData("a/../..", "climbs out")]
    [InlineData("a/..", "the data directory itself")]
    [InlineData(".", "the data directory itself")]
    [InlineData("D:cache", "drive-relative")]
    [InlineData(@"\cache", "root-relative")]
    [InlineData("a|b", "invalid character")]
    [InlineData("a\"b", "invalid character")]
    [InlineData("a*", "wildcard")]
    [InlineData("a\tb", "control character")]
    public void Invalid_folders(string value, string because) =>
        AgentDirectories.IsValid(value).Should().BeFalse(because);

    [Fact]
    public void Empty_resolves_to_the_agents_default()
    {
        AgentDirectories.Resolve(_data, "").Should().BeNull();
        AgentDirectories.Resolve(_data, "  ").Should().BeNull();
    }

    [Fact]
    public void A_relative_folder_resolves_under_the_data_directory_without_a_trailing_separator()
    {
        var expected = Path.GetFullPath(Path.Join(_data, "temp"));

        AgentDirectories.Resolve(_data, "temp").Should().Be(expected);
        AgentDirectories.Resolve(_data, " temp/ ").Should().Be(expected);
        Directory.Exists(expected).Should().BeFalse("resolving does not create");
    }

    [Fact]
    public void The_temp_folder_may_be_emptied_only_when_it_is_its_own_folder_inside_the_data_directory()
    {
        var work = Path.Join(_data, "work");
        var agent = Path.Join(_data, "agent");
        string?[] inUse = [agent, work, null];

        AgentDirectories.MayClean(Path.Join(_data, "temp"), _data, inUse).Should().BeTrue();
        AgentDirectories.MayClean(Path.Join(work, "tmp"), _data, inUse).Should().BeTrue("a folder of its own inside work");

        AgentDirectories.MayClean(_data, _data, inUse).Should().BeFalse("the data directory itself");
        AgentDirectories.MayClean(Path.Join(_root, "elsewhere"), _data, inUse).Should().BeFalse("outside the data directory");
        AgentDirectories.MayClean(work, _data, inUse).Should().BeFalse("the work directory");
        AgentDirectories.MayClean(Path.Join(_data, "x"), _data, [Path.Join(_data, "x", "work")])
            .Should().BeFalse("a parent of a folder in use");
        AgentDirectories.MayClean(Path.Join(_data + "2", "temp"), _data, inUse)
            .Should().BeFalse("a sibling sharing the data directory's name as a prefix is not inside it");
    }

    [Fact]
    public void Cleaning_empties_the_folder_and_keeps_it()
    {
        var temp = Path.Join(_data, "temp");
        Directory.CreateDirectory(Path.Join(temp, "sub", "deeper"));
        File.WriteAllText(Path.Join(temp, "a.tmp"), "x");
        File.WriteAllText(Path.Join(temp, "sub", "deeper", "b.tmp"), "x");

        AgentDirectories.Clean(temp).Should().Be(0);

        Directory.Exists(temp).Should().BeTrue();
        Directory.EnumerateFileSystemEntries(temp).Should().BeEmpty();
    }

    [Fact]
    public void Cleaning_a_missing_folder_is_a_no_op() =>
        AgentDirectories.Clean(Path.Join(_data, "absent")).Should().Be(0);

    [Fact]
    public void Cleaning_removes_a_link_without_following_it()
    {
        var temp = Path.Join(_data, "temp");
        var outside = Path.Join(_root, "outside");
        Directory.CreateDirectory(temp);
        Directory.CreateDirectory(outside);
        File.WriteAllText(Path.Join(outside, "keep.txt"), "x");
        try
        {
            Directory.CreateSymbolicLink(Path.Join(temp, "link"), outside);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // No symlink privilege (non-elevated Windows without developer mode): nothing to test.
        }

        AgentDirectories.Clean(temp).Should().Be(0);

        Directory.EnumerateFileSystemEntries(temp).Should().BeEmpty();
        File.Exists(Path.Join(outside, "keep.txt")).Should().BeTrue("the link's target is not ours to delete");
    }
}
