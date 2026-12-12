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
    [InlineData("cache.")]
    [InlineData(@"C:\agent\temp")]
    [InlineData(@"\\server\share\cache")]
    public void Valid_folders(string? value) => AgentDirectories.IsValid(value).Should().BeTrue();

    [Theory]
    [InlineData("..", "the data directory's parent")]
    [InlineData(@"..\elsewhere", "climbs out")]
    [InlineData("a/../..", "climbs out")]
    [InlineData("a/..", "the data directory itself")]
    [InlineData(".", "the data directory itself")]
    [InlineData(".. .", "Windows strips the trailing periods and spaces: the data directory itself")]
    [InlineData("...", "Windows strips the trailing periods: the data directory itself")]
    [InlineData("a/. ./..", "a segment naming nothing")]
    [InlineData(" . ", "trimmed to the data directory itself")]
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
    public void A_temp_folder_inside_an_owned_folder_is_never_emptied()
    {
        var work = Path.Join(_data, "work");
        var meta = Path.Join(work, "remoting");
        var home = Path.Join(_data, "home");
        string?[] owned = [meta, home, null];
        string?[] inUse = [work, .. owned];

        AgentDirectories.MayClean(Path.Join(meta, "logs"), _data, inUse, owned).Should().BeFalse("remoting's logs live there");
        AgentDirectories.MayClean(Path.Join(home, "tmp"), _data, inUse, owned).Should().BeFalse("inside the home folder");
        AgentDirectories.MayClean(Path.Join(work, "tmp"), _data, inUse, owned).Should().BeTrue("work itself is not owned");
        AgentDirectories.MayClean(Path.Join(_data, "temp"), _data, inUse, owned).Should().BeTrue();
    }

    [Fact]
    public void A_temp_folder_reached_through_a_link_is_never_emptied()
    {
        var shared = Path.Join(_root, "shared");
        Directory.CreateDirectory(shared);
        var linkedTemp = Path.Join(_data, "temp");
        var linkedParent = Path.Join(_data, "parent");
        try
        {
            Directory.CreateSymbolicLink(linkedTemp, shared);
            Directory.CreateSymbolicLink(linkedParent, shared);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // No symlink privilege (non-elevated Windows without developer mode): nothing to test.
        }

        Directory.CreateDirectory(Path.Join(shared, "tmp"));

        AgentDirectories.MayClean(linkedTemp, _data, []).Should().BeFalse("the temp folder itself is a link");
        AgentDirectories.MayClean(Path.Join(linkedParent, "tmp"), _data, []).Should().BeFalse("a folder above it is a link");
        Directory.CreateDirectory(Path.Join(_data, "own", "tmp"));
        AgentDirectories.MayClean(Path.Join(_data, "own", "tmp"), _data, []).Should().BeTrue("an ordinary folder stays eligible");
    }

    [Theory]
    [InlineData(typeof(IOException))]
    [InlineData(typeof(UnauthorizedAccessException))]
    [InlineData(typeof(System.Security.SecurityException))]
    public void A_folder_that_cannot_be_examined_for_links_counts_as_linked(Type failure)
    {
        // Access denied on a folder's attributes or link target must skip the optional cleanup, not stop the start.
        var temp = Path.Join(_data, "agent", "temp");

        AgentDirectories.IsLinkedBelow(temp, _data, _ => throw (Exception)Activator.CreateInstance(failure)!)
            .Should().BeTrue();
    }

    [Fact]
    public void Folders_that_examine_as_plain_are_not_linked()
    {
        var examined = new List<string>();

        AgentDirectories.IsLinkedBelow(Path.Join(_data, "agent", "temp"), _data, f => { examined.Add(f); return false; })
            .Should().BeFalse();
        examined.Should().HaveCount(2, "the temp folder and the folder between it and the data directory");
    }

    [Fact]
    public void A_temp_folder_an_in_use_folder_reaches_through_a_link_is_never_emptied()
    {
        var temp = Path.Join(_data, "temp");
        var linkedHome = Path.Join(_data, "home");
        var linkedParent = Path.Join(_data, "up");
        Directory.CreateDirectory(Path.Join(temp, "inner"));
        try
        {
            Directory.CreateSymbolicLink(linkedHome, temp);
            Directory.CreateSymbolicLink(linkedParent, _data);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // No symlink privilege (non-elevated Windows without developer mode): nothing to test.
        }

        AgentDirectories.MayClean(temp, _data, [linkedHome]).Should().BeFalse("the home folder is the temp folder");
        AgentDirectories.MayClean(temp, _data, [Path.Join(linkedParent, "temp", "inner")])
            .Should().BeFalse("a linked ancestor puts the folder inside the temp folder");
        AgentDirectories.MayClean(temp, _data, [Path.Join(_data, "work"), Path.Join(linkedParent, "missing")])
            .Should().BeTrue("ordinary and missing folders elsewhere keep it eligible");
    }

    [Fact]
    public void FinalPath_resolves_links_at_every_level_and_keeps_missing_tails()
    {
        var target = Path.Join(_root, "target");
        Directory.CreateDirectory(Path.Join(target, "sub"));
        var link = Path.Join(_data, "link");
        try
        {
            Directory.CreateSymbolicLink(link, target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return;
        }

        var expected = AgentDirectories.FinalPath(Path.Join(target, "sub"));
        AgentDirectories.FinalPath(Path.Join(link, "sub")).Should().Be(expected);
        AgentDirectories.FinalPath(Path.Join(link, "sub", "no", "such")).Should()
            .Be(AgentDirectories.FinalPath(Path.Join(target, "sub")) + @"\no\such");
    }

    [Fact]
    public void FinalPath_gives_up_on_a_link_loop()
    {
        var loop = Path.Join(_data, "loop");
        try
        {
            Directory.CreateSymbolicLink(loop, Path.Join(_data, "loop", "inner"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return;
        }

        AgentDirectories.MayClean(Path.Join(_data, "temp"), _data, [Path.Join(loop, "x")]).Should().BeFalse();
    }

    [Fact]
    public void Cleaning_a_folder_that_cannot_be_listed_warns_and_does_not_throw()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // Denying the listing right needs an ACL edit; the Unix mode bits show the same path.
        }

        var temp = Path.Join(_data, "temp");
        Directory.CreateDirectory(temp);
        File.WriteAllText(Path.Join(temp, "left.tmp"), "x");
        File.SetUnixFileMode(temp, UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var warnings = new List<string>();
        try
        {
            if (CanList(temp))
            {
                return; // Running as root: mode bits do not stop the listing.
            }

            AgentDirectories.Clean(temp, warnings.Add, TestContext.Current.CancellationToken).Should().Be(1);
        }
        finally
        {
            File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        warnings.Should().ContainSingle().Which.Should().Contain(ConfigKeys.Agent.TempDirectoryPath).And.Contain("could not be listed");
        File.Exists(Path.Join(temp, "left.tmp")).Should().BeTrue();
    }

    private static bool CanList(string path)
    {
        try
        {
            _ = Directory.EnumerateFileSystemEntries(path).ToList();
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    [Fact]
    public void Cleaning_empties_the_folder_and_keeps_it()
    {
        var temp = Path.Join(_data, "temp");
        Directory.CreateDirectory(Path.Join(temp, "sub", "deeper"));
        File.WriteAllText(Path.Join(temp, "a.tmp"), "x");
        File.WriteAllText(Path.Join(temp, "sub", "deeper", "b.tmp"), "x");

        AgentDirectories.Clean(temp, cancellationToken: TestContext.Current.CancellationToken).Should().Be(0);

        Directory.Exists(temp).Should().BeTrue();
        Directory.EnumerateFileSystemEntries(temp).Should().BeEmpty();
    }

    [Fact]
    public void Cleaning_a_missing_folder_is_a_no_op() =>
        AgentDirectories.Clean(Path.Join(_data, "absent"), cancellationToken: TestContext.Current.CancellationToken).Should().Be(0);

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

        AgentDirectories.Clean(temp, cancellationToken: TestContext.Current.CancellationToken).Should().Be(0);

        Directory.EnumerateFileSystemEntries(temp).Should().BeEmpty();
        File.Exists(Path.Join(outside, "keep.txt")).Should().BeTrue("the link's target is not ours to delete");
    }

    [Fact]
    public void Cleaning_deletes_read_only_files_and_folders()
    {
        var temp = Path.Join(_data, "temp");
        var sub = Directory.CreateDirectory(Path.Join(temp, "sub"));
        var file = Path.Join(sub.FullName, "locked.tmp");
        File.WriteAllText(file, "x");
        File.SetAttributes(file, FileAttributes.ReadOnly);
        sub.Attributes |= FileAttributes.ReadOnly;

        AgentDirectories.Clean(temp, cancellationToken: TestContext.Current.CancellationToken).Should().Be(0, "build tools leave read-only files behind");

        Directory.EnumerateFileSystemEntries(temp).Should().BeEmpty();
    }

    [Fact]
    public void Cleaning_stops_when_cancelled()
    {
        var temp = Path.Join(_data, "temp");
        Directory.CreateDirectory(temp);
        File.WriteAllText(Path.Join(temp, "a.tmp"), "x");
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();

        var clean = () => AgentDirectories.Clean(temp, cancellationToken: cancelled.Token);

        clean.Should().Throw<OperationCanceledException>("a stop request must not wait for a large temp tree");
        File.Exists(Path.Join(temp, "a.tmp")).Should().BeTrue();
    }

    [Fact]
    public void File_identity_matches_a_folder_and_its_subfolders_only()
    {
        var folder = Directory.CreateDirectory(Path.Join(_data, "same")).FullName;
        var below = Directory.CreateDirectory(Path.Join(folder, "below")).FullName;
        var sibling = Directory.CreateDirectory(Path.Join(_data, "other")).FullName;
        if (!OperatingSystem.IsWindows())
        {
            FileIdentity.IsAtOrBelow(below, folder).Should().BeFalse("only Windows exposes a file identity here");
            return;
        }

        FileIdentity.IsAtOrBelow(folder, folder).Should().BeTrue();
        FileIdentity.IsAtOrBelow(below, folder).Should().BeTrue();
        FileIdentity.IsAtOrBelow(@"\\?\" + below, folder.ToUpperInvariant()).Should().BeTrue("an alias names the same folder");
        FileIdentity.IsAtOrBelow(sibling, folder).Should().BeFalse();
        FileIdentity.IsAtOrBelow(folder, below).Should().BeFalse("a parent is not below its child");
        FileIdentity.IsAtOrBelow(folder, Path.Join(_data, "absent")).Should().BeFalse();
    }
}
