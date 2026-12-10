// Copyright (c) 2024 All rights reserved
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;

namespace JenkinsAsService.Tests;

/// <summary>
/// #166 C3: the temp folder is moved aside at start (fast, and the agent never sees the old tree) and the moved
/// tree is deleted in the background once the agent is running, instead of the start waiting for a large delete.
/// </summary>
public class AgentTempCleanupTests : IDisposable
{
    private readonly TempDirectory _data = new("JAS_TempClean_");

    public void Dispose() => _data.Dispose();

    private AgentFolderResolver Resolver()
    {
        var settings = new ServiceSettings { Agent = new() { TempDirectory = "temp" } };
        var work = Path.Join(_data, "work");
        Directory.CreateDirectory(work);
        return new AgentFolderResolver(settings, _data, Path.Join(_data, "agent"), work,
            new AgentRemotingOptions.CustomOverrides(null, null, null, false), NullLogger.Instance);
    }

    private string Temp => Path.Join(_data, "temp");

    private IEnumerable<string> Asides() =>
        Directory.GetDirectories(_data).Where(d => Path.GetFileName(d).StartsWith("temp.old-", StringComparison.Ordinal));

    private void SeedOldTree()
    {
        Directory.CreateDirectory(Path.Join(Temp, "build-1", "deep"));
        File.WriteAllText(Path.Join(Temp, "stale.tmp"), "x");
        File.WriteAllText(Path.Join(Temp, "build-1", "deep", "obj.bin"), "y");
    }

    [Fact]
    public void Start_hands_the_agent_an_empty_temp_folder_and_defers_deleting_the_old_tree()
    {
        SeedOldTree();
        var resolver = Resolver();

        resolver.Resolve(CancellationToken.None);

        resolver.TempDir.Should().Be(Temp);
        Directory.GetFileSystemEntries(Temp).Should().BeEmpty("the agent starts in an empty temp folder");
        var aside = Asides().Should().ContainSingle("the old tree is moved, not deleted yet").Subject;
        File.Exists(Path.Join(aside, "build-1", "deep", "obj.bin")).Should().BeTrue();
    }

    [Fact]
    public async Task The_background_cleanup_deletes_the_moved_tree_and_the_folder_it_sits_in()
    {
        SeedOldTree();
        var resolver = Resolver();
        resolver.Resolve(CancellationToken.None);

        await resolver.StartBackgroundCleanup(CancellationToken.None);

        Asides().Should().BeEmpty();
        Directory.Exists(Temp).Should().BeTrue("the live temp folder is never touched by the background delete");
    }

    [Fact]
    public async Task A_tree_a_crashed_run_left_aside_is_deleted_by_the_next_start()
    {
        var leftover = Directory.CreateDirectory(Path.Join(_data, "temp.old-0a1b2c3d")).FullName;
        File.WriteAllText(Path.Join(leftover, "old.tmp"), "x");
        var resolver = Resolver();

        resolver.Resolve(CancellationToken.None);
        await resolver.StartBackgroundCleanup(CancellationToken.None);

        Directory.Exists(leftover).Should().BeFalse();
    }

    [Fact]
    public async Task A_folder_that_only_looks_like_an_aside_folder_is_left_alone()
    {
        var other = Directory.CreateDirectory(Path.Join(_data, "temp.old-notes")).FullName; // not 8 hex digits
        File.WriteAllText(Path.Join(other, "keep.txt"), "x");
        var resolver = Resolver();

        resolver.Resolve(CancellationToken.None);
        await resolver.StartBackgroundCleanup(CancellationToken.None);

        File.Exists(Path.Join(other, "keep.txt")).Should().BeTrue();
    }

    [Fact]
    public async Task A_link_named_like_an_aside_folder_is_unlinked_and_its_target_is_not_entered()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var target = Directory.CreateDirectory(Path.Join(Path.GetTempPath(), "JAS_AsideTarget_" + Guid.NewGuid().ToString("N")[..8])).FullName;
        File.WriteAllText(Path.Join(target, "precious.txt"), "x");
        var link = Path.Join(_data, "temp.old-deadbeef");
        try
        {
            if (!TryCreateJunction(link, target))
            {
                return;
            }

            var resolver = Resolver();
            resolver.Resolve(CancellationToken.None);
            await resolver.StartBackgroundCleanup(CancellationToken.None);

            File.Exists(Path.Join(target, "precious.txt")).Should().BeTrue("a link's target is not ours to delete");
            Directory.Exists(link).Should().BeFalse("the link itself is removed");
        }
        finally
        {
            Directory.Delete(target, recursive: true);
        }
    }

    [Fact]
    public async Task A_stop_request_ends_the_background_cleanup_without_throwing()
    {
        SeedOldTree();
        var resolver = Resolver();
        resolver.Resolve(CancellationToken.None);
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        var act = async () => await resolver.StartBackgroundCleanup(cancelled.Token);

        await act.Should().NotThrowAsync();
    }

    [Fact]
    public void A_temp_folder_that_cannot_be_moved_is_emptied_in_place_as_before()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        SeedOldTree();
        using var held = new FileStream(Path.Join(Temp, "build-1", "deep", "obj.bin"), FileMode.Open, FileAccess.Read, FileShare.None);
        var resolver = Resolver();

        resolver.Resolve(CancellationToken.None);

        Asides().Should().BeEmpty("the move was refused, so nothing was set aside");
        File.Exists(Path.Join(Temp, "stale.tmp")).Should().BeFalse("the fallback still empties what it can");
    }

    [Fact]
    public void Nothing_is_moved_when_the_folder_is_not_one_the_service_may_empty()
    {
        // A temp folder outside the data directory is never cleaned (AgentDirectories.MayClean).
        var outside = Directory.CreateDirectory(Path.Join(Path.GetTempPath(), "JAS_OutsideTemp_" + Guid.NewGuid().ToString("N")[..8])).FullName;
        try
        {
            File.WriteAllText(Path.Join(outside, "keep.txt"), "x");
            var settings = new ServiceSettings { Agent = new() { TempDirectory = outside } };
            var work = Path.Join(_data, "work");
            Directory.CreateDirectory(work);
            var resolver = new AgentFolderResolver(settings, _data, Path.Join(_data, "agent"), work,
                new AgentRemotingOptions.CustomOverrides(null, null, null, false), NullLogger.Instance);

            resolver.Resolve(CancellationToken.None);

            File.Exists(Path.Join(outside, "keep.txt")).Should().BeTrue();
        }
        finally
        {
            Directory.Delete(outside, recursive: true);
        }
    }

    private static bool TryCreateJunction(string link, string target)
    {
        var start = new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"")
        {
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        using var process = System.Diagnostics.Process.Start(start)!;
        process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return process.ExitCode == 0;
    }
}
