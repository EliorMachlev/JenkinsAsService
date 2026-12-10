// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// #166 A4: the purge walk holds each folder open while it works in it, so a user who owns a subfolder cannot swap
/// it for a junction between the link check and the descent.
/// </summary>
public class DirectoryGuardTests : IDisposable
{
    private readonly TempDirectory _temp = new("JAS_Guard_");

    public void Dispose() => _temp.Dispose();

    [Fact]
    public void An_open_guard_stops_the_folder_being_renamed_or_replaced()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var folder = Directory.CreateDirectory(Path.Join(_temp, "held")).FullName;
        var elsewhere = Path.Join(_temp, "moved");

        using (var guard = DirectoryGuard.Open(folder))
        {
            guard.Should().NotBeNull();
            guard!.IsLink.Should().BeFalse();

            var rename = () => Directory.Move(folder, elsewhere);
            rename.Should().Throw<IOException>("a held folder cannot be renamed, so it cannot be swapped for a link");
            var remove = () => Directory.Delete(folder);
            remove.Should().Throw<IOException>();
        }

        Directory.Move(folder, elsewhere); // released on dispose
        Directory.Exists(elsewhere).Should().BeTrue();
    }

    [Fact]
    public void A_junction_is_reported_as_a_link_and_its_target_is_not_opened()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var target = Directory.CreateDirectory(Path.Join(_temp, "target")).FullName;
        var link = Path.Join(_temp, "link");
        if (!TryCreateJunction(link, target))
        {
            return;
        }

        try
        {
            using var guard = DirectoryGuard.Open(link);
            guard.Should().NotBeNull();
            guard!.IsLink.Should().BeTrue();

            // Not the target that was held: it can be renamed while the link's guard is open (and is put back so
            // the junction is not left dangling).
            var renamed = Path.Join(_temp, "target2");
            var rename = () => Directory.Move(target, renamed);
            rename.Should().NotThrow();
            Directory.Move(renamed, target);
        }
        finally
        {
            Directory.Delete(link); // a junction is removed as itself; the recursive cleanup chokes on it
        }
    }

    [Fact]
    public void A_missing_folder_is_null_rather_than_an_exception()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        DirectoryGuard.Open(Path.Join(_temp, "nothing-here")).Should().BeNull();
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
