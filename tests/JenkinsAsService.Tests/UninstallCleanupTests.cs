// Copyright (c) 2024 All rights reserved
using System.Text.Json;
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class UninstallCleanupTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "jas-purge-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_root))
        {
            Directory.Delete(_root, recursive: true);
        }

        GC.SuppressFinalize(this);
    }

    // ---- The stopped service may still be exiting when the installer runs purge -------------------------

    [Fact]
    public void Waiting_for_other_instances_is_bounded_and_never_counts_itself()
    {
        var lines = new List<string>();
        var timer = System.Diagnostics.Stopwatch.StartNew();

        var left = PurgeCommand.WaitForOtherInstancesToExit(TimeSpan.FromSeconds(1), lines.Add);

        timer.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(10));
        lines.Should().HaveCount(left == 0 ? 0 : 1, "one line, and only when something is left running");
    }

    // ---- IsSafeToDelete: the guard on a recursive delete that runs as SYSTEM --------------------------

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(@"C:\")]                    // drive root
    [InlineData(@"C:")]                     // drive, no separator
    [InlineData(@"C:\Data")]                // single segment - too close to the root to be intentional
    [InlineData(@"C:\Data\")]               // ...including with a trailing separator
    [InlineData("relative\\path")]          // resolves against the CWD, which a deferred CA does not control
    [InlineData("C:data")]                  // drive-relative, same problem
    public void Refuses_paths_that_are_not_clearly_a_data_directory(string? path)
    {
        UninstallCleanup.IsSafeToDelete(path).Should().BeFalse();
    }

    [Theory]
    [InlineData(Environment.SpecialFolder.Windows)]
    [InlineData(Environment.SpecialFolder.System)]
    [InlineData(Environment.SpecialFolder.ProgramFiles)]
    [InlineData(Environment.SpecialFolder.CommonApplicationData)]
    [InlineData(Environment.SpecialFolder.UserProfile)]
    public void Refuses_well_known_system_directories(Environment.SpecialFolder folder)
    {
        var path = Environment.GetFolderPath(folder);
        if (string.IsNullOrEmpty(path))
        {
            return; // not present on this machine
        }

        UninstallCleanup.IsSafeToDelete(path).Should().BeFalse();
        UninstallCleanup.IsSafeToDelete(path + Path.DirectorySeparatorChar).Should().BeFalse();
    }

    [Theory]
    [InlineData(Environment.SpecialFolder.Windows, @"System32\drivers")]
    [InlineData(Environment.SpecialFolder.System, @"config\systemprofile")]
    public void Refuses_folders_anywhere_inside_system_trees(Environment.SpecialFolder folder, string below)
    {
        var root = Environment.GetFolderPath(folder);
        if (string.IsNullOrEmpty(root) || !Path.IsPathFullyQualified(root))
        {
            return; // not present on this machine
        }

        var path = Path.Join(root, below);
        UninstallCleanup.IsSafeToDelete(path).Should().BeFalse("it passes the depth check but lies inside {0}", root);
        UninstallCleanup.IsSafeToRestrict(path).Should().BeFalse();
    }

    [Fact]
    public void Program_Files_is_a_tree_for_delete_but_only_itself_for_restrict()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (string.IsNullOrEmpty(programFiles) || !Path.IsPathFullyQualified(programFiles))
        {
            return; // not present on this machine
        }

        UninstallCleanup.IsSafeToDelete(Path.Join(programFiles, @"Java\jdk-21")).Should().BeFalse();
        UninstallCleanup.IsSafeToDelete(Path.Join(programFiles, "JenkinsAgentData")).Should().BeFalse();
        UninstallCleanup.IsSafeToRestrict(programFiles).Should().BeFalse();
        UninstallCleanup.IsSafeToRestrict(Path.Join(programFiles, "JenkinsAgentData"))
            .Should().BeTrue("an earlier release accepted it as the data folder, and an upgrade recovers it");
    }

    [Fact]
    public void Refuses_a_whole_user_profile_but_accepts_a_folder_inside_one()
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var profiles = Path.GetDirectoryName(profile);
        if (string.IsNullOrEmpty(profiles) || !Path.IsPathFullyQualified(profile))
        {
            return;
        }

        // Run as SYSTEM, the profile is C:\Windows\System32\config\systemprofile: inside the Windows tree, which is
        // protected on its own and correctly refused, so a folder inside it is no acceptance case.
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrEmpty(windows) && Path.GetRelativePath(windows, profiles) is var relative
            && relative != ".." && !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal)
            && !Path.IsPathRooted(relative))
        {
            return;
        }

        // Two levels deep, so the depth rule alone let another account's profile through.
        var someoneElse = Path.Join(profiles, "jas-other-user");
        UninstallCleanup.IsSafeToDelete(someoneElse).Should().BeFalse();
        UninstallCleanup.IsSafeToRestrict(someoneElse).Should().BeFalse();
        UninstallCleanup.IsSafeToRestrict(profiles).Should().BeFalse();

        UninstallCleanup.IsSafeToDelete(Path.Join(someoneElse, "jenkins")).Should().BeTrue();
    }

    [Fact]
    public void Accepts_the_default_data_directory()
    {
        // %ProgramData%\JenkinsAsService - the shipped default, and the case that must not be refused.
        UninstallCleanup.IsSafeToDelete(DataPaths.ComputeDataDirectory(null)).Should().BeTrue();
    }

    [Fact]
    public void Accepts_a_relocated_data_directory()
    {
        UninstallCleanup.IsSafeToDelete(@"D:\JenkinsData\agent-node-1").Should().BeTrue();
    }

    // ---- IsSafeToRestrict: the guard on grant-data-access replacing a folder's DACL -----------------------

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("relative\\path")]
    [InlineData("C:data")]
    public void Restrict_refuses_paths_that_are_not_fully_qualified(string? path)
    {
        UninstallCleanup.IsSafeToRestrict(path).Should().BeFalse();
    }

    [Fact]
    public void Restrict_refuses_roots_and_system_folders_but_accepts_a_shallow_folder_of_its_own()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // drive-letter paths are not fully qualified elsewhere
        }

        UninstallCleanup.IsSafeToRestrict(@"C:\").Should().BeFalse();
        UninstallCleanup.IsSafeToRestrict(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData))
            .Should().BeFalse();
        UninstallCleanup.IsSafeToRestrict(@"D:\Jenkins").Should().BeTrue("unlike a recursive delete, one level is fine");
        UninstallCleanup.IsSafeToRestrict(DataPaths.ComputeDataDirectory(null)).Should().BeTrue();
    }

    // ---- Purge ---------------------------------------------------------------------------------------

    [Fact]
    public void Deletes_the_data_tree_and_the_generated_config()
    {
        var install = CreateDirectory("install");
        var data = CreateDirectory("data", "JenkinsAsServiceData");
        var config = Path.Combine(install, "appsettings.json");
        File.WriteAllText(config, """{"Jenkins":{"Secret":{"Value":"s3cret"}}}""");
        Directory.CreateDirectory(Path.Combine(data, "agent"));
        File.WriteAllText(Path.Combine(data, "agent", "agent.jar"), "jar");
        File.WriteAllText(Path.Combine(data, "agent.log"), "log");

        UninstallCleanup.Purge(install, data, _ => { });

        Directory.Exists(data).Should().BeFalse("the data tree is removed with its contents");
        File.Exists(config).Should().BeFalse("the config holds the secret and must not survive uninstall");
    }

    [Fact]
    public void Deletes_config_temp_files_a_crashed_write_left_and_nothing_else()
    {
        var install = CreateDirectory("install");
        var data = CreateDirectory("data", "JenkinsAsServiceData");
        var leftover = Path.Combine(install, "appsettings.json." + Guid.NewGuid().ToString("N") + ".tmp");
        var snapshotLeftover = Path.Combine(install,
            ConfigSnapshotCommand.SnapshotFileName + "." + Guid.NewGuid().ToString("N") + ".tmp");
        var unrelated = Path.Combine(install, "notes.tmp");
        File.WriteAllText(leftover, "s3cret");
        File.WriteAllText(snapshotLeftover, "s3cret");
        File.WriteAllText(unrelated, "keep");

        UninstallCleanup.Purge(install, data, _ => { });

        File.Exists(leftover).Should().BeFalse("a half-written config holds the secret too");
        File.Exists(snapshotLeftover).Should().BeFalse();
        File.Exists(unrelated).Should().BeTrue("only the config's own temp files are ours");
    }

    [Fact]
    public void Leaves_a_system_directory_alone_and_says_so()
    {
        var install = CreateDirectory("install");
        var unsafeTarget = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var messages = new List<string>();

        UninstallCleanup.Purge(install, unsafeTarget, messages.Add);

        Directory.Exists(unsafeTarget).Should().BeTrue();
        messages.Should().ContainSingle(m => m.Contains("Refusing", StringComparison.Ordinal));
    }

    [Fact]
    public void Succeeds_when_there_is_nothing_left_to_remove()
    {
        var install = CreateDirectory("install");
        var missing = Path.Combine(_root, "never-created");

        var act = () => UninstallCleanup.Purge(install, missing, _ => { });

        act.Should().NotThrow("an uninstall must complete even if a previous run already cleaned up");
    }

    [Fact]
    public void Reports_rather_than_throws_when_a_file_is_locked()
    {
        var install = CreateDirectory("install");
        var data = CreateDirectory("data", "JenkinsAsServiceData");
        var locked = Path.Combine(data, "agent.log");
        File.WriteAllText(locked, "log");
        var messages = new List<string>();

        // A running agent holds its log open; uninstall must still complete rather than fault.
        using (File.Open(locked, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var act = () => UninstallCleanup.Purge(install, data, messages.Add);
            act.Should().NotThrow();
        }

        messages.Should().Contain(m => m.Contains("Could not remove", StringComparison.Ordinal));
    }

    [Fact]
    public void Removes_a_link_in_the_data_tree_without_touching_its_target()
    {
        // Purge runs as SYSTEM over a tree other accounts could write to: a link planted there must not turn the
        // recursive delete into a delete of whatever the link points at.
        var install = CreateDirectory("install");
        var data = CreateDirectory("data", "JenkinsAsServiceData");
        var outside = CreateDirectory("outside");
        var precious = Path.Combine(outside, "precious.txt");
        File.WriteAllText(precious, "keep");
        File.WriteAllText(Path.Combine(data, "agent.log"), "log");
        if (!TryLink(Path.Combine(data, "agent", "linked"), outside))
        {
            return; // Windows needs Developer Mode or the privilege to create a symbolic link
        }

        var messages = new List<string>();
        UninstallCleanup.Purge(install, data, messages.Add);

        Directory.Exists(data).Should().BeFalse(string.Join(Environment.NewLine, messages));
        File.Exists(precious).Should().BeTrue("the link is removed, never what it points to");
    }

    [Fact]
    public void Refuses_a_data_directory_that_is_itself_a_link()
    {
        var install = CreateDirectory("install");
        var outside = CreateDirectory("outside");
        var precious = Path.Combine(outside, "precious.txt");
        File.WriteAllText(precious, "keep");
        var data = Path.Combine(_root, "data", "JenkinsAsServiceData");
        if (!TryLink(data, outside))
        {
            return; // Windows needs Developer Mode or the privilege to create a symbolic link
        }

        var messages = new List<string>();
        UninstallCleanup.Purge(install, data + Path.DirectorySeparatorChar, messages.Add);

        File.Exists(precious).Should().BeTrue();
        messages.Should().ContainSingle(m => m.Contains("Refusing", StringComparison.Ordinal)
            && m.Contains("link", StringComparison.Ordinal));
    }

    [Fact]
    public void Removes_read_only_files()
    {
        // Git checkouts in the agent work tree mark their object files read-only.
        var install = CreateDirectory("install");
        var data = CreateDirectory("data", "JenkinsAsServiceData");
        var objects = CreateDirectory("data", "JenkinsAsServiceData", "workspace", ".git", "objects");
        var pack = Path.Combine(objects, "pack-1.pack");
        File.WriteAllText(pack, "pack");
        File.SetAttributes(pack, FileAttributes.ReadOnly);

        var messages = new List<string>();
        UninstallCleanup.Purge(install, data, messages.Add);

        Directory.Exists(data).Should().BeFalse(string.Join(Environment.NewLine, messages));
    }

    // ---- PurgeCommand: the CLI surface the installer invokes ------------------------------------------

    [Fact]
    public void The_purge_command_removes_the_configured_data_directory()
    {
        // Not the default location: an operator who relocated Agent:DataDirectory must have THEIR tree
        // removed, and reading it back out of the config is the only way the command can know that.
        var install = CreateDirectory("install");
        var data = CreateDirectory("relocated", "JenkinsData");
        // Serialized rather than hand-escaped: a Windows path in hand-written JSON needs doubled backslashes,
        // and getting that wrong makes the test fail for a reason unrelated to what it is checking.
        File.WriteAllText(
            Path.Combine(install, "appsettings.json"),
            JsonSerializer.Serialize(new { Jenkins = new { Agent = new { DataDirectory = data } } }));
        File.WriteAllText(Path.Combine(data, "agent.log"), "log");

        var exitCode = PurgeCommand.Run([PurgeCommand.Name], install);

        exitCode.Should().Be(0);
        Directory.Exists(data).Should().BeFalse();
        File.Exists(Path.Combine(install, "appsettings.json")).Should().BeFalse();
    }

    [Fact]
    public void Purge_config_only_removes_the_config_and_keeps_the_data_directory()
    {
        // The rollback of a failed fresh install: the data folder may hold what was there before the install.
        var install = CreateDirectory("install");
        var data = CreateDirectory("relocated", "JenkinsData");
        File.WriteAllText(
            Path.Combine(install, "appsettings.json"),
            JsonSerializer.Serialize(new { Jenkins = new { Agent = new { DataDirectory = data } } }));
        File.WriteAllText(Path.Combine(data, "agent.log"), "log");

        var exitCode = PurgeCommand.Run([PurgeCommand.Name, PurgeCommand.ConfigOnlyOption], install);

        exitCode.Should().Be(0);
        File.Exists(Path.Combine(data, "agent.log")).Should().BeTrue();
        File.Exists(Path.Combine(install, "appsettings.json")).Should().BeFalse();
    }

    [Fact]
    public void The_purge_command_is_named_as_a_verb_the_installer_invokes_directly()
    {
        // Guards the contract with Package.wxs: the uninstall custom action runs `purge`, so a rename here
        // silently breaks uninstall on a real machine - the CA would fail and Return="ignore" would hide it.
        PurgeCommand.Name.Should().Be("purge");
    }

    [Fact]
    public void The_purge_command_help_does_not_delete_anything()
    {
        var install = CreateDirectory("install");
        var data = CreateDirectory("data", "JenkinsAsServiceData");
        File.WriteAllText(Path.Combine(install, "appsettings.json"), "{}");

        var exitCode = PurgeCommand.Run([PurgeCommand.Name, "--help"], install);

        exitCode.Should().Be(0);
        Directory.Exists(data).Should().BeTrue("--help must never be destructive");
        File.Exists(Path.Combine(install, "appsettings.json")).Should().BeTrue();
    }

    private string CreateDirectory(params string[] segments)
    {
        var path = Path.Combine([_root, .. segments]);
        Directory.CreateDirectory(path);
        return path;
    }

    private static bool TryLink(string link, string target)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(link)!);
        try
        {
            Directory.CreateSymbolicLink(link, target);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
