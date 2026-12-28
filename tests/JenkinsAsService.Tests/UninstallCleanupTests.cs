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
    public void WaitingForOtherInstancesIsBoundedAndNeverCountsItself()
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
    public void RefusesPathsThatAreNotClearlyADataDirectory(string? path)
    {
        UninstallCleanup.IsSafeToDelete(path).Should().BeFalse();
    }

    [Theory]
    [InlineData(Environment.SpecialFolder.Windows)]
    [InlineData(Environment.SpecialFolder.System)]
    [InlineData(Environment.SpecialFolder.ProgramFiles)]
    [InlineData(Environment.SpecialFolder.CommonApplicationData)]
    [InlineData(Environment.SpecialFolder.UserProfile)]
    public void RefusesWellKnownSystemDirectories(Environment.SpecialFolder folder)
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
    public void RefusesFoldersAnywhereInsideSystemTrees(Environment.SpecialFolder folder, string below)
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
    public void ProgramFilesIsATreeForDeleteButOnlyItselfForRestrict()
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
    public void RefusesAWholeUserProfileButAcceptsAFolderInsideOne()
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
    public void AcceptsTheDefaultDataDirectory()
    {
        // %ProgramData%\JenkinsAsService - the shipped default, and the case that must not be refused.
        UninstallCleanup.IsSafeToDelete(DataPaths.ComputeDataDirectory(null)).Should().BeTrue();
    }

    [Fact]
    public void AcceptsARelocatedDataDirectory()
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
    public void RestrictRefusesPathsThatAreNotFullyQualified(string? path)
    {
        UninstallCleanup.IsSafeToRestrict(path).Should().BeFalse();
    }

    [Fact]
    public void RestrictRefusesRootsAndSystemFoldersButAcceptsAShallowFolderOfItsOwn()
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
    public void DeletesTheDataTreeAndTheGeneratedConfig()
    {
        var install = CreateDirectory("install");
        var data = CreateDirectory("data", "JenkinsAsServiceData");
        var config = Path.Combine(install, "appsettings.json");
        File.WriteAllText(config, """{"Version":2,"Secret":"plain:s3cret"}""");
        Directory.CreateDirectory(Path.Combine(data, "agent"));
        File.WriteAllText(Path.Combine(data, "agent", "agent.jar"), "jar");
        File.WriteAllText(Path.Combine(data, "agent.log"), "log");

        UninstallCleanup.Purge(install, data, _ => { });

        Directory.Exists(data).Should().BeFalse("the data tree is removed with its contents");
        File.Exists(config).Should().BeFalse("the config holds the secret and must not survive uninstall");
    }

    [Fact]
    public void DeletesConfigTempFilesACrashedWriteLeftAndNothingElse()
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
    public void LeavesASystemDirectoryAloneAndSaysSo()
    {
        var install = CreateDirectory("install");
        var unsafeTarget = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var messages = new List<string>();

        UninstallCleanup.Purge(install, unsafeTarget, messages.Add);

        Directory.Exists(unsafeTarget).Should().BeTrue();
        messages.Should().ContainSingle(m => m.Contains("Refusing", StringComparison.Ordinal));
    }

    [Fact]
    public void SucceedsWhenThereIsNothingLeftToRemove()
    {
        var install = CreateDirectory("install");
        var missing = Path.Combine(_root, "never-created");

        var act = () => UninstallCleanup.Purge(install, missing, _ => { });

        act.Should().NotThrow("an uninstall must complete even if a previous run already cleaned up");
    }

    [Fact]
    public void ReportsRatherThanThrowsWhenAFileIsLocked()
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
    public void RemovesALinkInTheDataTreeWithoutTouchingItsTarget()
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
    public void RefusesADataDirectoryThatIsItselfALink()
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
    public void RemovesReadOnlyFiles()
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
    public void ThePurgeCommandRemovesTheConfiguredDataDirectory()
    {
        // Not the default location: an operator who relocated Folders:Data must have THEIR tree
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
    public void PurgeConfigOnlyRemovesTheConfigAndKeepsTheDataDirectory()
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
    public void ThePurgeCommandIsNamedAsAVerbTheInstallerInvokesDirectly()
    {
        // Guards the contract with Package.wxs: the uninstall custom action runs `purge`, so a rename here
        // silently breaks uninstall on a real machine - the CA would fail and Return="ignore" would hide it.
        PurgeCommand.Name.Should().Be("purge");
    }

    [Fact]
    public void ThePurgeCommandHelpDoesNotDeleteAnything()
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
