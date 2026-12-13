// Copyright (c) 2024 All rights reserved
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using FluentAssertions;

namespace JenkinsAsService.Tests;

public sealed class HeapDumpDirectoryTests : IDisposable
{
    private readonly string _dataDir =
        Path.Combine(Path.GetTempPath(), "JAS_Heap_" + Guid.NewGuid().ToString("N")[..8], "data");

    public void Dispose()
    {
        var root = Path.GetDirectoryName(_dataDir)!;
        if (Directory.Exists(root))
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void Prepare_creates_the_folder_under_the_data_directory()
    {
        var dir = HeapDumpDirectory.Prepare(_dataDir)!;

        dir.Should().Be(Path.Combine(_dataDir, DataPaths.HeapDumpFolderName));
        Directory.Exists(dir).Should().BeTrue();
    }

    [Fact]
    public void Prepare_refuses_a_linked_folder_and_leaves_its_target_alone()
    {
        var target = Directory.CreateDirectory(Path.Combine(Path.GetDirectoryName(_dataDir)!, "elsewhere")).FullName;
        var dump = Path.Combine(target, "java_pid1.hprof");
        File.WriteAllText(dump, "dump");
        Directory.CreateDirectory(_dataDir);
        try
        {
            Directory.CreateSymbolicLink(DataPaths.HeapDumpFolderPath(_dataDir), target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // Windows needs Developer Mode or the privilege to create a symbolic link
        }

        var warnings = new List<string>();

        HeapDumpDirectory.Prepare(_dataDir, warnings.Add).Should().BeNull("dumps are off when the folder is not trusted");
        HeapDumpDirectory.Clear(_dataDir, warnings.Add);

        warnings.Should().ContainSingle().Which.Should().Contain("link");
        File.Exists(dump).Should().BeTrue("neither the prune nor the clear may follow the link");
    }

    [Fact]
    public void Prepare_turns_dumps_off_for_a_folder_another_user_owns()
    {
        // A local user who created the folder before the service first ran can re-grant itself access to whatever
        // lands there, whatever DACL the service sets: no dump (it holds the secret) may be written into it.
        var dir = Directory.CreateDirectory(DataPaths.HeapDumpFolderPath(_dataDir)).FullName;
        if (!ForeignOwner.TryGiveToUsers(dir))
        {
            return; // handing ownership to another principal needs elevation
        }

        var warnings = new List<string>();

        HeapDumpDirectory.TrustProblem(dir).Should().Contain("not owned by");
        HeapDumpDirectory.Prepare(_dataDir, warnings.Add).Should().BeNull("dumps are off when the folder is not trusted");

        warnings.Should().ContainSingle().Which.Should().Contain("not owned by").And.Contain(dir);
        new DirectoryInfo(dir).GetAccessControl().AreAccessRulesProtected.Should()
            .BeFalse("an untrusted folder is refused, not restricted and then used");
    }

    [Fact]
    public void Prune_keeps_only_the_newest_dumps_and_leaves_other_files_alone()
    {
        var dir = DataPaths.ResolveHeapDumpDirectory(_dataDir);
        var now = DateTime.UtcNow;
        for (var i = 0; i < 4; i++)
        {
            var dump = Path.Combine(dir, $"java_pid{i}.hprof");
            File.WriteAllText(dump, "dump");
            File.SetLastWriteTimeUtc(dump, now.AddMinutes(i)); // pid3 newest
        }

        var note = Path.Combine(dir, "readme.txt");
        File.WriteAllText(note, "not a dump");

        var deleted = HeapDumpDirectory.Prune(dir, keep: 2);

        deleted.Select(Path.GetFileName).Should().BeEquivalentTo("java_pid0.hprof", "java_pid1.hprof");
        Directory.GetFiles(dir, "*.hprof").Select(Path.GetFileName).Should().BeEquivalentTo("java_pid2.hprof", "java_pid3.hprof");
        File.Exists(note).Should().BeTrue();
    }

    [Fact]
    public void Clear_removes_every_dump_and_does_not_create_a_missing_folder()
    {
        var dir = DataPaths.ResolveHeapDumpDirectory(_dataDir);
        File.WriteAllText(Path.Combine(dir, "java_pid1.hprof"), "dump");

        HeapDumpDirectory.Clear(_dataDir);

        Directory.GetFiles(dir, "*.hprof").Should().BeEmpty();

        Directory.Delete(dir, recursive: true);
        HeapDumpDirectory.Clear(_dataDir);
        Directory.Exists(dir).Should().BeFalse();
    }

    [Fact]
    public void Prepare_applies_the_retention_cap()
    {
        var dir = DataPaths.ResolveHeapDumpDirectory(_dataDir);
        for (var i = 0; i < HeapDumpDirectory.RetainedDumps + 3; i++)
        {
            var dump = Path.Combine(dir, $"java_pid{i}.hprof");
            File.WriteAllText(dump, "dump");
            File.SetLastWriteTimeUtc(dump, DateTime.UtcNow.AddMinutes(i));
        }

        HeapDumpDirectory.Prepare(_dataDir);

        Directory.GetFiles(dir, "*.hprof").Should().HaveCount(HeapDumpDirectory.RetainedDumps);
    }

    [Fact]
    public void Prune_of_a_missing_folder_warns_instead_of_throwing()
    {
        var warnings = new List<string>();

        var deleted = HeapDumpDirectory.Prune(Path.Combine(_dataDir, "missing"), 2, warnings.Add);

        deleted.Should().BeEmpty();
        warnings.Should().ContainSingle();
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void Prepare_restricts_the_folder_like_the_secret_file()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var warnings = new List<string>();
        var dir = HeapDumpDirectory.Prepare(_dataDir, warnings.Add)!;

        warnings.Should().BeEmpty();
        var security = new DirectoryInfo(dir).GetAccessControl(AccessControlSections.Access);
        security.AreAccessRulesProtected.Should().BeTrue("a dump holds the agent secret; inherited read access must not reach it");

        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        rules.Should().OnlyContain(r => !r.IsInherited);
        rules.Should().OnlyContain(r => r.AccessControlType == AccessControlType.Allow);

        var allowed = rules.Select(r => r.IdentityReference).ToHashSet();
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        using var current = WindowsIdentity.GetCurrent();
        allowed.Should().BeSubsetOf(new IdentityReference[] { system, admins, current.User! });
        allowed.Should().Contain([system, admins]);
        allowed.Should().NotContain(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null));

        if (current.User != system && current.User != admins)
        {
            rules.Should().Contain(r => r.IdentityReference == current.User
                && (r.FileSystemRights & FileSystemRights.Modify) == FileSystemRights.Modify,
                "the service identity writes the dumps and prunes them");
        }

        // Idempotent: a second start re-applies the same DACL without failing.
        HeapDumpDirectory.Prepare(_dataDir, warnings.Add);
        warnings.Should().BeEmpty();
    }

    [Fact]
    public void Uninstall_purge_removes_the_heap_dump_folder_with_its_dumps()
    {
        // The folder is inside the data directory, so the recursive purge is what removes it - including when it
        // carries its own protected DACL. This pins that it is not placed anywhere purge would miss.
        var dir = HeapDumpDirectory.Prepare(_dataDir)!;
        File.WriteAllText(Path.Combine(dir, "java_pid42.hprof"), "dump");
        var basePath = Path.GetDirectoryName(_dataDir)!;
        var messages = new List<string>();

        // A temp folder is deep enough for IsSafeToDelete (it refuses roots and system folders).
        UninstallCleanup.Purge(basePath, _dataDir, messages.Add);

        Directory.Exists(dir).Should().BeFalse(string.Join(Environment.NewLine, messages));
        Directory.Exists(_dataDir).Should().BeFalse();
    }

    [Fact]
    public void A_file_with_the_folder_name_turns_dumps_off_instead_of_being_the_dump_path()
    {
        Directory.CreateDirectory(_dataDir);
        var file = DataPaths.HeapDumpFolderPath(_dataDir);
        File.WriteAllText(file, "keep");
        var warnings = new List<string>();

        HeapDumpDirectory.Prepare(_dataDir, warnings.Add).Should().BeNull("the JVM would write the dump over the file");

        warnings.Should().ContainSingle();
        File.ReadAllText(file).Should().Be("keep");
    }
}
