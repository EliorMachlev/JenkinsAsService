// Copyright (c) 2024 All rights reserved

using System.Security.AccessControl;
using System.Security.Principal;
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class DataDirectoryAclTests : IDisposable
{
    private const int TempDirSuffixLength = 8;
    private readonly string _tempDir;

    public DataDirectoryAclTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "JAS_DataAcl_" + Guid.NewGuid().ToString("N")[..TempDirSuffixLength]);
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }

        GC.SuppressFinalize(this);
    }

    [Fact]
    public void Grant_gives_the_account_modify_access()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // ACLs are a Windows-only concept
        }

        var account = WindowsIdentity.GetCurrent().Name;

        DataDirectoryAcl.Grant(_tempDir, account).Should().BeTrue();

        var rule = RulesFor(_tempDir, WindowsIdentity.GetCurrent().User!.Value, includeInherited: false)
            .Should().ContainSingle().Subject;
        rule.FileSystemRights.Should().HaveFlag(FileSystemRights.Write);
        rule.FileSystemRights.Should().HaveFlag(FileSystemRights.Delete,
            "the service deletes its own secret file and rotates its logs");
    }

    /// <summary>
    /// The parent (normally %ProgramData%) lets every local user create files here and own what they create;
    /// inherited, that let them plant a jarCache jar or the download's staging file (A2).
    /// </summary>
    [Fact]
    public void Grant_protects_the_DACL_from_the_parent_and_leaves_no_Users_access()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // ACLs are a Windows-only concept
        }

        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var seeded = new DirectoryInfo(_tempDir).GetAccessControl();
        seeded.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.Modify,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None,
            AccessControlType.Allow));
        new DirectoryInfo(_tempDir).SetAccessControl(seeded);

        DataDirectoryAcl.Grant(_tempDir, WindowsIdentity.GetCurrent().Name).Should().BeTrue();

        var security = new DirectoryInfo(_tempDir).GetAccessControl();
        security.AreAccessRulesProtected.Should().BeTrue("nothing may be inherited from the parent");
        RulesFor(_tempDir, users.Value, includeInherited: true).Should().BeEmpty();
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
        {
            var rule = RulesFor(_tempDir, new SecurityIdentifier(sid, null).Value, includeInherited: false)
                .Should().ContainSingle().Subject;
            rule.FileSystemRights.Should().Be(FileSystemRights.FullControl);
            rule.InheritanceFlags.Should().Be(InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
        }
    }

    [Fact]
    public void Grant_propagates_to_existing_children_that_inherit()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var seeded = new DirectoryInfo(_tempDir).GetAccessControl();
        seeded.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.Modify,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None,
            AccessControlType.Allow));
        new DirectoryInfo(_tempDir).SetAccessControl(seeded);
        var child = Directory.CreateDirectory(Path.Join(_tempDir, "work", "remoting", "jarCache")).FullName;
        RulesFor(child, users.Value, includeInherited: true).Should().NotBeEmpty("the seed must reach the child");

        DataDirectoryAcl.Grant(_tempDir, WindowsIdentity.GetCurrent().Name).Should().BeTrue();

        RulesFor(child, users.Value, includeInherited: true).Should().BeEmpty();
        RulesFor(child, WindowsIdentity.GetCurrent().User!.Value, includeInherited: true).Should().NotBeEmpty();
    }

    /// <summary>
    /// A2, the half the root DACL cannot reach: an explicit ACE on an existing child (a user pre-created
    /// <c>agent\</c> or <c>work\remoting\jarCache</c> and granted themselves access) survives propagation.
    /// </summary>
    [Fact]
    public void Grant_strips_explicit_foreign_ACEs_from_existing_children()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var folder = Directory.CreateDirectory(Path.Join(_tempDir, "work", "remoting", "jarCache")).FullName;
        var file = Path.Join(folder, "planted.jar");
        File.WriteAllText(file, "x");
        GrantExplicitly(new DirectoryInfo(folder), users);
        GrantExplicitly(new FileInfo(file), users);

        DataDirectoryAcl.Grant(_tempDir, WindowsIdentity.GetCurrent().Name).Should().BeTrue();

        RulesFor(folder, users.Value, includeInherited: true).Should().BeEmpty();
        FileRulesFor(file, users.Value).Should().BeEmpty();
        RulesFor(folder, WindowsIdentity.GetCurrent().User!.Value, includeInherited: true).Should().NotBeEmpty(
            "the service account keeps its inherited Modify");
    }

    [Fact]
    public void Grant_strips_foreign_ACEs_from_a_child_that_blocks_inheritance()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var folder = Directory.CreateDirectory(Path.Join(_tempDir, "agent")).FullName;
        var security = new DirectoryInfo(folder).GetAccessControl();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None,
            AccessControlType.Allow));
        new DirectoryInfo(folder).SetAccessControl(security);

        DataDirectoryAcl.Grant(_tempDir, WindowsIdentity.GetCurrent().Name).Should().BeTrue();

        RulesFor(folder, users.Value, includeInherited: true).Should().BeEmpty();
        RulesFor(folder, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value, includeInherited: true)
            .Should().NotBeEmpty("a folder left with no SYSTEM entry goes back to inheriting rather than being locked");
    }

    /// <summary>
    /// Each entry is held open while its DACL is reset (so it cannot be swapped for a link meanwhile); the hold asks
    /// for attributes only, so a file another process is writing - a log - is still reset, not a sharing failure.
    /// </summary>
    [Fact]
    public void Grant_resets_a_file_another_process_has_open_for_writing()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var file = Path.Join(Directory.CreateDirectory(Path.Join(_tempDir, "logs")).FullName, "agent.log");
        File.WriteAllText(file, "x");
        GrantExplicitly(new FileInfo(file), users);

        using (new FileStream(file, FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
        {
            DataDirectoryAcl.Grant(_tempDir, WindowsIdentity.GetCurrent().Name).Should().BeTrue();
        }

        FileRulesFor(file, users.Value).Should().BeEmpty();
    }

    /// <summary>The secret file, heap-dump folder and temp folder carry their own protected DACLs; keep them.</summary>
    [Fact]
    public void Grant_keeps_the_protected_DACL_of_a_folder_the_service_hardened_itself()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var account = WindowsIdentity.GetCurrent().User!;
        var folder = Directory.CreateDirectory(Path.Join(_tempDir, "heapdumps")).FullName;
        new DirectoryInfo(folder).SetAccessControl(ServiceAcl.ProtectedDirectory(account, FileSystemRights.Modify));

        DataDirectoryAcl.Grant(_tempDir, WindowsIdentity.GetCurrent().Name).Should().BeTrue();

        var after = new DirectoryInfo(folder).GetAccessControl();
        after.AreAccessRulesProtected.Should().BeTrue();
        RulesFor(folder, account.Value, includeInherited: false).Should().ContainSingle();
    }

    [Fact]
    public void Grant_does_not_follow_a_junction_inside_the_tree()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var outside = Directory.CreateDirectory(Path.Join(Path.GetTempPath(), "JAS_Outside_" + Guid.NewGuid().ToString("N")[..TempDirSuffixLength])).FullName;
        try
        {
            GrantExplicitly(new DirectoryInfo(outside), users);
            var link = Path.Join(_tempDir, "work");
            if (!TryCreateJunction(link, outside))
            {
                return;
            }

            DataDirectoryAcl.Grant(_tempDir, WindowsIdentity.GetCurrent().Name).Should().BeTrue();

            RulesFor(outside, users.Value, includeInherited: false).Should().NotBeEmpty(
                "the link's target is not ours to change");
        }
        finally
        {
            Directory.Delete(Path.Join(_tempDir, "work"), recursive: false);
            Directory.Delete(outside, recursive: true);
        }
    }

    [Fact]
    public void Grant_takes_over_a_child_owned_by_someone_untrusted()
    {
        var folder = Directory.CreateDirectory(Path.Join(_tempDir, "agent")).FullName;
        if (!ForeignOwner.TryGiveToUsers(folder))
        {
            return; // handing ownership to another principal needs elevation
        }

        DataDirectoryAcl.Grant(_tempDir, WindowsIdentity.GetCurrent().Name).Should().BeTrue();

        new DirectoryInfo(folder).GetAccessControl(AccessControlSections.Owner)
            .GetOwner(typeof(SecurityIdentifier)).Should().NotBe(ForeignOwner.Users);
    }

    [Fact]
    public void Grant_resolves_a_virtual_service_account_before_the_service_exists()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        // GrantDataAccess runs after RegisterService, but a by-hand run may precede the service; either way the
        // SID is computed from the name, the same SID sc.exe gives the service.
        var account = @"NT SERVICE\JasNoSuchService" + Guid.NewGuid().ToString("N");

        DataDirectoryAcl.Grant(_tempDir, account).Should().BeTrue();

        RulesFor(_tempDir, AccountSid.Resolve(account).Value, includeInherited: false).Should().ContainSingle()
            .Which.FileSystemRights.Should().HaveFlag(FileSystemRights.Modify);
    }

    [Fact]
    public void Grant_refuses_a_link_instead_of_changing_its_target()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var target = Directory.CreateDirectory(Path.Join(_tempDir, "target")).FullName;
        var link = Path.Join(_tempDir, "link");
        try
        {
            Directory.CreateSymbolicLink(link, target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // creating a symbolic link needs Developer Mode or the privilege
        }

        var before = new DirectoryInfo(target).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access);
        var messages = new List<string>();

        DataDirectoryAcl.Grant(link, WindowsIdentity.GetCurrent().Name, messages.Add).Should().BeFalse();

        messages.Should().ContainSingle(m => m.StartsWith("Error:", StringComparison.Ordinal));
        new DirectoryInfo(target).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access)
            .Should().Be(before);
    }

    [Fact]
    public void Grant_refuses_a_drive_root_or_system_folder()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var messages = new List<string>();

        DataDirectoryAcl.Grant(Path.GetPathRoot(_tempDir)!, WindowsIdentity.GetCurrent().Name, messages.Add)
            .Should().BeFalse();
        DataDirectoryAcl.Grant(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            WindowsIdentity.GetCurrent().Name, messages.Add).Should().BeFalse();

        messages.Should().HaveCount(2).And.OnlyContain(m => m.StartsWith("Error:", StringComparison.Ordinal));
    }

    [Fact]
    public void Grant_is_idempotent()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var account = WindowsIdentity.GetCurrent().Name;
        var sid = WindowsIdentity.GetCurrent().User!.Value;

        // Runs on install, upgrade AND repair, so a second pass must replace the account's entry rather
        // than stack a duplicate on top of it.
        DataDirectoryAcl.Grant(_tempDir, account);
        DataDirectoryAcl.Grant(_tempDir, account);

        RulesFor(_tempDir, sid, includeInherited: false).Should().ContainSingle();
    }

    [Fact]
    public void Grant_creates_a_missing_directory()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var nested = Path.Combine(_tempDir, "not-yet-there");

        DataDirectoryAcl.Grant(nested, WindowsIdentity.GetCurrent().Name).Should().BeTrue();

        Directory.Exists(nested).Should().BeTrue();
    }

    [Fact]
    public void Grant_reports_failure_for_an_unresolvable_account()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var messages = new List<string>();

        // Returns false rather than throwing: the caller (the MSI custom action) decides whether an
        // unresolvable identity fails the install.
        DataDirectoryAcl.Grant(_tempDir, @"NO SUCH DOMAIN\nobody-" + Guid.NewGuid().ToString("N"), messages.Add)
            .Should().BeFalse();

        messages.Should().ContainSingle(m => m.StartsWith("Error:", StringComparison.Ordinal));
    }

    private static void GrantExplicitly(DirectoryInfo directory, SecurityIdentifier sid)
    {
        var security = directory.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None,
            AccessControlType.Allow));
        directory.SetAccessControl(security);
    }

    private static void GrantExplicitly(FileInfo file, SecurityIdentifier sid)
    {
        var security = file.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
        file.SetAccessControl(security);
    }

    private static List<FileSystemAccessRule> FileRulesFor(string file, string sid) =>
        new FileInfo(file).GetAccessControl()
            .GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Where(r => ((SecurityIdentifier)r.IdentityReference).Value == sid
                && r.AccessControlType == AccessControlType.Allow)
            .ToList();

    private static bool TryCreateJunction(string link, string target)
    {
        // mklink /J needs no privilege, unlike a symbolic link.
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

    private static List<FileSystemAccessRule> RulesFor(string directory, string sid, bool includeInherited) =>
        new DirectoryInfo(directory).GetAccessControl()
            .GetAccessRules(includeExplicit: true, includeInherited, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Where(r => ((SecurityIdentifier)r.IdentityReference).Value == sid
                && r.AccessControlType == AccessControlType.Allow)
            .ToList();
}
