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

    [Fact]
    public void Grant_resolves_a_virtual_service_account_before_the_service_exists()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        // GrantDataAccess runs after InstallServices, but a by-hand run may precede the service; either way the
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

    private static List<FileSystemAccessRule> RulesFor(string directory, string sid, bool includeInherited) =>
        new DirectoryInfo(directory).GetAccessControl()
            .GetAccessRules(includeExplicit: true, includeInherited, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Where(r => ((SecurityIdentifier)r.IdentityReference).Value == sid
                && r.AccessControlType == AccessControlType.Allow)
            .ToList();
}
