// Copyright (c) 2024 All rights reserved

using System.Security.AccessControl;
using System.Security.Principal;
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class AgentSecretFileTests : IDisposable
{
    private readonly TempDirectory _tempDir = new("JAS_Secret_");

    public void Dispose() => _tempDir.Dispose();

    [Fact]
    public void Write_persists_secret_verbatim_without_bom_or_newline()
    {
        const string secret = "s3cr3t-jnlp-token";

        var path = AgentSecretFile.Write(_tempDir, secret);

        Path.GetFileName(path).Should().Be(AgentSecretFile.FileName);
        // Read raw bytes: must equal the UTF-8 secret exactly — no BOM prefix, no trailing newline.
        File.ReadAllBytes(path).Should().Equal(System.Text.Encoding.UTF8.GetBytes(secret));
    }

    [Fact]
    public void Write_overwrites_existing_file()
    {
        AgentSecretFile.Write(_tempDir, "first");
        var path = AgentSecretFile.Write(_tempDir, "second");

        File.ReadAllText(path).Should().Be("second");
    }

    [Fact]
    public void Write_replaces_an_empty_folder_left_at_the_name()
    {
        // A folder at the secret file's name used to fail every agent start.
        Directory.CreateDirectory(Path.Join(_tempDir, AgentSecretFile.FileName));

        var path = AgentSecretFile.Write(_tempDir, "s3cret");

        File.ReadAllText(path).Should().Be("s3cret");
    }

    [Fact]
    public void Write_names_a_folder_with_content_in_the_way_and_leaves_it_alone()
    {
        var folder = Path.Join(_tempDir, AgentSecretFile.FileName);
        var inside = Path.Join(folder, "keep.txt");
        Directory.CreateDirectory(folder);
        File.WriteAllText(inside, "keep");

        var act = () => AgentSecretFile.Write(_tempDir, "s3cret");

        act.Should().Throw<InvalidOperationException>().WithMessage("*folder*")
            .Which.Message.Should().NotContain("s3cret");
        File.Exists(inside).Should().BeTrue("a folder the service did not make is not emptied");
    }

    [Fact]
    public void Write_replaces_a_link_at_the_name_without_writing_through_it()
    {
        var target = Path.Join(_tempDir, "elsewhere.txt");
        File.WriteAllText(target, "untouched");
        try
        {
            File.CreateSymbolicLink(Path.Join(_tempDir, AgentSecretFile.FileName), target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // Windows needs Developer Mode or the privilege to create a symbolic link
        }

        var path = AgentSecretFile.Write(_tempDir, "s3cret");

        File.ReadAllText(target).Should().Be("untouched", "the secret must not land wherever a planted link points");
        new FileInfo(path).LinkTarget.Should().BeNull();
        File.ReadAllText(path).Should().Be("s3cret");
    }

    [Fact]
    public void Write_replaces_a_directory_link_at_the_name_and_leaves_its_target_alone()
    {
        var target = Directory.CreateDirectory(Path.Join(_tempDir, "elsewhere")).FullName;
        File.WriteAllText(Path.Join(target, "keep.txt"), "keep");
        try
        {
            Directory.CreateSymbolicLink(Path.Join(_tempDir, AgentSecretFile.FileName), target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // Windows needs Developer Mode or the privilege to create a symbolic link
        }

        var path = AgentSecretFile.Write(_tempDir, "s3cret");

        File.ReadAllText(path).Should().Be("s3cret");
        File.Exists(Path.Join(target, "keep.txt")).Should().BeTrue();
    }

    [Fact]
    public void Write_on_unix_is_owner_only()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // Windows restricts the file with a DACL instead; see Write_restricts_acl_to_system_and_admins
        }

        var path = AgentSecretFile.Write(_tempDir, "s3cret");

        File.GetUnixFileMode(path).Should().Be(UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    [Fact]
    public void Delete_removes_the_file_and_is_safe_on_missing_path()
    {
        var path = AgentSecretFile.Write(_tempDir, "x");

        AgentSecretFile.Delete(path);
        File.Exists(path).Should().BeFalse();

        // Second delete (already gone) and a null path must not throw.
        AgentSecretFile.Delete(path);
        AgentSecretFile.Delete(null);
    }

    [Fact]
    public void Write_restricts_acl_to_system_and_admins()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // ACL hardening is a Windows-only operation
        }

        var path = AgentSecretFile.Write(_tempDir, "secret");

        var security = new FileInfo(path).GetAccessControl();
        security.AreAccessRulesProtected.Should().BeTrue("inheritance must be broken on the secret file");

        var sids = security.GetAccessRules(true, false, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Select(r => ((SecurityIdentifier)r.IdentityReference).Value)
            .ToList();

        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value;
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value;
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null).Value;

        sids.Should().Contain(system);
        sids.Should().Contain(admins);
        sids.Should().NotContain(users, "the Users group must not be able to read the JNLP secret");
    }

    [Fact]
    public void Write_grants_the_writing_identity_write_and_delete_rights()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // ACL hardening is a Windows-only operation
        }

        var path = AgentSecretFile.Write(_tempDir, "secret");

        var current = WindowsIdentity.GetCurrent().User!;
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        // When the writer is its own (non-SYSTEM, non-Admins) identity, it must be able to overwrite the
        // file on the next agent restart and delete it at shutdown — otherwise a low-privilege service
        // account (e.g. NT SERVICE\Jenkins) is locked out after the first launch.
        if (current == system || current == admins)
        {
            return; // FullControl already covers write/delete via the SYSTEM/Admins ACEs
        }

        var rule = new FileInfo(path).GetAccessControl()
            .GetAccessRules(true, false, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Single(r => ((SecurityIdentifier)r.IdentityReference) == current);

        const FileSystemRights required = FileSystemRights.WriteData | FileSystemRights.Delete;
        (rule.FileSystemRights & required).Should().Be(required,
            "the writing identity must be able to overwrite and delete its own secret file");
    }

    [Fact]
    public void LaunchFileAt_names_only_the_launch_files_of_that_directory()
    {
        AgentSecretFile.LaunchFileAt(_tempDir, Path.Combine(_tempDir, AgentSecretFile.CertificateArgsFileName))
            .Should().Be(AgentSecretFile.CertificateArgsFileName);
        AgentSecretFile.LaunchFileAt(_tempDir, Path.Combine(_tempDir, AgentSecretFile.FileName.ToUpperInvariant()))
            .Should().Be(AgentSecretFile.FileName, "Windows paths are case-insensitive");
        AgentSecretFile.LaunchFileAt(_tempDir, Path.Combine(_tempDir, "sub", AgentSecretFile.FileName)).Should().BeNull();
        AgentSecretFile.LaunchFileAt(_tempDir, Path.Combine(_tempDir, "logging.properties")).Should().BeNull();
        AgentSecretFile.LaunchFileAt(_tempDir, null).Should().BeNull();
        AgentSecretFile.LaunchFileAt(_tempDir, Path.Combine(_tempDir, AgentPidFile.FileName))
            .Should().Be(AgentPidFile.FileName, "start-up kills by it, so no configured file may be it");
        AgentSecretFile.LaunchFileNames.Should().NotContain(AgentPidFile.FileName,
            "the launch files are deleted before the start-up guard reads agent.pid");
        AgentSecretFile.LaunchFileAt(_tempDir, _tempDir + "\\" + AgentSecretFile.FileName)
            .Should().Be(AgentSecretFile.FileName, "either separator names the same file");
        AgentSecretFile.LaunchFileAt(_tempDir + "/", _tempDir + "/" + AgentSecretFile.FileName)
            .Should().Be(AgentSecretFile.FileName);
    }

    /// <summary>
    /// An entry that appears at the name between the clear and the create makes the create fail. It is not the
    /// writer's: the failed write must leave it, not delete it on the way out.
    /// </summary>
    [Fact]
    public void A_file_that_appears_at_the_name_mid_write_is_not_deleted_by_the_failed_write()
    {
        var target = Path.Join(_tempDir, AgentSecretFile.FileName);
        AgentSecretFile.BeforeCreateForTests.Value = path =>
        {
            if (path == target)
            {
                File.WriteAllText(path, "theirs");
            }
        };

        try
        {
            var act = () => AgentSecretFile.Write(_tempDir, "secret");

            act.Should().Throw<InvalidOperationException>().WithMessage($"*{target}*");
            File.ReadAllText(target).Should().Be("theirs");
        }
        finally
        {
            AgentSecretFile.BeforeCreateForTests.Value = null;
        }
    }
}
