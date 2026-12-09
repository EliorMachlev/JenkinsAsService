// Copyright (c) 2024 All rights reserved

using System.Security.AccessControl;
using System.Security.Principal;
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class AgentSecretFileTests : IDisposable
{
    private const int TempDirSuffixLength = 8;
    private readonly string _tempDir;

    public AgentSecretFileTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "JAS_Secret_" + Guid.NewGuid().ToString("N")[..TempDirSuffixLength]);
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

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
    }
}
