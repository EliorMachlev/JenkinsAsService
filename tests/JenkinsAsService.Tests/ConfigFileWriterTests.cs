// Copyright (c) 2024 All rights reserved

using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using FluentAssertions;

namespace JenkinsAsService.Tests;

public sealed class ConfigFileWriterTests : IDisposable
{
    private const int TempDirSuffixLength = 8;
    private readonly string _tempDir;
    private readonly string _file;

    public ConfigFileWriterTests()
    {
        _tempDir = Path.Join(Path.GetTempPath(), "JAS_CfgW_" + Guid.NewGuid().ToString("N")[..TempDirSuffixLength]);
        Directory.CreateDirectory(_tempDir);
        _file = Path.Join(_tempDir, "appsettings.json");
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public void Writes_a_new_file_with_the_bytes_WriteAllText_writes_and_leaves_no_temp_file()
    {
        var expected = Path.Join(_tempDir, "expected.json");
        File.WriteAllText(expected, "{ \"a\": \"é\" }", Encoding.UTF8);

        ConfigFileWriter.Write(_file, "{ \"a\": \"é\" }");

        File.ReadAllBytes(_file).Should().Equal(File.ReadAllBytes(expected));
        Directory.GetFiles(_tempDir, "*.tmp").Should().BeEmpty();
    }

    [Fact]
    public void Replaces_an_existing_file_whole_and_leaves_no_temp_file()
    {
        File.WriteAllText(_file, new string('x', 4096));

        ConfigFileWriter.Write(_file, "{}");

        File.ReadAllText(_file).Should().Be("{}");
        Directory.GetFiles(_tempDir, "*.tmp").Should().BeEmpty();
    }

    [Fact]
    public void A_failed_write_leaves_no_temp_file_behind()
    {
        // A folder where the file should be: the rename onto it fails after the temp file was written.
        Directory.CreateDirectory(_file);

        var act = () => ConfigFileWriter.Write(_file, "{}");

        act.Should().Throw<Exception>().Where(e => e is IOException || e is UnauthorizedAccessException);
        Directory.GetFiles(_tempDir, "*.tmp").Should().BeEmpty();
    }

    [Fact]
    public void With_a_security_descriptor_a_new_file_is_created_under_it()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // DACLs are Windows-only
        }

        ConfigFileWriter.Write(_file, "{}", ConfigAclHardener.SecurityFor(WindowsIdentity.GetCurrent().Name));

        var security = new FileInfo(_file).GetAccessControl();
        security.AreAccessRulesProtected.Should().BeTrue();
        SidsOf(security).Should().NotContain(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null).Value);
    }

    [Fact]
    public void With_a_security_descriptor_an_existing_file_loses_its_inherited_access()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // DACLs are Windows-only
        }

        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        File.WriteAllText(_file, "{}");
        var seeded = new FileInfo(_file).GetAccessControl();
        seeded.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.Read, AccessControlType.Allow));
        new FileInfo(_file).SetAccessControl(seeded);

        ConfigFileWriter.Write(_file, "{ \"b\": 1 }", ConfigAclHardener.SecurityFor(WindowsIdentity.GetCurrent().Name));

        File.ReadAllText(_file).Should().Be("{ \"b\": 1 }");
        var security = new FileInfo(_file).GetAccessControl();
        security.AreAccessRulesProtected.Should().BeTrue();
        SidsOf(security).Should().NotContain(users.Value, "File.Replace keeps the destination's DACL, so it is set first");
    }

    [Fact]
    public void Without_a_security_descriptor_an_existing_file_keeps_its_DACL()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // DACLs are Windows-only
        }

        File.WriteAllText(_file, "{}");
        new FileInfo(_file).SetAccessControl(ConfigAclHardener.SecurityFor(WindowsIdentity.GetCurrent().Name));

        ConfigFileWriter.Write(_file, "{ \"c\": 1 }");

        new FileInfo(_file).GetAccessControl().AreAccessRulesProtected.Should().BeTrue();
    }

    private static List<string> SidsOf(FileSecurity security) =>
        security.GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Select(r => ((SecurityIdentifier)r.IdentityReference).Value)
            .ToList();
}
