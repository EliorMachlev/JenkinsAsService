// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

public sealed class ServiceFolderAclTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(
        Path.Join(Path.GetTempPath(), "JAS_Acl_" + Guid.NewGuid().ToString("N")[..8])).FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Fact]
    public void A_file_the_service_identity_owns_is_a_trusted_input()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // file owners are a Windows check here
        }

        var path = Path.Join(_dir, "logging.properties");
        File.WriteAllText(path, ".level=INFO\n");

        ServiceFolderAcl.UntrustedOwnerProblem(ConfigKeys.Agent.LoggingConfigPath, path).Should().BeNull();
    }

    [Fact]
    public void A_file_whose_owner_cannot_be_read_is_refused_by_setting_and_path()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // file owners are a Windows check here
        }

        var path = Path.Join(_dir, "missing.pem");

        ServiceFolderAcl.UntrustedOwnerProblem(ConfigKeys.Connection.CaCertificatePath, path).Should()
            .Contain(ConfigKeys.Connection.CaCertificatePath).And.Contain(path).And.Contain("owner");
    }

    [Fact]
    public void A_file_another_user_owns_is_refused_by_setting_and_path()
    {
        var path = Path.Join(_dir, "logging.properties");
        File.WriteAllText(path, ".level=INFO\n");
        if (!ForeignOwner.TryGiveToUsers(path))
        {
            return; // handing ownership to another principal needs elevation
        }

        ServiceFolderAcl.UntrustedOwnerProblem(ConfigKeys.Agent.LoggingConfigPath, path).Should()
            .Contain(ConfigKeys.Agent.LoggingConfigPath).And.Contain(path).And.Contain("not owned by");
        ServiceFolderAcl.IsOwnedByService(new FileInfo(path)).Should().BeFalse();
    }

    [Fact]
    public void A_folder_another_user_owns_is_not_the_services()
    {
        var folder = Directory.CreateDirectory(Path.Join(_dir, "planted")).FullName;
        if (!ForeignOwner.TryGiveToUsers(folder))
        {
            return; // handing ownership to another principal needs elevation
        }

        ServiceFolderAcl.IsOwnedByService(new DirectoryInfo(folder), ServiceFolderAcl.CurrentUser()).Should().BeFalse();
    }

    [Fact]
    public void A_service_identity_read_once_answers_as_reading_it_per_folder_does()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // file owners are a Windows check here
        }

        var folder = new DirectoryInfo(Directory.CreateDirectory(Path.Join(_dir, "temp")).FullName);
        var identity = ServiceFolderAcl.CurrentUser();

        identity.Should().NotBeNull();
        ServiceFolderAcl.IsOwnedByService(folder, identity).Should().BeTrue("the test created it");
        ServiceFolderAcl.IsOwnedByService(folder, identity).Should().Be(ServiceFolderAcl.IsOwnedByService(folder));
    }
}
