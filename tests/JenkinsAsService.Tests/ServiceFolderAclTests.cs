// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

public sealed class ServiceFolderAclTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(
        Path.Join(Path.GetTempPath(), "JAS_Acl_" + Guid.NewGuid().ToString("N")[..8])).FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Fact]
    public void AFileTheServiceIdentityOwnsIsATrustedInput()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // file owners are a Windows check here
        }

        var path = Path.Join(_dir, "logging.properties");
        File.WriteAllText(path, ".level=INFO\n");

        ServiceFolderAcl.UntrustedOwnerProblem(ConfigKeys.Remoting.LoggingConfigPath, path).Should().BeNull();
    }

    [Fact]
    public void AFileWhoseOwnerCannotBeReadIsRefusedBySettingAndPath()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // file owners are a Windows check here
        }

        var path = Path.Join(_dir, "missing.pem");

        ServiceFolderAcl.UntrustedOwnerProblem(ConfigKeys.CaCertificate, path).Should()
            .Contain(ConfigKeys.CaCertificate).And.Contain(path).And.Contain("owner");
    }

    [Fact]
    public void AFileAnotherUserOwnsIsRefusedBySettingAndPath()
    {
        var path = Path.Join(_dir, "logging.properties");
        File.WriteAllText(path, ".level=INFO\n");
        if (!ForeignOwner.TryGiveToUsers(path))
        {
            return; // handing ownership to another principal needs elevation
        }

        ServiceFolderAcl.UntrustedOwnerProblem(ConfigKeys.Remoting.LoggingConfigPath, path).Should()
            .Contain(ConfigKeys.Remoting.LoggingConfigPath).And.Contain(path).And.Contain("not owned by");
        ServiceFolderAcl.IsOwnedByService(new FileInfo(path)).Should().BeFalse();
    }

    [Fact]
    public void AFolderAnotherUserOwnsIsNotTheServices()
    {
        var folder = Directory.CreateDirectory(Path.Join(_dir, "planted")).FullName;
        if (!ForeignOwner.TryGiveToUsers(folder))
        {
            return; // handing ownership to another principal needs elevation
        }

        ServiceFolderAcl.IsOwnedByService(new DirectoryInfo(folder), ServiceFolderAcl.CurrentUser()).Should().BeFalse();
    }

    [Fact]
    public void AServiceIdentityReadOnceAnswersAsReadingItPerFolderDoes()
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
