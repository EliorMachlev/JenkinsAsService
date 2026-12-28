// Copyright (c) 2024 All rights reserved

using System.Security.AccessControl;
using System.Security.Principal;
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class ServiceAclTests
{
    [Fact]
    public void AProtectedFileGrantsSYSTEMAdministratorsAndThePrincipalAndInheritsNothing()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // ACLs are a Windows-only concept
        }

        var principal = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

        var security = ServiceAcl.ProtectedFile(principal, FileSystemRights.Read);

        security.AreAccessRulesProtected.Should().BeTrue();
        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>().ToList();
        rules.Select(r => (r.IdentityReference, r.FileSystemRights, r.InheritanceFlags)).Should().BeEquivalentTo(
        [
            ((IdentityReference)ServiceAcl.LocalSystem, FileSystemRights.FullControl, InheritanceFlags.None),
            (ServiceAcl.Administrators, FileSystemRights.FullControl, InheritanceFlags.None),
            (principal, FileSystemRights.Read | FileSystemRights.Synchronize, InheritanceFlags.None),
        ]);
    }

    [Fact]
    public void AProtectedFolderWithoutAPrincipalGrantsOnlySYSTEMAndAdministratorsToEverythingInIt()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // ACLs are a Windows-only concept
        }

        var security = ServiceAcl.ProtectedDirectory(principal: null, FileSystemRights.Modify);

        security.AreAccessRulesProtected.Should().BeTrue();
        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>().ToList();
        rules.Select(r => r.IdentityReference).Should().BeEquivalentTo(
            [(IdentityReference)ServiceAcl.LocalSystem, ServiceAcl.Administrators]);
        rules.Should().OnlyContain(r =>
            r.InheritanceFlags == (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit));
    }

    [Fact]
    public void SYSTEMAndAdministratorsArePrivilegedAndOrdinaryUsersAreNot()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // SIDs are a Windows-only concept
        }

        ServiceAcl.IsPrivileged(ServiceAcl.LocalSystem).Should().BeTrue();
        ServiceAcl.IsPrivileged(ServiceAcl.Administrators).Should().BeTrue();
        ServiceAcl.IsPrivileged(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null)).Should().BeFalse();
    }

    [Theory]
    [InlineData(typeof(IdentityNotMappedException), true)]
    [InlineData(typeof(UnauthorizedAccessException), true)]
    [InlineData(typeof(PrivilegeNotHeldException), true)]
    [InlineData(typeof(System.Security.SecurityException), true)]
    [InlineData(typeof(IOException), true)]
    [InlineData(typeof(InvalidOperationException), false)]
    [InlineData(typeof(ArgumentException), false)]
    public void OnlyACLFailuresAreACLExceptions(Type type, bool expected)
    {
        if (!OperatingSystem.IsWindows() && type.Namespace is "System.Security.Principal" or "System.Security.AccessControl")
        {
            return; // these exceptions cannot even be constructed off Windows
        }

        ServiceAcl.IsAclException((Exception)Activator.CreateInstance(type)!).Should().Be(expected);
    }
}
