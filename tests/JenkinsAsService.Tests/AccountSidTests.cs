// Copyright (c) 2024 All rights reserved

using System.Security.Principal;
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class AccountSidTests
{
    private const string JenkinsServiceSid = "S-1-5-80-1814819820-3735751029-1300315571-615649680-2171313575";

    [Fact]
    public void A_virtual_service_account_is_computed_without_the_service_existing()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // SecurityIdentifier is Windows-only
        }

        // Must match `sc showsid Jenkins`.
        AccountSid.Resolve(@"NT SERVICE\Jenkins").Value.Should().Be(JenkinsServiceSid);
        AccountSid.Resolve(@"nt service\jenkins").Value.Should().Be(JenkinsServiceSid);
        AccountSid.Resolve(@"NT SERVICE\JasNoSuchService").Value.Should().StartWith("S-1-5-80-");
    }

    [Theory]
    [InlineData("LocalSystem", "S-1-5-18")]
    [InlineData(@"NT AUTHORITY\SYSTEM", "S-1-5-18")]
    [InlineData(@"NT AUTHORITY\LocalService", "S-1-5-19")]
    [InlineData(@"nt authority\local service", "S-1-5-19")]
    [InlineData(@"NT AUTHORITY\NetworkService", "S-1-5-20")]
    [InlineData(@"NT AUTHORITY\Network Service", "S-1-5-20")]
    public void The_service_managers_built_in_names_resolve(string account, string sid)
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // SecurityIdentifier is Windows-only
        }

        AccountSid.Resolve(account).Value.Should().Be(sid);
    }

    [Fact]
    public void A_dot_prefixed_local_account_resolves_like_the_machine_name_form()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // SecurityIdentifier is Windows-only
        }

        using var current = WindowsIdentity.GetCurrent();
        var parts = current.Name.Split('\\');
        if (!parts[0].Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase))
        {
            return; // a domain account has no ".\" form
        }

        AccountSid.Resolve(@".\" + parts[1]).Should().Be(current.User!);
    }

    [Fact]
    public void Other_accounts_are_translated()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // SecurityIdentifier is Windows-only
        }

        using var current = WindowsIdentity.GetCurrent();
        AccountSid.Resolve(current.Name).Should().Be(current.User!);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(@"NT SERVICE\")]
    public void A_blank_account_or_service_name_is_refused(string account)
    {
        var act = () => AccountSid.Resolve(account);

        act.Should().Throw<ArgumentException>();
    }
}
