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
