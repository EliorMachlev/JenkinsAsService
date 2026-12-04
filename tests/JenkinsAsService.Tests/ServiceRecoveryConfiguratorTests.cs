// Copyright (c) 2024 All rights reserved

using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Covers the SCM interop as far as a test can without installing a service: the SCM connection, the
/// SafeHandle, and the error path. The successful ChangeServiceConfig2 call needs a real installed service
/// and is asserted for real by <c>Test-MsiLifecycle.ps1</c>, which reads the actions back with
/// <c>sc.exe qfailure</c> after a genuine install.
/// </summary>
public class ServiceRecoveryConfiguratorTests
{
    [Fact]
    public void Configure_reports_failure_for_a_service_that_does_not_exist()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // SCM is a Windows-only concept
        }

        var messages = new List<string>();

        // Reaches OpenSCManager and OpenService for real — a marshalling or SafeHandle mistake surfaces
        // here as an exception rather than the clean false this asserts.
        ServiceRecoveryConfigurator.Configure("JAS_NoSuchService_" + Guid.NewGuid().ToString("N"), messages.Add)
            .Should().BeFalse();

        messages.Should().ContainSingle()
            .Which.Should().StartWith("Error:").And.Contain("OpenService");
    }

    /// <summary>
    /// The values are the contract with the operator: three restarts 10s apart, count reset after a day.
    /// They previously lived in util:ServiceConfig authoring; pinning them keeps the move from silently
    /// changing recovery behaviour.
    /// </summary>
    [Fact]
    public void Recovery_settings_match_the_documented_policy()
    {
        ServiceRecoveryConfigurator.RestartAttempts.Should().Be(3);
        ServiceRecoveryConfigurator.RestartDelayMs.Should().Be(10_000);
        ServiceRecoveryConfigurator.ResetPeriodSeconds.Should().Be(86_400);
    }

    [Fact]
    public void FindMissingServices_tells_an_existing_service_from_a_missing_one()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        // RpcSs exists on every Windows machine; the GUID-named one on none. Real OpenService calls, unelevated.
        var missing = "JAS_NoSuchService_" + Guid.NewGuid().ToString("N");

        ServiceRecoveryConfigurator.FindMissingServices(["RpcSs", missing]).Should().Equal(missing);
        ServiceRecoveryConfigurator.FindMissingServices(["rpcss"]).Should().BeEmpty("SCM names are case-insensitive");
        ServiceRecoveryConfigurator.FindMissingServices([]).Should().BeEmpty();
    }

    [Fact]
    public void A_missing_dependency_fails_before_the_service_is_touched_and_is_named()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var messages = new List<string>();
        var missing = "JAS_NoSuchDependency_" + Guid.NewGuid().ToString("N");
        var lifecycle = new ServiceLifecycleOptions(10, DelayedAutoStart: false, Dependencies: ["RpcSs", missing]);

        // The target service does not exist either: had the check not come first, the message would be about
        // OpenService. A service name is not a secret, so naming it is allowed (and the point).
        ServiceRecoveryConfigurator.Configure("JAS_NoSuchService_" + Guid.NewGuid().ToString("N"), lifecycle, messages.Add)
            .Should().BeFalse();

        messages.Should().ContainSingle().Which.Should().StartWith("Error:")
            .And.Contain(missing).And.NotContain("RpcSs").And.NotContain("OpenService");
    }

    [Fact]
    public void Dependency_list_is_nul_separated_and_an_empty_one_clears_rather_than_keeps()
    {
        ServiceRecoveryConfigurator.BuildDependencyList(["Tcpip", "Dnscache"]).Should().Be("Tcpip\0Dnscache\0");
        ServiceRecoveryConfigurator.BuildDependencyList([]).Should().Be("\0",
            "a lone NUL is \"no dependencies\"; null would leave the existing ones in place");
    }

    [Fact]
    public void The_applied_settings_are_described_for_the_log()
    {
        ServiceRecoveryConfigurator.DescribeLifecycle(new ServiceLifecycleOptions(10, true, ["Tcpip", "Dnscache"]))
            .Should().Be("Pre-shutdown timeout 25s (stop timeout 10s + 15s); delayed auto-start on; dependencies: Tcpip, Dnscache.");
    }
}
