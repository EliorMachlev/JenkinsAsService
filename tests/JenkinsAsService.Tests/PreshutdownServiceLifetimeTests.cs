// Copyright (c) 2024 All rights reserved

using System.ServiceProcess;
using FluentAssertions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;

namespace JenkinsAsService.Tests;

/// <summary>
/// Pins the private <see cref="ServiceBase"/> field <see cref="PreshutdownServiceLifetime"/> reaches into. If a
/// package update renames <c>_acceptedCommands</c>, the service would quietly fall back to the short SHUTDOWN
/// budget at every reboot; these fail the build's test run instead.
/// </summary>
public sealed class PreshutdownServiceLifetimeTests
{
    private const int AcceptStop = 0x1;
    private const int AcceptShutdown = 0x4;

    [Fact]
    public void The_accept_flag_can_be_set_on_a_ServiceBase()
    {
        using var service = new ServiceBase();

        PreshutdownServiceLifetime.TryAcceptPreshutdown(service).Should().BeTrue(
            "ServiceBase._acceptedCommands must still exist; see PreshutdownServiceLifetime");

        PreshutdownServiceLifetime.AcceptedCommandsOf(service)
            .Should().Be(AcceptStop | PreshutdownServiceLifetime.AcceptPreshutdown, "the flag is added, nothing removed");
        service.CanStop.Should().BeTrue();
    }

    [Fact]
    public void A_failed_service_reports_a_failure_exit_code_and_any_other_keeps_zero()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // ServiceBase is Windows-only
        }

        using var healthy = new ServiceBase();
        PreshutdownServiceLifetime.ReportExitStatus(healthy, new ServiceExitStatus());
        healthy.ExitCode.Should().Be(0, "a requested stop must not trigger SCM recovery");

        var status = new ServiceExitStatus();
        status.MarkFailed();
        using var failed = new ServiceBase();
        PreshutdownServiceLifetime.ReportExitStatus(failed, status);
        failed.ExitCode.Should().Be(ServiceExitStatus.FailureExitCode, "SCM recovery acts only on a non-zero exit code");
    }

    [Fact]
    public void The_lifetime_accepts_preshutdown_and_still_accepts_shutdown_and_stop()
    {
        using var lifetime = new PreshutdownServiceLifetime(
            Substitute.For<IHostEnvironment>(),
            Substitute.For<IHostApplicationLifetime>(),
            NullLoggerFactory.Instance,
            Options.Create(new HostOptions { ShutdownTimeout = ServiceLifecycle.HostShutdownTimeout(10) }),
            Options.Create(new WindowsServiceLifetimeOptions { ServiceName = "Jenkins" }),
            new ServiceExitStatus());

        lifetime.AcceptsPreshutdown.Should().BeTrue();
        PreshutdownServiceLifetime.AcceptedCommandsOf(lifetime).Should()
            .Be(AcceptStop | AcceptShutdown | PreshutdownServiceLifetime.AcceptPreshutdown,
                "SHUTDOWN stays as the fallback if pre-shutdown is ever not delivered");
    }
}
