// Copyright (c) 2024 All rights reserved

using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>The rules for <c>Jenkins:Service</c>: stop-timeout bounds and the arithmetic derived from it, and the dependency list.</summary>
public sealed class ServiceLifecycleTests
{
    [Theory]
    [InlineData(0, true)]
    [InlineData(10, true)]
    [InlineData(ServiceLifecycle.MaxStopTimeoutSeconds, true)]
    [InlineData(-1, false)]
    [InlineData(ServiceLifecycle.MaxStopTimeoutSeconds + 1, false)]
    public void Stop_timeout_is_valid_only_from_0_to_the_maximum(int seconds, bool valid) =>
        ServiceLifecycle.IsValidStopTimeoutSeconds(seconds).Should().Be(valid);

    [Theory]
    [InlineData(-5, 0)]
    [InlineData(30, 30)]
    [InlineData(123_456, ServiceLifecycle.MaxStopTimeoutSeconds)]
    public void Clamp_holds_the_stop_timeout_to_the_range(int configured, int expected) =>
        ServiceLifecycle.ClampStopTimeoutSeconds(configured).Should().Be(expected);

    [Theory]
    [InlineData(-5)]
    [InlineData(601)]
    public void FromSettings_refuses_an_out_of_range_stop_timeout_naming_the_setting_not_the_value(int seconds)
    {
        ServiceLifecycle.FromSettings(new WindowsServiceSettings { StopTimeoutSeconds = seconds }, out var error)
            .Should().BeNull();

        error.Should().Contain(ConfigKeys.Service.StopTimeoutSecondsPath)
            .And.NotContain(seconds.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    [Fact]
    public void Host_and_preshutdown_timeouts_outlast_the_stop_timeout_by_the_margin()
    {
        ServiceLifecycle.HostShutdownTimeout(10).Should().Be(TimeSpan.FromSeconds(10 + ServiceLifecycle.ShutdownMarginSeconds));
        ServiceLifecycle.PreshutdownTimeoutMs(10).Should().Be((10 + ServiceLifecycle.ShutdownMarginSeconds) * 1000);
        ServiceLifecycle.PreshutdownTimeoutMs(0).Should().BeGreaterThan(0, "even a kill-at-once stop needs time to tear down");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData(" ; , ")]
    public void Empty_dependency_list_means_none(string? value)
    {
        ServiceLifecycle.TryParseDependencies(value, out var error).Should().BeEmpty();
        error.Should().BeNull();
    }

    [Fact]
    public void Dependencies_are_split_trimmed_and_deduplicated_case_insensitively()
    {
        ServiceLifecycle.TryParseDependencies(" Tcpip ; Dnscache,tcpip,, LanmanWorkstation ", out var error)
            .Should().Equal("Tcpip", "Dnscache", "LanmanWorkstation");
        error.Should().BeNull();

        ServiceLifecycle.FormatDependencies(["Tcpip", "Dnscache"]).Should().Be("Tcpip;Dnscache");
    }

    [Theory]
    [InlineData("Tcpip;bad\\name")]
    [InlineData("bad/name")]
    [InlineData("bad\u0001name")]
    public void A_name_that_cannot_be_a_service_name_is_refused_without_being_echoed(string value)
    {
        ServiceLifecycle.TryParseDependencies(value, out var error).Should().BeNull();
        error.Should().NotBeNullOrEmpty().And.NotContain("bad");
    }

    [Fact]
    public void A_name_longer_than_the_scm_limit_is_refused()
    {
        ServiceLifecycle.TryParseDependencies(new string('x', ServiceLifecycle.MaxServiceNameLength + 1), out var error)
            .Should().BeNull();
        error.Should().Contain(ServiceLifecycle.MaxServiceNameLength.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    [Fact]
    public void FromSettings_resolves_every_field()
    {
        var options = ServiceLifecycle.FromSettings(
            new WindowsServiceSettings { StopTimeoutSeconds = 30, DelayedAutoStart = true, Dependencies = "Tcpip" },
            out var error);

        error.Should().BeNull();
        options!.StopTimeoutSeconds.Should().Be(30);
        options.DelayedAutoStart.Should().BeTrue();
        options.Dependencies.Should().Equal("Tcpip");
    }

    [Fact]
    public void FromSettings_names_the_setting_when_the_dependency_list_is_malformed()
    {
        ServiceLifecycle.FromSettings(new WindowsServiceSettings { Dependencies = "a/b" }, out var error)
            .Should().BeNull();
        error.Should().Contain("Service:Dependencies");
    }

    [Fact]
    public void Defaults_are_a_ten_second_stop_no_delayed_start_and_no_dependencies()
    {
        var settings = new ServiceSettings().Service;

        settings.StopTimeoutSeconds.Should().Be(10);
        settings.DelayedAutoStart.Should().BeFalse();
        settings.Dependencies.Should().BeEmpty();
    }
}
