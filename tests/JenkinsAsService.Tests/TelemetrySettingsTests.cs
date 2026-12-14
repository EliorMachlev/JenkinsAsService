// Copyright (c) 2024 All rights reserved

using FluentAssertions;

namespace JenkinsAsService.Tests;

public class TelemetrySettingsTests
{
    [Theory]
    [InlineData(true, "http://localhost:4317", "JenkinsAsService", null)]
    [InlineData(true, "localhost:4317", "JenkinsAsService", TelemetrySettings.OtlpEndpointPath)]
    [InlineData(true, "http://localhost:4317", "", TelemetrySettings.ServiceNamePath)]
    [InlineData(true, "http://localhost:4317", "   ", TelemetrySettings.ServiceNamePath)]
    // Not exported: nothing is built from the name, so nothing to refuse.
    [InlineData(true, "", "", null)]
    [InlineData(false, "http://localhost:4317", "", null)]
    public void A_setting_the_exporter_cannot_use_is_named_before_the_host_runs(
        bool enabled, string endpoint, string serviceName, string? named)
    {
        var problem = TelemetrySettings.Problem(
            new TelemetrySettings { Enabled = enabled, OtlpEndpoint = endpoint, ServiceName = serviceName });

        if (named is null)
        {
            problem.Should().BeNull();
        }
        else
        {
            problem.Should().Contain(named);
        }
    }
}
