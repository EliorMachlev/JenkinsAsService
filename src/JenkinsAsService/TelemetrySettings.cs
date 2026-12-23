// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>OpenTelemetry metrics export (<c>Telemetry</c>).</summary>
public sealed class TelemetrySettings
{
    /// <summary>Export metrics over OTLP. Default false.</summary>
    public bool Enabled { get; set; }

    /// <summary>The OTLP endpoint, an absolute http:// or https:// URL such as <c>http://localhost:4317</c>.</summary>
    public string OtlpEndpoint { get; set; } = "";

    /// <summary>The service name the metrics carry. Default JenkinsAsService.</summary>
    public string ServiceName { get; set; } = "JenkinsAsService";

    internal const string OtlpEndpointPath = ConfigKeys.Telemetry.OtlpEndpointPath;
    internal const string ServiceNamePath = ConfigKeys.Telemetry.ServiceNamePath;

    /// <summary>
    /// Why the enabled telemetry settings cannot be used, or null: <see cref="EndpointProblem"/>, then a blank
    /// <see cref="ServiceName"/>, which OpenTelemetry refuses only once the host is running ("terminated
    /// unexpectedly", the setting unnamed). Not judged while export is skipped (disabled, or no endpoint).
    /// </summary>
    internal static string? Problem(TelemetrySettings telemetry) =>
        EndpointProblem(telemetry)
        ?? (telemetry.Enabled && !string.IsNullOrWhiteSpace(telemetry.OtlpEndpoint)
            && string.IsNullOrWhiteSpace(telemetry.ServiceName)
                ? $"'{ServiceNamePath}' must not be empty when metrics are exported; remove it to use JenkinsAsService."
                : null);

    /// <summary>
    /// Why an enabled <see cref="OtlpEndpoint"/> cannot be used, or null. Checked before the exporter is built: a value
    /// that is no URL would otherwise throw while the host is built ("terminated unexpectedly", the setting unnamed),
    /// and one such as <c>localhost:4317</c> parses with <c>localhost</c> as its scheme and exports nothing, silently.
    /// Empty is not a problem: it is warned about and export is skipped. The value itself is not echoed.
    /// </summary>
    internal static string? EndpointProblem(TelemetrySettings telemetry) =>
        !telemetry.Enabled || string.IsNullOrWhiteSpace(telemetry.OtlpEndpoint)
        || (Uri.TryCreate(telemetry.OtlpEndpoint.Trim(), UriKind.Absolute, out var uri)
            && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)
            && !string.IsNullOrEmpty(uri.Host))
            ? null
            : $"'{OtlpEndpointPath}' must be an absolute http:// or https:// URL, such as http://localhost:4317. " +
              "Leave it empty not to export metrics.";
}
