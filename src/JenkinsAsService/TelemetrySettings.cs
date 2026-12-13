// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

public sealed class TelemetrySettings
{
    public bool Enabled { get; set; }
    public string OtlpEndpoint { get; set; } = "";
    public string ServiceName { get; set; } = "JenkinsAsService";

    internal const string OtlpEndpointPath = ConfigKeys.TelemetrySection + ":" + nameof(OtlpEndpoint);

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
