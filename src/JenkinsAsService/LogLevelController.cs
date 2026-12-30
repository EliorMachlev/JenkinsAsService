// Copyright (c) 2024 All rights reserved

using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Serilog.Core;
using Serilog.Events;

namespace JenkinsAsService;

/// <summary>
/// Keeps Serilog's minimum level in step with <c>Logging:Level</c> while the service is running.
/// <para>
/// Diagnosing a crash-loop used to require editing the config and <em>restarting the service</em> — which
/// destroys the very state you were trying to observe, and on a build node means dropping the agent. The
/// level now lives in a <see cref="LoggingLevelSwitch"/> that this hosted service re-points whenever
/// appsettings.json changes on disk.
/// </para>
/// </summary>
internal sealed class LogLevelController : IHostedService, IDisposable
{
    /// <summary>
    /// The switch the Serilog pipeline is built around. Static because the logger is created in
    /// <c>Program.cs</c> before the host (and therefore before DI) exists, and both sides must share
    /// the one instance for a change to reach the running pipeline.
    /// </summary>
    internal static readonly LoggingLevelSwitch Switch = new(LogEventLevel.Information);

    private readonly IConfiguration _configuration;
    private readonly ServiceSettings _settings; // as at start: where this run's JVM report is
    private readonly JavaReportFile _javaReport;
    private readonly ILogger<LogLevelController> _logger;
    private IDisposable? _subscription;
    private string? _reportedProblems;

    // The configuration, not IOptionsMonitor: on a reload with a mistyped value anywhere in the file the monitor's
    // binder throws inside the file watcher's callback, where nobody sees it, and the level change is dropped.
    public LogLevelController(IConfiguration configuration, IOptions<ServiceSettings> settings,
        JavaReportFile javaReport, ILogger<LogLevelController> logger)
    {
        _configuration = configuration;
        _settings = settings.Value;
        _javaReport = javaReport;
        _logger = logger;
    }

    /// <summary>The level <paramref name="debugMode"/> selects. The only place the mapping is defined.</summary>
    internal static LogEventLevel LevelFor(bool debugMode) =>
        debugMode ? LogEventLevel.Debug : LogEventLevel.Information;

    public Task StartAsync(CancellationToken cancellationToken)
    {
        Reload(initial: true);
        _subscription = ChangeToken.OnChange(_configuration.GetReloadToken, () => Reload(initial: false));
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        _subscription?.Dispose();
        _subscription = null;
        return Task.CompletedTask;
    }

    /// <summary>
    /// Applies <c>Logging:Level</c> as the file now has it. A value the binder would refuse is reported (once per
    /// change), and a refused value leaves the level as it is; the next start fails on it, as at any start.
    /// </summary>
    private void Reload(bool initial)
    {
        var problems = ConfigValueTypes.Check(_configuration);
        var reported = string.Join("\n", problems.Select(p => p.Message));
        if (!initial && problems.Count > 0 && reported != _reportedProblems)
        {
            _logger.ChangedSettingsRefused(reported);
        }

        _reportedProblems = reported;
        var levelKey = $"{ConfigKeys.Section}:{ConfigKeys.Logging.LevelPath}";
        if (problems.Any(p => string.Equals(p.Key, levelKey, StringComparison.OrdinalIgnoreCase)))
        {
            return;
        }

        var level = _configuration.GetValue<ServiceLogLevel>(levelKey);
        if (level == ServiceLogLevel.Verbose)
        {
            _javaReport.Want();
        }
        else
        {
            _javaReport.Delete(_settings, _logger);
        }

        Apply(LoggingSettings.IsDebug(level), initial);
    }

    private void Apply(bool debugMode, bool initial)
    {
        var level = LevelFor(debugMode);
        if (Switch.MinimumLevel == level)
        {
            return; // OnChange can fire more than once for a single save — don't log a change that isn't one.
        }

        Switch.MinimumLevel = level;
        if (!initial)
        {
            // Logged at Warning so it is visible in the Event Log too: a level change explains a sudden
            // change in log volume, and an operator reading the file later needs to know when it happened.
            _logger.LogLevelChanged(level);
        }
    }

    public void Dispose() => _subscription?.Dispose();
}
