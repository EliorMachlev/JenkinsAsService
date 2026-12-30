// Copyright (c) 2024 All rights reserved

using FluentAssertions;
using JenkinsAsService;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Serilog.Events;
using Xunit;

namespace JenkinsAsService.Tests;

/// <summary>
/// <see cref="LogLevelController"/> reads <c>Logging:Level</c> as the level name it is in version 2 (it was a
/// <c>DebugMode</c> switch in version 1). Its switch is static, so these run one at a time.
/// </summary>
[Collection(ConsoleCapture.Name)]
public sealed class LogLevelControllerTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("log-level-").FullName;

    private string Report => Path.Join(_folder, JavaReport.FileName);

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    [Theory]
    [InlineData("""{"Version":2,"Logging":{"Level":"Debug"}}""", LogEventLevel.Debug)]
    [InlineData("""{"Version":2,"Logging":{"Level":"debug"}}""", LogEventLevel.Debug)]
    [InlineData("""{"Version":2,"Logging":{"Level":"Verbose"}}""", LogEventLevel.Debug)]
    [InlineData("""{"Version":2,"Logging":{"Level":"Information"}}""", LogEventLevel.Information)]
    [InlineData("""{"Version":2,"Logging":{"Level":null}}""", LogEventLevel.Information)]
    [InlineData("""{"Version":2}""", LogEventLevel.Information)]
    public async Task TheLevelFollowsLoggingLevel(string json, LogEventLevel expected)
    {
        var before = LogLevelController.Switch.MinimumLevel;
        try
        {
            LogLevelController.Switch.MinimumLevel = expected == LogEventLevel.Debug
                ? LogEventLevel.Information
                : LogEventLevel.Debug;
            using var controller = new LogLevelController(Configuration(json),
                Settings(), new JavaReportFile(), NullLogger<LogLevelController>.Instance);

            await controller.StartAsync(CancellationToken.None);

            LogLevelController.Switch.MinimumLevel.Should().Be(expected);
            await controller.StopAsync(CancellationToken.None);
        }
        finally
        {
            LogLevelController.Switch.MinimumLevel = before;
        }
    }

    [Fact]
    public async Task ARefusedLevelLeavesTheLevelAsItIs()
    {
        var before = LogLevelController.Switch.MinimumLevel;
        try
        {
            LogLevelController.Switch.MinimumLevel = LogEventLevel.Debug;
            using var controller = new LogLevelController(Configuration("""{"Version":2,"Logging":{"Level":"Loud"}}"""),
                Settings(), new JavaReportFile(), NullLogger<LogLevelController>.Instance);

            await controller.StartAsync(CancellationToken.None);

            LogLevelController.Switch.MinimumLevel.Should().Be(LogEventLevel.Debug);
            await controller.StopAsync(CancellationToken.None);
        }
        finally
        {
            LogLevelController.Switch.MinimumLevel = before;
        }
    }

    [Theory]
    [InlineData("Verbose", true)]
    [InlineData("Debug", false)]
    [InlineData("Information", false)]
    [InlineData(null, false)]
    [InlineData("Loud", true)] // refused: the level is still what it was
    public async Task OnlyVerboseKeepsTheJavaReport(string? level, bool kept)
    {
        var before = LogLevelController.Switch.MinimumLevel;
        try
        {
            // At a start...
            await File.WriteAllTextAsync(Report, "an earlier start's", TestContext.Current.CancellationToken);
            using (var starting = new LogLevelController(Level(level), Settings(), new JavaReportFile(), NullLogger<LogLevelController>.Instance))
            {
                await starting.StartAsync(CancellationToken.None);
            }

            File.Exists(Report).Should().Be(kept);

            // ...and when the file changes under a running service.
            var configuration = Level("Verbose");
            using var running = new LogLevelController(configuration, Settings(), new JavaReportFile(), NullLogger<LogLevelController>.Instance);
            await running.StartAsync(CancellationToken.None);
            await File.WriteAllTextAsync(Report, "this start's", TestContext.Current.CancellationToken);

            configuration[$"{ConfigKeys.Section}:{ConfigKeys.Logging.LevelPath}"] = level;
            configuration.Reload();

            File.Exists(Report).Should().Be(kept);
        }
        finally
        {
            LogLevelController.Switch.MinimumLevel = before;
        }
    }

    [Fact]
    public void AConfiguredFileAtTheReportsNameIsNotDeleted()
    {
        File.WriteAllText(Report, "a certificate");

        new JavaReportFile().Delete(
            new ServiceSettings { Folders = { Data = _folder }, CaCertificate = JavaReport.FileName }, NullLogger.Instance);

        File.Exists(Report).Should().BeTrue();
    }

    private IOptions<ServiceSettings> Settings() => Options.Create(new ServiceSettings { Folders = { Data = _folder } });

    private static IConfigurationRoot Level(string? level) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection([new($"{ConfigKeys.Section}:{ConfigKeys.Logging.LevelPath}", level)])
            .Build();

    private static IConfiguration Configuration(string json) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(JenkinsConfigFile.Flatten(JenkinsConfigFile.Parse(json, out _)))
            .Build();
}
