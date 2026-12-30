// Copyright (c) 2024 All rights reserved

using FluentAssertions;
using JenkinsAsService;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Serilog.Events;
using Xunit;

namespace JenkinsAsService.Tests;

/// <summary>
/// <see cref="LogLevelController"/> reads <c>Logging:Level</c> as the level name it is in version 2 (it was a
/// <c>DebugMode</c> switch in version 1). Its switch is static, so these run one at a time.
/// </summary>
[Collection(ConsoleCapture.Name)]
public sealed class LogLevelControllerTests
{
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
                NullLogger<LogLevelController>.Instance);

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
                NullLogger<LogLevelController>.Instance);

            await controller.StartAsync(CancellationToken.None);

            LogLevelController.Switch.MinimumLevel.Should().Be(LogEventLevel.Debug);
            await controller.StopAsync(CancellationToken.None);
        }
        finally
        {
            LogLevelController.Switch.MinimumLevel = before;
        }
    }

    private static IConfiguration Configuration(string json) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(JenkinsConfigFile.Flatten(JenkinsConfigFile.Parse(json, out _)))
            .Build();
}
