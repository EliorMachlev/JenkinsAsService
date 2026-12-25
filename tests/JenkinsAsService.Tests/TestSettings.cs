// Copyright (c) 2024 All rights reserved
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService.Tests;

/// <summary>Settings the tests start from.</summary>
internal static class TestSettings
{
    /// <summary>The least configuration the validator accepts: a URL with a port and a plain secret.</summary>
    internal static ServiceSettings Valid() => new()
    {
        Url = "https://jenkins.example.com:8443",
        Secret = "secret"
    };

    /// <summary>
    /// <paramref name="json"/> (a whole config file, either format) bound the way the host binds it: through
    /// <see cref="JenkinsConfigFile"/> and the configuration binder; POCO defaults when it sets nothing.
    /// </summary>
    internal static ServiceSettings Bind(string json) =>
        new ConfigurationBuilder().AddInMemoryCollection(JenkinsConfigFile.Flatten(JenkinsConfigFile.Parse(json, out _)))
            .Build().GetSection(ConfigKeys.Section).Get<ServiceSettings>() ?? new ServiceSettings();

    /// <summary>One command line as an argument list, split as version 1 files are upgraded.</summary>
    internal static string[] Args(string? commandLine) => [.. AgentArgumentParser.Parse(commandLine)];

    /// <summary>A <c>;</c> or <c>,</c> separated list as an array, split as version 1 files are upgraded.</summary>
    internal static string[] List(string? items) =>
        (items ?? "").Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
