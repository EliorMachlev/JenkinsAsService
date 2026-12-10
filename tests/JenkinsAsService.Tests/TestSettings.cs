// Copyright (c) 2024 All rights reserved
using System.Text;
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService.Tests;

/// <summary>Settings the tests start from.</summary>
internal static class TestSettings
{
    /// <summary>The least configuration the validator accepts: a URL with a port and a plain secret.</summary>
    internal static ServiceSettings Valid() => new()
    {
        Connection = new() { Url = "https://jenkins.example.com:8443" },
        Secret = new() { Value = "secret" }
    };

    /// <summary>
    /// <paramref name="json"/> (a whole config file) bound the way the host binds it, through the configuration
    /// binder; POCO defaults when it has no <c>Jenkins</c> section.
    /// </summary>
    internal static ServiceSettings Bind(string json) =>
        new ConfigurationBuilder().AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json))).Build()
            .GetSection(ConfigKeys.Section).Get<ServiceSettings>() ?? new ServiceSettings();
}
