// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>The log the service verbs share: errors to stderr and the failure sink, the rest to stdout.</summary>
internal static class ServiceCommandLog
{
    internal static Action<string> For(Action<string> recordFailure) => message =>
    {
        if (message.StartsWith("Error:", StringComparison.Ordinal))
        {
            Console.Error.WriteLine(message);
            recordFailure(message);
        }
        else
        {
            Console.WriteLine(message);
        }
    };
}
