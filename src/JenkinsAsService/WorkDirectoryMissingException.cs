// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The agent work directory is missing and <c>Remoting:FailIfWorkDirIsMissing</c> is on. Not retried by the
/// watchdog: it stops the service, with the message (which names the setting) in the service log.
/// </summary>
public sealed class WorkDirectoryMissingException : InvalidOperationException
{
    public WorkDirectoryMissingException()
    {
    }

    public WorkDirectoryMissingException(string message) : base(message)
    {
    }

    public WorkDirectoryMissingException(string message, Exception innerException) : base(message, innerException)
    {
    }
}
