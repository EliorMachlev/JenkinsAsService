// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

public interface IJarDownloader
{
    Task Download(Uri jenkinsUri, string destinationPath, CancellationToken ct);

    /// <summary>
    /// Whether the controller now serves a different <c>agent.jar</c> than the one cached in
    /// <paramref name="destinationPath"/>, by the same rule <see cref="Download"/> uses, without downloading it.
    /// False when there is nothing to compare against (no cached jar or validator).
    /// </summary>
    Task<bool> IsUpdateAvailable(Uri jenkinsUri, string destinationPath, CancellationToken ct) => Task.FromResult(false);
}
