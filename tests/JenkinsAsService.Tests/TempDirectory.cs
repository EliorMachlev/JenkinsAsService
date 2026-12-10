// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService.Tests;

/// <summary>
/// A new, empty folder under the system temp folder, deleted with everything in it on <see cref="Dispose"/>. It
/// converts to its path, so a test class can hold one where it held the path string.
/// </summary>
internal sealed class TempDirectory : IDisposable
{
    /// <param name="prefix">The start of the folder's name, which identifies the test class in a leftover.</param>
    internal TempDirectory(string prefix = "JAS_Test_")
    {
        Path = System.IO.Path.Join(System.IO.Path.GetTempPath(), prefix + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(Path);
    }

    /// <summary>The folder's full path.</summary>
    public string Path { get; }

    public static implicit operator string(TempDirectory directory) => directory.Path;

    public override string ToString() => Path;

    public void Dispose()
    {
        if (Directory.Exists(Path))
        {
            Directory.Delete(Path, recursive: true);
        }
    }
}
