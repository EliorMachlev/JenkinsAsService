// Copyright (c) 2024 All rights reserved

using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Text;

namespace JenkinsAsService;

/// <summary>
/// Writes <c>appsettings.json</c> whole or not at all: the text goes to a uniquely named temporary file in the
/// same folder, which then replaces the config (<see cref="File.Replace(string, string, string?)"/>) or, when
/// there is none yet, is renamed to it. A crash or a full disk mid-write leaves the previous config intact, and
/// two writers never share a temporary file.
/// <para>
/// With a <see cref="FileSecurity"/> (Windows), the content never exists under any other DACL: an existing
/// config gets it before it is replaced (the replace keeps the destination's DACL), the temporary file is created
/// with it, and the result is set to it once more. Without one, an existing config keeps its DACL and a new one
/// inherits the folder's, as a direct write would; the temporary file for an existing config is then created with
/// that config's DACL, so it is never readable by more principals than the file it replaces.
/// </para>
/// </summary>
internal static class ConfigFileWriter
{
    private const int BufferSize = 4096;

    /// <summary>
    /// Writes <paramref name="text"/> to <paramref name="path"/> as UTF-8 with a byte-order mark, the bytes
    /// <c>File.WriteAllText(path, text, Encoding.UTF8)</c> writes.
    /// </summary>
    internal static void Write(string path, string text, FileSecurity? security = null) =>
        WriteBytes(path, [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(text)], security);

    /// <summary>
    /// Writes <paramref name="bytes"/> to <paramref name="path"/> exactly, with the same all-or-nothing replace and
    /// DACL handling as <see cref="Write"/>; used to put a config snapshot back byte for byte.
    /// </summary>
    internal static void WriteBytes(string path, byte[] bytes, FileSecurity? security = null)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(path))
            ?? throw new ArgumentException("The config path has no folder.", nameof(path));
        var tempPath = Path.Join(directory, $"{Path.GetFileName(path)}.{Guid.NewGuid():N}.tmp");
        var exists = File.Exists(path);

        if (security is not null && OperatingSystem.IsWindows() && exists)
        {
            new FileInfo(path).SetAccessControl(security);
        }

        // Without one, the temporary file still takes the existing config's DACL, not the folder's inherited one:
        // under Program Files that lets every local user read it, and it holds everything the config does.
        var tempSecurity = security;
        if (tempSecurity is null && exists && OperatingSystem.IsWindows())
        {
            tempSecurity = new FileInfo(path).GetAccessControl(AccessControlSections.Access);
        }

        try
        {
            using (var stream = CreateNew(tempPath, tempSecurity))
            {
                stream.Write(bytes);
            }

            if (exists)
            {
                File.Replace(tempPath, path, destinationBackupFileName: null);
            }
            else
            {
                File.Move(tempPath, path);
            }
        }
        catch
        {
            TryDelete(tempPath);
            throw;
        }

        if (security is not null && OperatingSystem.IsWindows())
        {
            // Explicitly, rather than relying on ReplaceFile's attribute merge or on the rename keeping it.
            new FileInfo(path).SetAccessControl(security);
        }
    }

    private static FileStream CreateNew(string path, FileSecurity? security)
    {
        if (security is not null && OperatingSystem.IsWindows())
        {
            return CreateWithSecurity(path, security);
        }

        return new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, BufferSize);
    }

    [SupportedOSPlatform("windows")]
    private static FileStream CreateWithSecurity(string path, FileSecurity security) =>
        new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None, BufferSize,
            FileOptions.None, security);

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // best-effort cleanup - surface the original failure
        }
    }
}
