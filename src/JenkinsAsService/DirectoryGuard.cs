// Copyright (c) 2024 All rights reserved

using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace JenkinsAsService;

/// <summary>
/// A folder held open for the length of a walk through it, so it cannot be renamed, deleted or replaced meanwhile.
/// <para>
/// The purge runs as SYSTEM over a tree whose subfolders a user may own. Checking <c>IsLink</c> and then listing the
/// folder leaves a gap in which that user can swap the folder for a junction, and the walk then deletes through it.
/// The guard closes the gap in the order that matters: it opens the folder <em>first</em>, without following a link
/// (<c>FILE_FLAG_OPEN_REPARSE_POINT</c>) and without <c>FILE_SHARE_DELETE</c>, and only then looks at what it holds.
/// A folder held that way cannot be renamed or removed, so what was checked is what is walked; a link is reported
/// as one and never entered. Hold the guard of every folder on the way down, and no ancestor can be swapped either.
/// </para>
/// </summary>
internal sealed class DirectoryGuard : IDisposable
{
    private readonly SafeFileHandle? _handle;

    private DirectoryGuard(SafeFileHandle? handle, bool isLink, bool isDirectory, string? finalPath = null)
    {
        _handle = handle;
        IsLink = isLink;
        IsDirectory = isDirectory;
        FinalPath = finalPath;
    }

    /// <summary>True when the held path is a junction or a symbolic link (the link itself is held, not its target).</summary>
    internal bool IsLink { get; }

    /// <summary>True when the held entry is a folder (or a link to one), false for a file.</summary>
    internal bool IsDirectory { get; }

    /// <summary>
    /// Where the held entry really is (<c>GetFinalPathNameByHandle</c>, e.g. <c>\\?\C:\ProgramData\...</c>), read
    /// from the handle, so a folder above it that is a link shows as its target. Null off Windows, or when Windows
    /// cannot say.
    /// </summary>
    internal string? FinalPath { get; }

    /// <summary>
    /// Holds <paramref name="path"/>. Null when it cannot be opened (it does not exist, or access or sharing is
    /// refused): the caller treats that as "not safe to walk". On non-Windows platforms nothing is held and only
    /// <see cref="IsLink"/> is reported.
    /// </summary>
    internal static DirectoryGuard? Open(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            var info = new DirectoryInfo(path);
            return info.Exists ? new DirectoryGuard(null, info.Attributes.HasFlag(FileAttributes.ReparsePoint) || info.LinkTarget is not null, isDirectory: true) : null;
        }

        return Hold(path, NativeMethods.ListDirectory | NativeMethods.ReadAttributes);
    }

    /// <summary>
    /// Holds <paramref name="path"/>, a file OR a folder, the same way as <see cref="Open"/> but asking for nothing
    /// but its attributes: no data access, so a file another process has open (a log being written) is not refused
    /// on a sharing conflict. What pins the name is the missing <c>FILE_SHARE_DELETE</c>, as in <see cref="Open"/>.
    /// Null when it cannot be opened: it is gone, or something holds it with delete access.
    /// </summary>
    internal static DirectoryGuard? OpenEntry(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            FileSystemInfo info = Directory.Exists(path) ? new DirectoryInfo(path) : new FileInfo(path);
            return info.Exists || info.LinkTarget is not null
                ? new DirectoryGuard(null, info.Attributes.HasFlag(FileAttributes.ReparsePoint) || info.LinkTarget is not null, info is DirectoryInfo)
                : null;
        }

        return Hold(path, NativeMethods.ReadAttributes);
    }

    private static DirectoryGuard? Hold(string path, uint access)
    {
        var handle = NativeMethods.CreateFile(path, access,
            NativeMethods.ShareRead | NativeMethods.ShareWrite, IntPtr.Zero, NativeMethods.OpenExisting,
            NativeMethods.BackupSemantics | NativeMethods.OpenReparsePoint, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            handle.Dispose();
            return null;
        }

        // Read only now that it is held: the entry cannot change underneath this. GetAttributes reports the link
        // itself, not its target.
        var attributes = File.GetAttributes(path);
        var isDirectory = attributes.HasFlag(FileAttributes.Directory);
        FileSystemInfo held = isDirectory ? new DirectoryInfo(path) : new FileInfo(path);
        return new DirectoryGuard(handle, attributes.HasFlag(FileAttributes.ReparsePoint) || held.LinkTarget is not null,
            isDirectory, FinalPathOf(handle));
    }

    private static string? FinalPathOf(SafeFileHandle handle)
    {
        var buffer = new char[1024];
        while (true)
        {
            var length = NativeMethods.GetFinalPathNameByHandle(handle, buffer, (uint)buffer.Length, 0);
            if (length == 0)
            {
                return null;
            }

            if (length < buffer.Length)
            {
                return new string(buffer, 0, (int)length);
            }

            buffer = new char[length]; // too small: length is the size needed, terminator included
        }
    }

    public void Dispose() => _handle?.Dispose();

    private static class NativeMethods
    {
        internal const uint ListDirectory = 0x0001;
        internal const uint ReadAttributes = 0x0080;
        internal const uint ShareRead = 0x1;
        internal const uint ShareWrite = 0x2; // deliberately no FILE_SHARE_DELETE (0x4)
        internal const uint OpenExisting = 3;
        internal const uint BackupSemantics = 0x02000000;
        internal const uint OpenReparsePoint = 0x00200000;

        [DllImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern SafeFileHandle CreateFile(string fileName, uint desiredAccess, uint shareMode,
            IntPtr securityAttributes, uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

        // Flags 0 = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS.
        [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern uint GetFinalPathNameByHandle(SafeFileHandle file, [Out] char[] path, uint length,
            uint flags);
    }
}
