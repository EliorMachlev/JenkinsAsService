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

    private DirectoryGuard(SafeFileHandle? handle, bool isLink)
    {
        _handle = handle;
        IsLink = isLink;
    }

    /// <summary>True when the held path is a junction or a symbolic link (the link itself is held, not its target).</summary>
    internal bool IsLink { get; }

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
            return info.Exists ? new DirectoryGuard(null, info.Attributes.HasFlag(FileAttributes.ReparsePoint) || info.LinkTarget is not null) : null;
        }

        var handle = NativeMethods.CreateFile(path, NativeMethods.ListDirectory | NativeMethods.ReadAttributes,
            NativeMethods.ShareRead | NativeMethods.ShareWrite, IntPtr.Zero, NativeMethods.OpenExisting,
            NativeMethods.BackupSemantics | NativeMethods.OpenReparsePoint, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            handle.Dispose();
            return null;
        }

        // Read only now that it is held: the folder cannot change underneath this.
        var held = new DirectoryInfo(path);
        return new DirectoryGuard(handle, held.Attributes.HasFlag(FileAttributes.ReparsePoint) || held.LinkTarget is not null);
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
    }
}
