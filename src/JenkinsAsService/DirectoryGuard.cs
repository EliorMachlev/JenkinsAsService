// Copyright (c) 2024 All rights reserved

using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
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

    private readonly FileAttributes _attributes;

    private DirectoryGuard(SafeFileHandle? handle, bool isLink, bool isDirectory, string? finalPath = null,
        FileAttributes attributes = 0)
    {
        _handle = handle;
        _attributes = attributes;
        IsLink = isLink;
        IsDirectory = isDirectory;
        FinalPath = finalPath;
    }

    /// <summary>
    /// True when the held path is a junction, a symbolic link or another name-surrogate reparse point (the link itself
    /// is held, not its target). A reparse point that only stores the data differently (a deduplicated, WOF-compressed
    /// or cloud placeholder file) is the entry itself and is not a link.
    /// </summary>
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
    /// Whether the held entry really is at <paramref name="path"/>: its <see cref="FinalPath"/>, without the
    /// <c>\\?\</c> prefix, names the same place. <see cref="IsLink"/> covers only the last segment
    /// (<c>FILE_FLAG_OPEN_REPARSE_POINT</c> applies to nothing above it), so a folder above the entry that a local
    /// user swapped for a junction shows only here. Holding the entry then keeps every folder above it from being
    /// renamed, so the path keeps naming it. False when Windows cannot report the final path, and for a path
    /// written with an 8.3 short name or through a <c>subst</c> drive: refused rather than guessed.
    /// </summary>
    internal bool IsAt(string path)
    {
        if (FinalPath is not { } final)
        {
            return false;
        }

        var real = final.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase) ? @"\\" + final[8..]
            : final.StartsWith(@"\\?\", StringComparison.Ordinal) ? final[4..]
            : final;
        return PathRules.SamePath(real, path);
    }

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

    /// <summary>
    /// Holds <paramref name="path"/> as <see cref="OpenEntry"/> does, also with <c>READ_CONTROL</c>, <c>WRITE_DAC</c>
    /// and, when granted, <c>WRITE_OWNER</c>, so its security is read and written through the handle
    /// (<see cref="ReadSecurity"/>, <see cref="WriteOwner"/>, <see cref="WriteDacl"/>) and never by path again: a
    /// held, empty folder its owner turns into a junction after the link check is still the object written, not the
    /// junction's target. None of these rights takes part in sharing, so a file another process has open is held as
    /// before. Null when it cannot be opened.
    /// </summary>
    internal static DirectoryGuard? OpenToSecure(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return OpenEntry(path);
        }

        const uint secure = NativeMethods.ReadAttributes | NativeMethods.ReadControl | NativeMethods.WriteDac;
        return Hold(path, secure | NativeMethods.WriteOwner) ?? Hold(path, secure);
    }

    /// <summary>
    /// Holds <paramref name="path"/> as <see cref="OpenEntry"/> does, also with <c>DELETE</c>, <c>READ_CONTROL</c>
    /// and <c>FILE_WRITE_ATTRIBUTES</c>, so <see cref="DeleteHeld"/> removes the held entry itself, never whatever
    /// its name points at by the time a by-name delete would run: once the handle is let go, the owner of a folder
    /// above it can swap that folder for a junction and send the delete elsewhere. Asking for <c>DELETE</c> is
    /// refused while another process has the entry open without <c>FILE_SHARE_DELETE</c>, as a by-name delete would
    /// be. Null when it cannot be opened.
    /// </summary>
    internal static DirectoryGuard? OpenToDelete(string path, bool secure = false)
    {
        if (!OperatingSystem.IsWindows())
        {
            return OpenEntry(path);
        }

        // secure: also WRITE_DAC, for a DACL written through the handle (WriteDacl) before the delete.
        return Hold(path, NativeMethods.ReadAttributes | NativeMethods.ReadControl | NativeMethods.WriteAttributes
            | NativeMethods.Delete | (secure ? NativeMethods.WriteDac : 0));
    }

    /// <summary>
    /// Deletes the held entry through the handle (a link as itself, a folder only when empty); it is gone once the
    /// guard is disposed. Needs a guard from <see cref="OpenToDelete"/>.
    /// </summary>
    [SupportedOSPlatform("windows")]
    internal void DeleteHeld()
    {
        // POSIX semantics take the name away at once, even if another process still has the entry open with
        // FILE_SHARE_DELETE (an indexer, an antivirus), so its parent is empty when its turn comes.
        var flags = NativeMethods.DispositionDelete | NativeMethods.DispositionPosixSemantics
            | NativeMethods.DispositionIgnoreReadOnly;
        if (NativeMethods.SetFileInformationByHandle(Handle, NativeMethods.FileDispositionInfoEx, ref flags, sizeof(uint)))
        {
            return;
        }

        var error = (uint)Marshal.GetLastWin32Error();
        if (error is not (NativeMethods.ErrorInvalidFunction or NativeMethods.ErrorNotSupported
            or NativeMethods.ErrorInvalidParameter))
        {
            ThrowOnError(error);
        }

        // Older Windows, or a file system without the extended class: the classic disposition, which refuses a
        // read-only entry (Git marks its object files read-only), so that flag is cleared first, through the handle.
        if (_attributes.HasFlag(FileAttributes.ReadOnly))
        {
            var cleared = _attributes & ~FileAttributes.ReadOnly;
            var basic = new NativeMethods.FileBasicInfo
            {
                FileAttributes = (uint)(cleared == 0 ? FileAttributes.Normal : cleared),
            };
            if (!NativeMethods.SetFileInformationByHandle(Handle, NativeMethods.FileBasicInfoClass, ref basic,
                    (uint)Marshal.SizeOf<NativeMethods.FileBasicInfo>()))
            {
                ThrowOnError((uint)Marshal.GetLastWin32Error());
            }
        }

        byte deleteFile = 1;
        if (!NativeMethods.SetFileInformationByHandle(Handle, NativeMethods.FileDispositionInfo, ref deleteFile, 1))
        {
            ThrowOnError((uint)Marshal.GetLastWin32Error());
        }
    }

    /// <summary>The held entry's owner, group and DACL, read through the handle.</summary>
    [SupportedOSPlatform("windows")]
    internal FileSystemSecurity ReadSecurity()
    {
        var error = NativeMethods.GetSecurityInfo(Handle, NativeMethods.SeFileObject,
            NativeMethods.OwnerSecurityInformation | NativeMethods.GroupSecurityInformation
                | NativeMethods.DaclSecurityInformation,
            out _, out _, out _, out _, out var descriptor);
        ThrowOnError(error);
        try
        {
            var bytes = new byte[NativeMethods.GetSecurityDescriptorLength(descriptor)];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            FileSystemSecurity security = IsDirectory ? new DirectorySecurity() : new FileSecurity();
            security.SetSecurityDescriptorBinaryForm(bytes);
            return security;
        }
        finally
        {
            NativeMethods.LocalFree(descriptor);
        }
    }

    /// <summary>Makes <paramref name="owner"/> the held entry's owner, through the handle.</summary>
    [SupportedOSPlatform("windows")]
    internal void WriteOwner(SecurityIdentifier owner)
    {
        var sid = new byte[owner.BinaryLength];
        owner.GetBinaryForm(sid, 0);
        ThrowOnError(NativeMethods.SetSecurityInfo(Handle, NativeMethods.SeFileObject,
            NativeMethods.OwnerSecurityInformation, sid, null, null, null));
    }

    /// <summary>
    /// Writes the DACL of <paramref name="security"/>, and whether it is protected from inheritance, to the held
    /// entry through the handle, as <c>SetAccessControl</c> would by name.
    /// </summary>
    [SupportedOSPlatform("windows")]
    internal void WriteDacl(FileSystemSecurity security)
    {
        var dacl = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl
            ?? throw new InvalidOperationException("A null DACL would grant everyone full control; it is not written.");
        var bytes = new byte[dacl.BinaryLength];
        dacl.GetBinaryForm(bytes, 0);
        ThrowOnError(NativeMethods.SetSecurityInfo(Handle, NativeMethods.SeFileObject,
            NativeMethods.DaclSecurityInformation | (security.AreAccessRulesProtected
                ? NativeMethods.ProtectedDaclSecurityInformation
                : NativeMethods.UnprotectedDaclSecurityInformation),
            null, null, bytes, null));
    }

    private SafeFileHandle Handle =>
        _handle ?? throw new PlatformNotSupportedException("Nothing is held off Windows.");

    private static void ThrowOnError(uint error)
    {
        if (error == 0)
        {
            return;
        }

        var win32 = new Win32Exception((int)error);
        throw error == NativeMethods.ErrorAccessDenied
            ? new UnauthorizedAccessException(win32.Message, win32)
            : new IOException(win32.Message, win32);
    }

    private static DirectoryGuard? Hold(string path, uint access)
    {
        // Verbatim: a path of MAX_PATH or more (a deep workspace) cannot be opened otherwise, and an unprefixed
        // name ending in "." or " " is trimmed, which opens another entry or none.
        var handle = NativeMethods.CreateFile(Verbatim(path), access,
            NativeMethods.ShareRead | NativeMethods.ShareWrite, IntPtr.Zero, NativeMethods.OpenExisting,
            NativeMethods.BackupSemantics | NativeMethods.OpenReparsePoint, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            handle.Dispose();
            return null;
        }

        // Read from the handle, now that it is held: the entry cannot change underneath this, and with
        // FILE_FLAG_OPEN_REPARSE_POINT they are the link's own attributes, not its target's.
        if (!NativeMethods.GetFileInformationByHandleEx(handle, NativeMethods.FileBasicInfoClass, out NativeMethods.FileBasicInfo basic,
                (uint)Marshal.SizeOf<NativeMethods.FileBasicInfo>()))
        {
            handle.Dispose();
            return null;
        }

        var attributes = (FileAttributes)basic.FileAttributes;
        var isLink = false;
        if (attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            // The tag says what kind: only a name surrogate (a junction, a symbolic link) points somewhere else.
            // Unreadable, it is taken for a link: never entered, never secured as the entry itself.
            isLink = !NativeMethods.GetFileInformationByHandleEx(handle, NativeMethods.FileAttributeTagInfoClass,
                         out NativeMethods.FileAttributeTagInfo tag, (uint)Marshal.SizeOf<NativeMethods.FileAttributeTagInfo>())
                     || (tag.ReparseTag & NativeMethods.ReparseTagNameSurrogate) != 0;
        }

        return new DirectoryGuard(handle, isLink, attributes.HasFlag(FileAttributes.Directory), FinalPathOf(handle),
            attributes);
    }

    /// <summary>
    /// Whether anything is at <paramref name="path"/> as written: <see cref="Path.Exists"/> alone trims a trailing
    /// "." or " " and would answer for another entry.
    /// </summary>
    internal static bool ExistsAsWritten(string path) =>
        Path.Exists(OperatingSystem.IsWindows() && path.Length > 0 && path[^1] is '.' or ' ' ? Verbatim(path) : path);

    /// <summary>
    /// The folder at <paramref name="path"/>, to list: as written when its name ends in "." or " ", which a plain
    /// <see cref="DirectoryInfo"/> trims (listing another folder, or none), the way <see cref="Hold"/> opens it.
    /// </summary>
    internal static DirectoryInfo ListingOf(string path) =>
        OperatingSystem.IsWindows() && path.Length > 0 && path[^1] is '.' or ' '
            ? new DirectoryInfo(Verbatim(path))
            : new DirectoryInfo(path);

    /// <summary>
    /// <paramref name="path"/> with the <c>\\?\</c> (or <c>\\?\UNC\</c>) prefix, which Windows takes as written. A
    /// path that is not already fully qualified and canonical is resolved first.
    /// </summary>
    internal static string Verbatim(string path)
    {
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return path;
        }

        var full = path.Replace('/', '\\');
        var segments = full.Split('\\');
        var start = full.StartsWith(@"\\", StringComparison.Ordinal) ? 2 : 0; // "\\server": two empty segments
        if (!Path.IsPathFullyQualified(full)
            || segments.Skip(start).SkipLast(1).Any(segment => segment is "" or "." or "..")
            || segments[^1] is "." or "..")
        {
            full = Path.GetFullPath(full);
        }

        return full.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + full[2..] : @"\\?\" + full;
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
        internal const uint WriteAttributes = 0x0100;
        internal const uint Delete = 0x00010000;
        internal const int FileBasicInfoClass = 0;
        internal const int FileAttributeTagInfoClass = 9;
        internal const uint ReparseTagNameSurrogate = 0x20000000;
        internal const int FileDispositionInfo = 4;
        internal const int FileDispositionInfoEx = 21;
        internal const uint DispositionDelete = 0x1;
        internal const uint DispositionPosixSemantics = 0x2;
        internal const uint DispositionIgnoreReadOnly = 0x10;
        internal const uint ErrorInvalidFunction = 1;
        internal const uint ErrorNotSupported = 50;
        internal const uint ErrorInvalidParameter = 87;
        internal const uint ReadControl = 0x00020000;
        internal const uint WriteDac = 0x00040000;
        internal const uint WriteOwner = 0x00080000;
        internal const int SeFileObject = 1;
        internal const uint OwnerSecurityInformation = 0x1;
        internal const uint GroupSecurityInformation = 0x2;
        internal const uint DaclSecurityInformation = 0x4;
        internal const uint ProtectedDaclSecurityInformation = 0x80000000;
        internal const uint UnprotectedDaclSecurityInformation = 0x20000000;
        internal const uint ErrorAccessDenied = 5;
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

        [DllImport("advapi32.dll")]
        internal static extern uint GetSecurityInfo(SafeFileHandle handle, int objectType, uint securityInfo,
            out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr securityDescriptor);

        [DllImport("advapi32.dll")]
        internal static extern uint SetSecurityInfo(SafeFileHandle handle, int objectType, uint securityInfo,
            byte[]? owner, byte[]? group, byte[]? dacl, byte[]? sacl);

        [StructLayout(LayoutKind.Sequential)]
        internal struct FileBasicInfo
        {
            public long CreationTime; // 0 = leave unchanged when written
            public long LastAccessTime;
            public long LastWriteTime;
            public long ChangeTime;
            public uint FileAttributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct FileAttributeTagInfo
        {
            public uint FileAttributes;
            public uint ReparseTag;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass,
            out FileBasicInfo info, uint size);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass,
            out FileAttributeTagInfo info, uint size);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool SetFileInformationByHandle(SafeFileHandle file, int infoClass,
            ref FileBasicInfo info, uint size);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool SetFileInformationByHandle(SafeFileHandle file, int infoClass, ref uint flags,
            uint size);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool SetFileInformationByHandle(SafeFileHandle file, int infoClass, ref byte deleteFile,
            uint size);

        [DllImport("advapi32.dll")]
        internal static extern uint GetSecurityDescriptorLength(IntPtr securityDescriptor);

        [DllImport("kernel32.dll")]
        internal static extern IntPtr LocalFree(IntPtr memory);
    }
}
