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
    /// Holds <paramref name="path"/> as <see cref="OpenEntry"/> does, also with <c>READ_CONTROL</c>, so its owner and
    /// DACL can be read (<see cref="ReadSecurity"/>) but not changed. Null when it cannot be opened.
    /// </summary>
    internal static DirectoryGuard? OpenToInspect(string path) =>
        OperatingSystem.IsWindows()
            ? Hold(path, NativeMethods.ReadAttributes | NativeMethods.ReadControl)
            : OpenEntry(path);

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

        [DllImport("advapi32.dll")]
        internal static extern uint GetSecurityDescriptorLength(IntPtr securityDescriptor);

        [DllImport("kernel32.dll")]
        internal static extern IntPtr LocalFree(IntPtr memory);
    }
}
