// Copyright (c) 2024 All rights reserved

using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace JenkinsAsService;

/// <summary>
/// Which folder a path really opens, told by volume serial number and file ID rather than by its text. Resolving
/// links (<see cref="AgentDirectories.FinalPath"/>) does not catch every alias: an 8.3 short name
/// (<c>PROGRA~3</c>), an admin share (<c>\\localhost\C$\...</c>), a <c>SUBST</c> drive or a <c>\\?\</c> path name
/// the same folder with no link anywhere on them. Windows only; elsewhere nothing has an identity and the lexical
/// and link checks stand alone.
/// </summary>
internal static class FileIdentity
{
    internal readonly record struct Id(uint Volume, UInt128 File);

    /// <summary>
    /// Whether <paramref name="path"/>, or a folder above it, is the same folder as <paramref name="target"/>.
    /// False when <paramref name="target"/> cannot be identified (missing, or not on Windows).
    /// </summary>
    internal static bool IsAtOrBelow(string path, string target)
    {
        if (!OperatingSystem.IsWindows() || Of(target) is not { } wanted)
        {
            return false;
        }

        for (var current = path; !string.IsNullOrEmpty(current); current = Path.GetDirectoryName(current))
        {
            if (Of(current) == wanted)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>The identity of the file or folder <paramref name="path"/> opens, or null when it cannot be told.</summary>
    [SupportedOSPlatform("windows")]
    internal static Id? Of(string path)
    {
        using var handle = NativeMethods.CreateFile(path, NativeMethods.FileReadAttributes,
            FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero, FileMode.Open, NativeMethods.FileFlagBackupSemantics,
            IntPtr.Zero);
        if (handle.IsInvalid)
        {
            return null;
        }

        // The 128-bit ID (ReFS needs all of it); a file system or share without it falls back to the 64-bit index.
        // Only the low half of the volume serial is compared: the fallback carries no more, and NTFS's 32-bit
        // serial is exactly that half.
        if (NativeMethods.GetFileInformationByHandleEx(handle, NativeMethods.FileIdInfoClass, out var id,
                (uint)Marshal.SizeOf<NativeMethods.FileIdInfo>()))
        {
            return new Id((uint)id.VolumeSerialNumber, new UInt128(id.FileIdHigh, id.FileIdLow));
        }

        return NativeMethods.GetFileInformationByHandle(handle, out var info)
            ? new Id(info.VolumeSerialNumber, ((ulong)info.FileIndexHigh << 32) | info.FileIndexLow)
            : null;
    }

    [SupportedOSPlatform("windows")]
    private static class NativeMethods
    {
        internal const uint FileReadAttributes = 0x80;
        internal const uint FileFlagBackupSemantics = 0x02000000; // required to open a folder
        internal const int FileIdInfoClass = 18;

        [StructLayout(LayoutKind.Sequential)]
        internal struct FileIdInfo
        {
            internal ulong VolumeSerialNumber;
            internal ulong FileIdLow;
            internal ulong FileIdHigh;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct ByHandleFileInformation
        {
            internal uint FileAttributes;
            internal uint CreationTimeLow;
            internal uint CreationTimeHigh;
            internal uint LastAccessTimeLow;
            internal uint LastAccessTimeHigh;
            internal uint LastWriteTimeLow;
            internal uint LastWriteTimeHigh;
            internal uint VolumeSerialNumber;
            internal uint FileSizeHigh;
            internal uint FileSizeLow;
            internal uint NumberOfLinks;
            internal uint FileIndexHigh;
            internal uint FileIndexLow;
        }

        [DllImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern SafeFileHandle CreateFile(string fileName, uint desiredAccess, FileShare shareMode,
            IntPtr securityAttributes, FileMode creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetFileInformationByHandleEx(
            SafeFileHandle file, int infoClass, out FileIdInfo info, uint bufferSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetFileInformationByHandle(SafeFileHandle file, out ByHandleFileInformation info);
    }
}
