// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// Which of the three DLL-load process mitigations the service applies to itself, written as a comma-separated
/// list of names, case-insensitive, in any order:
/// <list type="bullet">
/// <item><c>BlockRemoteDlls</c> — refuse DLLs from UNC paths and mapped network drives.</item>
/// <item><c>BlockLowLabelDlls</c> — refuse DLLs written by low-integrity processes.</item>
/// <item><c>PreferSystem32Dlls</c> — resolve known system DLLs from <c>%WinDir%\System32</c> first.</item>
/// <item><c>All</c> — all three (the default, and what an empty value means). <c>Off</c> — none of them.
/// Each must stand alone.</item>
/// </list>
/// <para>
/// The usual build-relevant case is <c>BlockLowLabelDlls, PreferSystem32Dlls</c>: a build step that runs tooling or
/// loads a native DLL from a UNC path or mapped drive. Three independent switches rather than an ordered dial,
/// because these policies are <strong>inherited by child processes</strong> and Windows offers no way to drop one
/// for a child that the parent holds — see <see cref="ExternalDllExeProtection"/>.
/// </para>
/// <para>
/// This governs the image-load policy only. Extension-point-disable is applied unconditionally and is not
/// represented here, so <c>Off</c> is not "no hardening".
/// </para>
/// <para>
/// Stored internally as the <em>disabled</em> bits, so <c>default(ExternalDllExeProtectionMask)</c> — an uninitialised
/// field, a <c>default</c> argument — is <see cref="All"/>, never "nothing applied". A forgotten
/// initialisation must fail closed.
/// </para>
/// </summary>
public readonly struct ExternalDllExeProtectionMask : IEquatable<ExternalDllExeProtectionMask>
{
    internal const string BlockRemoteDllsName = "BlockRemoteDlls";
    internal const string BlockLowLabelDllsName = "BlockLowLabelDlls";
    internal const string PreferSystem32DllsName = "PreferSystem32Dlls";
    internal const string AllName = "All";
    internal const string OffName = "Off";

    /// <summary>What an operator may write, for messages and help.</summary>
    internal const string ValidForms =
        "All, Off, or a comma-separated list of BlockRemoteDlls, BlockLowLabelDlls, PreferSystem32Dlls";

    // PROCESS_MITIGATION_IMAGE_LOAD_POLICY flag bits. Declared here rather than duplicated from
    // ExternalDllExeProtection because this type is what turns a config string into them.
    internal const uint NoRemoteImagesFlag = 1u << 0;
    internal const uint NoLowLabelImagesFlag = 1u << 1;
    internal const uint PreferSystem32ImagesFlag = 1u << 2;

    private const uint AllFlags = NoRemoteImagesFlag | NoLowLabelImagesFlag | PreferSystem32ImagesFlag;

    // The image-load bits that are NOT applied. Inverted on purpose: zero, which is what default() and
    // every uninitialised field hold, then means "everything applied".
    private readonly uint _disabled;

    public ExternalDllExeProtectionMask(bool noRemoteImages, bool noLowLabelImages, bool preferSystem32Images)
    {
        _disabled =
            (noRemoteImages ? 0 : NoRemoteImagesFlag)
            | (noLowLabelImages ? 0 : NoLowLabelImagesFlag)
            | (preferSystem32Images ? 0 : PreferSystem32ImagesFlag);
    }

    /// <summary>Block DLL loads from UNC paths and mapped network drives. The one builds most often hit:
    /// a build step that runs tooling from a share fails under the service.</summary>
    public bool NoRemoteImages => (_disabled & NoRemoteImagesFlag) == 0;

    /// <summary>Block DLLs written by low-integrity processes.</summary>
    public bool NoLowLabelImages => (_disabled & NoLowLabelImagesFlag) == 0;

    /// <summary>Resolve known system DLLs from <c>%WinDir%\System32</c> first.</summary>
    public bool PreferSystem32Images => (_disabled & PreferSystem32ImagesFlag) == 0;

    /// <summary>All three applied — the default, what the installer sends for "Full", and
    /// <c>default(ExternalDllExeProtectionMask)</c>.</summary>
    public static ExternalDllExeProtectionMask All => default;

    /// <summary>The flag word passed to <c>SetProcessMitigationPolicy</c>.</summary>
    public uint ImageLoadFlags => AllFlags & ~_disabled;

    /// <summary>
    /// Parses the named form: <c>All</c>, <c>Off</c>, or a comma-separated list of the three switch names.
    /// Case-insensitive, order-free, surrounding spaces ignored. Everything else is refused — an empty entry, an
    /// unknown or misspelt name, a number, <c>All</c>/<c>Off</c> combined with anything — so a value that drifted
    /// is never read as a weaker mask. An empty value is refused too; callers decide what empty means. Values an
    /// earlier build wrote are a separate, deliberate step: <see cref="TryFromLegacy"/>.
    /// </summary>
    public static bool TryParse(string? value, out ExternalDllExeProtectionMask mask)
    {
        mask = All;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var entries = value.Split(',', StringSplitOptions.TrimEntries);
        if (entries.Length == 1 && Is(entries[0], AllName))
        {
            return true;
        }

        if (entries.Length == 1 && Is(entries[0], OffName))
        {
            mask = new ExternalDllExeProtectionMask(false, false, false);
            return true;
        }

        bool remote = false, lowLabel = false, system32 = false;
        foreach (var entry in entries)
        {
            if (Is(entry, BlockRemoteDllsName))
            {
                remote = true;
            }
            else if (Is(entry, BlockLowLabelDllsName))
            {
                lowLabel = true;
            }
            else if (Is(entry, PreferSystem32DllsName))
            {
                system32 = true;
            }
            else
            {
                return false;
            }
        }

        mask = new ExternalDllExeProtectionMask(remote, lowLabel, system32);
        return true;

        static bool Is(string entry, string name) => string.Equals(entry, name, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Maps what earlier builds wrote to <c>Hardening:ProcessMitigations</c> (now <c>Hardening:ExternalDllExeProtection</c>) to the mask with the same effect, so
    /// a stored config keeps its meaning instead of being reset to <see cref="All"/>: three <c>0</c>/<c>1</c> digits
    /// in the order BlockRemoteDlls, BlockLowLabelDlls, PreferSystem32Dlls, and the older level names <c>Full</c> and
    /// <c>AllowNetworkImages</c> (<c>011</c>), case-insensitive. The old <c>Off</c> needs no mapping: it is the
    /// current name for all three off.
    /// <para>
    /// For <em>stored</em> values only. The CLI and the MSI property accept the named form and nothing else.
    /// </para>
    /// </summary>
    internal static bool TryFromLegacy(string? value, out ExternalDllExeProtectionMask mask)
    {
        mask = All;
        var trimmed = value?.Trim();
        if (trimmed is { Length: 3 } && trimmed.All(c => c is '0' or '1'))
        {
            mask = new ExternalDllExeProtectionMask(trimmed[0] == '1', trimmed[1] == '1', trimmed[2] == '1');
            return true;
        }

        switch (trimmed?.ToUpperInvariant())
        {
            case "FULL":
                return true;
            case "ALLOWNETWORKIMAGES":
                mask = new ExternalDllExeProtectionMask(noRemoteImages: false, noLowLabelImages: true, preferSystem32Images: true);
                return true;
            default:
                return false;
        }
    }

    /// <summary>The canonical named form, as written to appsettings.json: <c>All</c>, <c>Off</c>, or the applied
    /// switches in a fixed order, separated by <c>", "</c>.</summary>
    public override string ToString()
    {
        if (this == All)
        {
            return AllName;
        }

        var names = new List<string>(3);
        if (NoRemoteImages)
        {
            names.Add(BlockRemoteDllsName);
        }

        if (NoLowLabelImages)
        {
            names.Add(BlockLowLabelDllsName);
        }

        if (PreferSystem32Images)
        {
            names.Add(PreferSystem32DllsName);
        }

        return names.Count == 0 ? OffName : string.Join(", ", names);
    }

    public bool Equals(ExternalDllExeProtectionMask other) => _disabled == other._disabled;

    public override bool Equals(object? obj) => obj is ExternalDllExeProtectionMask other && Equals(other);

    public override int GetHashCode() => (int)ImageLoadFlags;

    public static bool operator ==(ExternalDllExeProtectionMask left, ExternalDllExeProtectionMask right) => left.Equals(right);

    public static bool operator !=(ExternalDllExeProtectionMask left, ExternalDllExeProtectionMask right) => !left.Equals(right);
}
