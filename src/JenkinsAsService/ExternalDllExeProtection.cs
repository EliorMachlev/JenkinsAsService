// Copyright (c) 2024 All rights reserved

using System.Runtime.InteropServices;
using Microsoft.Extensions.Configuration;
using System.Runtime.Versioning;

namespace JenkinsAsService;

/// <summary>
/// Applies a deliberately narrow, build-agent-safe subset of Win32 process mitigation policies to the
/// service process to reduce DLL-planting and injection surface. Policies that would break a process
/// whose job is to launch an arbitrary JVM and build toolchain — notably binary-signature / Code
/// Integrity Guard (which blocks unsigned native DLLs) and dynamic-code prohibition (which breaks the
/// .NET JIT) — are intentionally <strong>not</strong> applied. All failures are non-fatal.
/// <para>
/// <strong>These policies are inherited by child processes.</strong> They reach <c>java.exe</c> and
/// every compiler, test runner and script the agent spawns beneath it — this type does not stop at the
/// service boundary, and an earlier version of this comment claiming it did was wrong. Windows provides
/// no way to undo the inheritance: a child can be given <em>additional</em> mitigations at creation time
/// through <c>PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY</c>, but the <c>ALWAYS_OFF</c> bits override only
/// the system default, not a policy inherited from the parent. Measured on Windows 11 26200 (x64): with
/// the parent at <c>image-load = 7</c>, a child created with every <c>ALWAYS_OFF</c> bit still reads
/// back 7, while the same attribute list with <c>ALWAYS_ON</c> against a clean parent correctly yields 7
/// — so the attribute is honoured, and inheritance simply wins.
/// </para>
/// <para>
/// So <c>Jenkins:Hardening:ExternalDllExeProtection</c> selects what the <em>service</em> takes, not what it
/// passes down — three independent switches, see <see cref="ExternalDllExeProtectionMask"/>. The
/// <see cref="ExternalDllExeProtectionMask.NoRemoteImagesFlag"/> block is the one builds most often hit, but each is its own
/// decision because none of them can be withheld from the build tree while the service holds it.
/// </para>
/// </summary>
internal static class ExternalDllExeProtection
{
    private enum PolicyType
    {
        // Values from PROCESS_MITIGATION_POLICY (winnt.h).
        ProcessExtensionPointDisablePolicy = 7,
        ProcessImageLoadPolicy = 10,
    }

    // The PROCESS_MITIGATION_IMAGE_LOAD_POLICY bits live on ExternalDllExeProtectionMask, which is what turns the
    // configured names into them - one definition, so the config format and the P/Invoke cannot disagree.

    // PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY flag bits.
    // Current Windows enables this before the process runs, so the call below commonly fails with
    // ERROR_ACCESS_DENIED against a policy that is already in force (measured on 11 26200). Kept because
    // the guarantee is not documented for every supported OS, and a failure here is only a warning.
    private const uint DisableExtensionPoints = 1u << 0;   // Block legacy injection (AppInit_DLLs, Winsock LSPs, IMEs).

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetProcessMitigationPolicy(PolicyType policy, ref uint buffer, nuint length);

    /// <summary>
    /// Resolves the configured value to a mask: empty is <see cref="ExternalDllExeProtectionMask.All"/>, a value an earlier build
    /// wrote (<see cref="ExternalDllExeProtectionMask.TryFromLegacy"/>) keeps its meaning with a warning, and anything else is
    /// <see cref="ExternalDllExeProtectionMask.All"/> — fail closed. That last case is not a warning: <see cref="Problem"/> refuses
    /// it and the start fails (<see cref="ConfigValueTypes"/>); the mask only covers the moments before it does.
    /// Pure, so the one part of this type carrying a decision is testable without touching the real policy — which
    /// cannot be undone once set, and is inherited by everything the test process later spawns.
    /// </summary>
    internal static ExternalDllExeProtectionMask Resolve(string? configured, Action<string>? warn = null)
    {
        if (string.IsNullOrWhiteSpace(configured))
        {
            return ExternalDllExeProtectionMask.All;
        }

        if (ExternalDllExeProtectionMask.TryParse(configured, out var mask))
        {
            return mask;
        }

        // Honoured, not reset: resetting it to all three would break the very build the operator lowered it for,
        // at the first service restart. update-secret rewrites it in the named form.
        if (ExternalDllExeProtectionMask.TryFromLegacy(configured, out var legacy))
        {
            warn?.Invoke(
                $"{ConfigKeys.Hardening.ExternalDllExeProtectionPath} uses the format of an earlier version; applying "
                + $"'{legacy}'. Rewrite the setting as '{legacy}'.");
            return legacy;
        }

        return ExternalDllExeProtectionMask.All;
    }

    /// <summary>
    /// The configured setting under <paramref name="jenkins"/>: <c>Hardening:ExternalDllExeProtection</c>, or the
    /// name earlier builds used (<c>Hardening:ProcessMitigations</c>) when only that is present - an upgrade moves
    /// it, so this only covers a config edited by hand after the upgrade. <paramref name="legacy"/> says which.
    /// </summary>
    internal static IConfigurationSection Setting(IConfiguration jenkins, out bool legacy)
    {
        var current = jenkins.GetSection(ConfigKeys.Hardening.ExternalDllExeProtectionPath);
        var old = jenkins.GetSection(ConfigKeys.Hardening.LegacyProcessMitigationsPath);
        // By key presence, not Exists(): a JSON null is no value but still a present key, and the writer and the
        // upgrade normalizer both let a present new key win. Exists() would hand a stale old value the start.
        legacy = !IsPresent(jenkins, ConfigKeys.Hardening.ExternalDllExeProtection) && old.Exists();
        return legacy ? old : current;
    }

    private static bool IsPresent(IConfiguration jenkins, string key) =>
        jenkins.GetSection(ConfigKeys.Hardening.Name).GetChildren()
            .Any(c => string.Equals(c.Key, key, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Why a stored <c>Hardening:ExternalDllExeProtection</c> value is refused, or <c>null</c> when it is usable (empty,
    /// the named form, or an earlier build's format). Names the setting, never echoes the value.
    /// </summary>
    internal static string? Problem(string? configured) =>
        string.IsNullOrWhiteSpace(configured)
        || ExternalDllExeProtectionMask.TryParse(configured, out _)
        || ExternalDllExeProtectionMask.TryFromLegacy(configured, out _)
            ? null
            : $"'{ConfigKeys.Hardening.ExternalDllExeProtectionPath}' must be {ExternalDllExeProtectionMask.ValidForms}.";

    /// <summary>
    /// Applies the image-load mitigations selected by <paramref name="mask"/>, plus extension-point-disable
    /// which is unconditional. No-op on non-Windows. Each policy is best-effort: a failure (older OS,
    /// already-set, or insufficient rights) is reported via <paramref name="warn"/> and skipped.
    /// </summary>
    /// <returns><c>false</c> off-Windows, where nothing was attempted.</returns>
    internal static bool Apply(ExternalDllExeProtectionMask mask, Action<string>? warn = null)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        ApplyWindows(mask, warn);
        return true;
    }

    [SupportedOSPlatform("windows")]
    private static void ApplyWindows(ExternalDllExeProtectionMask mask, Action<string>? warn)
    {
        TryApply(
            PolicyType.ProcessImageLoadPolicy,
            mask.ImageLoadFlags,
            "image-load",
            warn);

        TryApply(
            PolicyType.ProcessExtensionPointDisablePolicy,
            DisableExtensionPoints,
            "extension-point-disable",
            warn);
    }

    [SupportedOSPlatform("windows")]
    private static void TryApply(PolicyType policy, uint flags, string name, Action<string>? warn)
    {
        try
        {
            var buffer = flags;
            if (!SetProcessMitigationPolicy(policy, ref buffer, (nuint)sizeof(uint)))
            {
                warn?.Invoke($"Process mitigation '{name}' not applied (Win32 error {Marshal.GetLastWin32Error()}).");
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            warn?.Invoke($"Process mitigation '{name}' unavailable on this OS: {ex.Message}");
        }
    }
}
