// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// <c>Windows-ROOT-Auto</c>'s fallback (#189): on a Java that opens the machine store
/// (<see cref="TrustStoreSettings.OpensMachineStore"/>) the agent starts with <c>Windows-ROOT-LOCALMACHINE</c>; a run
/// that fails to establish trust with it, before reaching the stability window, is relaunched with
/// <c>Windows-ROOT</c> (the service account's roots) for the rest of the service run. Pure, so every rule is
/// unit-testable; the worker owns the state.
/// </summary>
internal static class TrustStoreFallback
{
    // What JSSE and SunMSCAPI write when the trust store does not trust the controller's certificate chain, or the
    // store cannot be opened. A host name mismatch is not here: no other store fixes it.
    private static readonly string[] Markers =
    [
        "PKIX path building failed",
        "unable to find valid certification path",
        "No trusted certificate found",
        "trustAnchors parameter must be non-empty",
        TrustStoreSettings.MachineRoot + " not found",
    ];

    /// <summary>Whether an agent output line reports a certificate-trust failure.</summary>
    internal static bool IsTrustFailure(string line) =>
        Markers.Any(m => line.Contains(m, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Whether the next launch takes <see cref="TrustStoreSettings.UserRoot"/>: <paramref name="trustStore"/> is
    /// <c>Windows-ROOT-Auto</c> on a Java that started with the machine store, it has not fallen back already, and
    /// the run reported a trust failure before it stabilised (a later one is not the store's first trial).
    /// </summary>
    internal static bool ShouldFallback(TrustStoreSettings trustStore, JavaVersion? java, bool alreadyFellBack,
        bool reachedStability, bool sawTrustFailure) =>
        trustStore.TriesMachineStore(java) && !alreadyFellBack && !reachedStability && sawTrustFailure;
}
