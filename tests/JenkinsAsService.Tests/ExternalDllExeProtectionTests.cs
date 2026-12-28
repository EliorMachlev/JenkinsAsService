// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class ExternalDllExeProtectionTests
{
    [Fact]
    public void ApplyDoesNotThrowAndAppliesImageLoadPolicyOnWindows()
    {
        var warnings = new List<string>();

        var act = () => ExternalDllExeProtection.Apply(ExternalDllExeProtectionMask.All, warnings.Add);

        act.Should().NotThrow();

        if (OperatingSystem.IsWindows())
        {
            // The image-load policy is settable at runtime on every supported Windows build, so a clean
            // P/Invoke must apply it without warning. (Extension-point-disable can legitimately return
            // ACCESS_DENIED in some hosts — that is best-effort and intentionally tolerated.)
            warnings.Should().NotContain(w => w.Contains("image-load", StringComparison.Ordinal));
        }
    }

    [Fact]
    public void ApplyIsIdempotent()
    {
        var act = () =>
        {
            ExternalDllExeProtection.Apply(ExternalDllExeProtectionMask.All);
            ExternalDllExeProtection.Apply(ExternalDllExeProtectionMask.All);
        };

        act.Should().NotThrow();
    }

    // Masks are asserted through ImageLoadFlags rather than by applying them and reading the policy back.
    // A mitigation policy cannot be lowered once set, and it is inherited by every process the test host
    // spawns afterwards - so a test that touched the real policy would depend on which test ran first and
    // permanently harden the runner.
    [Theory]
    [InlineData("All", NoRemote | NoLowLabel | PreferSystem32)]
    [InlineData("BlockRemoteDlls, PreferSystem32Dlls", NoRemote | PreferSystem32)]
    [InlineData("BlockLowLabelDlls, PreferSystem32Dlls", NoLowLabel | PreferSystem32)]
    [InlineData("BlockRemoteDlls, BlockLowLabelDlls", NoRemote | NoLowLabel)]
    [InlineData("BlockRemoteDlls", NoRemote)]
    [InlineData("BlockLowLabelDlls", NoLowLabel)]
    [InlineData("PreferSystem32Dlls", PreferSystem32)]
    [InlineData("Off", 0u)]
    public void ImageLoadFlagsMatchTheNamesAndRoundTrip(string value, uint expected)
    {
        ExternalDllExeProtectionMask.TryParse(value, out var mask).Should().BeTrue();
        mask.ImageLoadFlags.Should().Be(expected);
        mask.ToString().Should().Be(value);
    }

    [Theory]
    [InlineData("PreferSystem32Dlls,BlockRemoteDlls", "BlockRemoteDlls, PreferSystem32Dlls")]
    [InlineData(" blockremotedlls ,  PREFERSYSTEM32DLLS ", "BlockRemoteDlls, PreferSystem32Dlls")]
    [InlineData("BlockRemoteDlls, BlockLowLabelDlls, PreferSystem32Dlls", "All")]
    [InlineData("BlockRemoteDlls,BlockRemoteDlls", "BlockRemoteDlls")]
    [InlineData("all", "All")]
    [InlineData(" off ", "Off")]
    public void TryParseIgnoresCaseOrderAndSpacesAndWritesTheCanonicalForm(string value, string canonical)
    {
        ExternalDllExeProtectionMask.TryParse(value, out var mask).Should().BeTrue();
        mask.ToString().Should().Be(canonical);
    }

    [Theory]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData("111")]
    [InlineData("7")]
    [InlineData("Full")]
    [InlineData("BlockRemote")]
    [InlineData("BlockRemoteDlls,")]
    [InlineData(",BlockRemoteDlls")]
    [InlineData("BlockRemoteDlls;PreferSystem32Dlls")]
    [InlineData("All, BlockRemoteDlls")]
    [InlineData("None, BlockRemoteDlls")]
    [InlineData("All, None")]
    [InlineData("true")]
    public void TryParseRejectsAnythingButTheNamedForm(string value) =>
        ExternalDllExeProtectionMask.TryParse(value, out _).Should().BeFalse();

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public void ResolveDefaultsToAllWhenUnsetWithoutWarning(string? configured)
    {
        var warnings = new List<string>();
        ExternalDllExeProtection.Resolve(configured, warnings.Add).Should().Be(ExternalDllExeProtectionMask.All);
        warnings.Should().BeEmpty();
    }

    [Theory]
    [InlineData("Off")]
    [InlineData("BlockLowLabelDlls, PreferSystem32Dlls")]
    [InlineData("BlockRemoteDlls,PreferSystem32Dlls")]
    public void ResolveHonoursAValidValueWithoutWarning(string configured)
    {
        var warnings = new List<string>();
        ExternalDllExeProtectionMask.TryParse(configured, out var expected).Should().BeTrue();

        ExternalDllExeProtection.Resolve(configured, warnings.Add).Should().Be(expected);

        warnings.Should().BeEmpty();
        ExternalDllExeProtection.Problem(configured).Should().BeNull();
    }

    [Theory]
    [InlineData("10")]
    [InlineData("SENTINEL-7d1c")]
    [InlineData("Minimal")]
    [InlineData("7")]
    [InlineData("BlockRemoteDlls, Bogus")]
    [InlineData("None")]                    // never released; Off is the name for all three off
    public void AMalformedValueIsAProblemAndResolvesToAll(string configured)
    {
        ExternalDllExeProtection.Resolve(configured).Should().Be(ExternalDllExeProtectionMask.All);

        // The problem names the setting and the valid forms, never the value it rejected.
        ExternalDllExeProtection.Problem(configured).Should()
            .Contain(ConfigKeys.ExternalDllExeProtection).And.Contain("BlockRemoteDlls")
            .And.NotContain(configured);
    }

    // Earlier builds wrote three digits, and before that (418d8e4) level names. They keep their meaning instead of
    // being reset to all three at the first restart, which would break the build the operator lowered them for.
    [Theory]
    [InlineData("111", "All")]
    [InlineData("011", "BlockLowLabelDlls, PreferSystem32Dlls")]
    [InlineData("101", "BlockRemoteDlls, PreferSystem32Dlls")]
    [InlineData("000", "Off")]
    [InlineData(" 100 ", "BlockRemoteDlls")]
    [InlineData("Full", "All")]
    [InlineData("AllowNetworkImages", "BlockLowLabelDlls, PreferSystem32Dlls")]
    [InlineData("allownetworkimages", "BlockLowLabelDlls, PreferSystem32Dlls")]
    public void ResolveMigratesAnEarlierFormatWithAWarning(string configured, string expected)
    {
        var warnings = new List<string>();

        ExternalDllExeProtection.Resolve(configured, warnings.Add).ToString().Should().Be(expected);

        warnings.Should().ContainSingle().Which.Should()
            .Contain("earlier version").And.Contain(expected).And.NotContain(configured.Trim());
        ExternalDllExeProtection.Problem(configured).Should().BeNull();
    }

    [Fact]
    public void AllowNetworkImagesMapsToTheMaskThatDropsOnlyTheNetworkDllBlock()
    {
        // Derived from the flags, not restated as a string: the old level's image-load word was
        // NoLowLabel | PreferSystem32 (see 418d8e4 ExternalDllExeProtection.ImageLoadFlags).
        ExternalDllExeProtectionMask.TryFromLegacy("AllowNetworkImages", out var mask).Should().BeTrue();
        mask.ImageLoadFlags.Should().Be(NoLowLabel | PreferSystem32);
        mask.NoRemoteImages.Should().BeFalse();
    }

    [Fact]
    public void DefaultMaskIsAllThreeSoAnUninitialisedValueFailsClosed()
    {
        default(ExternalDllExeProtectionMask).Should().Be(ExternalDllExeProtectionMask.All);
        default(ExternalDllExeProtectionMask).ToString().Should().Be("All");
        default(ExternalDllExeProtectionMask).ImageLoadFlags.Should().Be(NoRemote | NoLowLabel | PreferSystem32);
        new ExternalDllExeProtectionMask(true, true, true).Should().Be(default(ExternalDllExeProtectionMask));
    }

    [Fact]
    public void TryParseLeavesTheMaskAtAllThreeWhenItFails()
    {
        ExternalDllExeProtectionMask.TryParse("nope", out var mask).Should().BeFalse();
        mask.Should().Be(ExternalDllExeProtectionMask.All);
    }

    [Fact]
    public void ApplyWithNoDigitsSetStillDoesNotThrow()
    {
        var act = () => ExternalDllExeProtection.Apply(new ExternalDllExeProtectionMask(false, false, false));
        act.Should().NotThrow();
    }

    // PROCESS_MITIGATION_IMAGE_LOAD_POLICY bits, restated here so a silent edit to the production
    // constants fails a test instead of quietly redefining what each level means.
    private const uint NoRemote = 1u << 0;
    private const uint NoLowLabel = 1u << 1;
    private const uint PreferSystem32 = 1u << 2;
}
