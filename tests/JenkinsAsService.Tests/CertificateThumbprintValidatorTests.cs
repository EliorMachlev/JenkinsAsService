// Copyright (c) 2024 All rights reserved

using System.Security.Cryptography;
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class CertificateThumbprintValidatorTests
{
    [Theory]
    [InlineData("AB:CD:EF", "ABCDEF")]
    [InlineData("ab cd ef", "ABCDEF")]
    [InlineData("ab-cd-ef", "ABCDEF")]
    [InlineData("  ABCDEF  ", "ABCDEF")]
    [InlineData(null, "")]
    [InlineData("", "")]
    [InlineData("   ", "")]
    public void Normalize_strips_separators_and_uppercases(string? input, string expected)
    {
        CertificateThumbprintValidator.Normalize(input).Should().Be(expected);
    }

    private const string Sha256 = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(Sha256)]
    [InlineData("01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef")]
    [InlineData("01 23 45 67 89 AB CD EF 01-23-45-67-89-AB-CD-EF 0123456789ABCDEF 0123456789ABCDEF")]
    [InlineData("\u200E" + Sha256)] // the invisible mark a copy from the certificate dialog carries
    public void An_empty_or_sha256_thumbprint_is_valid(string? thumbprint)
    {
        CertificateThumbprintValidator.IsValid(thumbprint).Should().BeTrue();
    }

    [Theory]
    [InlineData("0123456789ABCDEF0123456789ABCDEF01234567")] // SHA-1, what the Windows certificate dialog shows
    [InlineData("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDE")] // 63 digits
    [InlineData(Sha256 + "0")] // 65 digits
    [InlineData("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEZ")] // a typo the normalizer dropped
    [InlineData("O123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")] // letter O for zero
    [InlineData(":")]
    [InlineData("sha256:" + Sha256)]
    public void Anything_else_is_invalid(string thumbprint)
    {
        CertificateThumbprintValidator.IsValid(thumbprint).Should().BeFalse();
    }

    [Fact]
    public void A_malformed_thumbprint_fails_startup_naming_the_setting_not_the_value()
    {
        var settings = TestSettings.Valid();
        settings.Connection.ControllerCertThumbprint = "0123456789ABCDEF0123456789ABCDEF01234567";

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>().Which.Message
            .Should().Contain(ConfigKeys.Connection.ControllerCertThumbprintPath)
            .And.NotContain(settings.Connection.ControllerCertThumbprint);
    }

    [Fact]
    public void A_sha256_thumbprint_passes_startup_validation()
    {
        var settings = TestSettings.Valid();
        settings.Connection.ControllerCertThumbprint = Sha256.ToLowerInvariant();

        ((Action)(() => ServiceSettingsValidator.Validate(settings))).Should().NotThrow();
    }

    [Fact]
    public void Matches_returns_true_for_correct_sha256_thumbprint()
    {
        using var cert = TestCertificates.SelfSigned("jenkins-test");
        var thumbprint = cert.GetCertHashString(HashAlgorithmName.SHA256);

        CertificateThumbprintValidator.Matches(cert, thumbprint).Should().BeTrue();
    }

    [Fact]
    public void Matches_is_case_and_separator_insensitive()
    {
        using var cert = TestCertificates.SelfSigned("jenkins-test");
        var thumbprint = cert.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();
        var colonized = string.Join(":", Enumerable.Range(0, thumbprint.Length / 2)
            .Select(i => thumbprint.Substring(i * 2, 2)));

        CertificateThumbprintValidator.Matches(cert, colonized).Should().BeTrue();
    }

    [Fact]
    public void Matches_returns_false_for_wrong_thumbprint()
    {
        using var cert = TestCertificates.SelfSigned("jenkins-test");

        CertificateThumbprintValidator.Matches(cert, "00112233445566778899AABBCCDDEEFF").Should().BeFalse();
    }

    [Fact]
    public void Matches_returns_false_for_null_certificate()
    {
        CertificateThumbprintValidator.Matches(null, "ABCDEF").Should().BeFalse();
    }

    [Fact]
    public void Matches_returns_false_when_expected_is_empty()
    {
        using var cert = TestCertificates.SelfSigned("jenkins-test");

        CertificateThumbprintValidator.Matches(cert, "").Should().BeFalse();
        CertificateThumbprintValidator.Matches(cert, null).Should().BeFalse();
    }
}
