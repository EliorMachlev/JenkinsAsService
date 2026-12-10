// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// <see cref="SecretInput"/>: where a secret option's value comes from, and errors that name the option, never the
/// variable or the file.
/// </summary>
[Collection(ConsoleCollection.Name)]
public class SecretInputTests
{
    private const string Option = "--thing-env";
    private const string Sentinel = "s3cr3t-SENTINEL";

    [Fact]
    public void A_set_variable_is_read()
    {
        var variable = "JAS_SECRET_INPUT_" + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(variable, Sentinel);
        try
        {
            var (ok, value, stderr) = Capture(() => (SecretInput.TryReadVariable(Option, variable, true, out var v), v));

            ok.Should().BeTrue();
            value.Should().Be(Sentinel);
            stderr.Should().BeEmpty();
        }
        finally
        {
            Environment.SetEnvironmentVariable(variable, null);
        }
    }

    [Theory]
    [InlineData(null, true, false)]
    [InlineData(null, false, false)]
    [InlineData("  ", true, false)]
    [InlineData("  ", false, true)]
    public void An_unset_or_blank_variable_is_refused_naming_the_option_not_the_variable(
        string? content, bool refuseWhitespace, bool accepted)
    {
        var variable = "JAS_SECRET_INPUT_" + Sentinel + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(variable, content);
        try
        {
            var (ok, _, stderr) = Capture(() => (SecretInput.TryReadVariable(Option, variable, refuseWhitespace, out var v), v));

            ok.Should().Be(accepted);
            if (!accepted)
            {
                stderr.Should().Contain(Option).And.Contain("not set or empty").And.NotContain(Sentinel);
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable(variable, null);
        }
    }

    [Fact]
    public void A_file_is_read_whole_and_an_unreadable_one_is_reported_by_exception_type_not_path()
    {
        var folder = Path.Join(Path.GetTempPath(), "JAS_SecretInput_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(folder);
        try
        {
            var file = Path.Join(folder, "value.txt");
            File.WriteAllText(file, Sentinel + "\n");
            var (ok, value, _) = Capture(() => (SecretInput.TryReadFile("--thing-file", file, out var v), v));
            ok.Should().BeTrue();
            value.Should().Be(Sentinel + "\n");

            var missing = Path.Join(folder, Sentinel);
            var (missingOk, _, stderr) = Capture(() => (SecretInput.TryReadFile("--thing-file", missing, out var v), v));
            missingOk.Should().BeFalse();
            stderr.Should().Contain("--thing-file: the file could not be read (FileNotFoundException)")
                .And.NotContain(Sentinel);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void Two_sources_of_one_value_are_refused_by_name()
    {
        SecretInput.MutuallyExclusive("--a", "--a-env").Should().Be("Error: --a and --a-env are mutually exclusive.");
    }

    private static (bool Ok, string? Value, string Stderr) Capture(Func<(bool, string?)> read)
    {
        var stderr = new StringWriter();
        var original = Console.Error;
        Console.SetError(stderr);
        try
        {
            var (ok, value) = read();
            return (ok, value, stderr.ToString());
        }
        finally
        {
            Console.SetError(original);
        }
    }
}
