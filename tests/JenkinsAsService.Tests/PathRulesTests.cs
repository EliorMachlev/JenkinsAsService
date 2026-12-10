// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// The lexical path comparison every "is this the same file / inside that folder" check shares: trailing separator,
/// separator character and case do not make two paths different.
/// </summary>
public class PathRulesTests
{
    private static readonly string Root = Path.GetFullPath(Path.Join(AppContext.BaseDirectory, "path-rules"));

    [Fact]
    public void Normalize_drops_the_trailing_separator_and_uses_one_separator_character()
    {
        var normalized = PathRules.Normalize(Path.Join(Root, "a", "b") + Path.DirectorySeparatorChar);

        normalized.Should().NotEndWith("\\").And.NotContain("/");
        normalized.Should().Be(PathRules.Normalize(Root + "\\a\\b"));
        normalized.Should().Be(PathRules.Normalize(Root + "/a/b"));
    }

    [Theory]
    [InlineData("a/b", "a/b", true)]
    [InlineData("a/b", "A/B", true)]
    [InlineData("a/b/", "a/b", true)]
    [InlineData("a\\b", "a/b", true)]
    [InlineData("a/x/../b", "a/b", true)]
    [InlineData("a/b", "a/bb", false)]
    [InlineData("a/b", "a", false)]
    public void SamePath_ignores_case_separators_and_a_trailing_separator(string first, string second, bool same)
    {
        PathRules.SamePath(Path.Join(Root, first), Path.Join(Root, second)).Should().Be(same);
    }

    [Theory]
    [InlineData("a/b", "a", true)]
    [InlineData("a/b/c", "A", true)]
    [InlineData("a", "a", false)]
    [InlineData("ab", "a", false)]
    [InlineData("a", "a/b", false)]
    public void IsStrictlyInside_is_below_never_at_or_beside(string path, string root, bool inside)
    {
        PathRules.IsStrictlyInside(PathRules.Normalize(Path.Join(Root, path)), PathRules.Normalize(Path.Join(Root, root)))
            .Should().Be(inside);
    }
}
