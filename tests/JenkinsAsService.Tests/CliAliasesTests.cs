// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class CliAliasesTests
{
    // Asserts the allocator itself, with the secret names standing in as ordinary options. update-secret
    // passes its --secret* family as unaliased; see UpdateSecretSecretOptionsHaveNoShortAlias.
    [Fact]
    public void UsesFirstLetterThenTwoThenThree()
    {
        var aliases = new CliAliases(["--secret", "--secret-file", "--secret-env", "--set-data-dir"]);

        aliases["--secret"].Should().Be("--s");
        aliases["--secret-file"].Should().Be("--se");
        aliases["--secret-env"].Should().Be("--sec");
        aliases["--set-data-dir"].Should().Be("--set");
    }

    [Fact]
    public void IgnoresHyphensWhenTakingAPrefix()
    {
        // The alias is typed, so it is letters only: "compact-log" -> --co, never "--c-".
        new CliAliases(["--custom-args", "--compact-log"])["--compact-log"].Should().Be("--co");
    }

    [Fact]
    public void NeverShadowsALongOption()
    {
        // "--u" is free, but "--url" is a real option, so nothing may be aliased to it.
        var aliases = new CliAliases(["--url", "--urgent"]);

        aliases.All.Values.Should().NotContain("--url");
        aliases["--urgent"].Should().Be("--ur");
    }

    [Fact]
    public void ThrowsWhenNoAliasOfThreeLettersIsFree()
    {
        var act = () => new CliAliases(["--abc1", "--abc2", "--abc3", "--abc4"]);
        act.Should().Throw<InvalidOperationException>();
    }

    [Fact]
    public void ResolveMapsAnAliasToItsLongFormAndLeavesEverythingElse()
    {
        var aliases = new CliAliases(["--mitigations", "--mode"]);

        aliases.Resolve("--m").Should().Be("--mitigations");
        aliases.Resolve("--mo").Should().Be("--mode");
        aliases.Resolve("--mitigations").Should().Be("--mitigations");
        aliases.Resolve("111").Should().Be("111");
    }

    [Fact]
    public void ExternalDllExeProtectionIsEdepAndTheRetiredDashDashMStaysUnallocated()
    {
        UpdateSecretOptions.Aliases["--external-dll-exe-protection"].Should().Be("--edep");
        UpdateSecretOptions.Aliases.All.Values.Should().NotContain("--m", "an old script's --m must not reach another option");
        UpdateSecretOptions.Aliases.Resolve("--m").Should().Be("--m");
        UpdateSecretOptions.Aliases["--mode"].Should().Be("--mo");
        UpdateSecretOptions.Aliases["--method"].Should().Be("--me");
    }

    [Fact]
    public void ServiceLifecycleOptionsGetTheirAliasesWithoutMovingAnyOther()
    {
        // Appended to the table, so every earlier alias is where it was; these are the ones they take.
        UpdateSecretOptions.Aliases["--stop-timeout"].Should().Be("--st");
        UpdateSecretOptions.Aliases["--delayed-auto-start"].Should().Be("--del");
        UpdateSecretOptions.Aliases["--dependencies"].Should().Be("--dep");
        UpdateSecretOptions.Aliases["--debug"].Should().Be("--de");
        UpdateSecretOptions.Aliases["--dpapi-scope"].Should().Be("--d");
        UpdateSecretOptions.Aliases["--silent"].Should().Be("--si");
    }

    [Fact]
    public void EveryAliasIsUniqueAndNeverShadowsALongOption()
    {
        foreach (var aliases in new[] { UpdateSecretOptions.Aliases, GrantDataAccessCommand.Aliases, ConfigureRecoveryCommand.Aliases })
        {
            aliases.All.Values.Should().OnlyHaveUniqueItems();
            aliases.All.Values.Should().NotIntersectWith(aliases.All.Keys);
        }
    }

    [Fact]
    public void UpdateSecretUsageTextListsEveryAlias()
    {
        // The usage text spells aliases out by hand; this is what stops it drifting from the table.
        foreach (var (option, alias) in UpdateSecretOptions.Aliases.All)
        {
            UpdateSecretOptions.UsageText.Should().Contain($"{alias}, {option}");
        }
    }

    [Fact]
    public void UpdateSecretResolvesAliasesWithoutRewritingTheCallersArguments()
    {
        var args = new[] { UpdateSecretCommand.Name, "--edep", "BlockLowLabelDlls,PreferSystem32Dlls", "--si" };
        var original = args.ToArray();

        var parsed = UpdateSecretOptions.ParseArgs(args);

        parsed.Should().NotBeNull();
        parsed!.Fields.ExternalDllExeProtection.Should().Be(new ExternalDllExeProtectionMask(false, true, true));
        parsed.Silent.Should().BeTrue();
        args.Should().Equal(original, "the argument array belongs to the caller");
    }

    [Fact]
    public void UnaliasedOptionsGetNoAliasAndReserveEveryPrefix()
    {
        var aliases = new CliAliases(["--set-data-dir", "--silent"], unaliased: ["--secret", "--secret-env"]);

        aliases.All.Keys.Should().NotContain(["--secret", "--secret-env"]);
        aliases.All.Values.Should().NotContain(["--s", "--se", "--sec"]);
        aliases["--set-data-dir"].Should().Be("--set");
        aliases["--silent"].Should().Be("--si");
        aliases.Resolve("--se").Should().Be("--se", "a reserved prefix resolves to nothing");
    }

    [Fact]
    public void UpdateSecretSecretOptionsHaveNoShortAlias()
    {
        foreach (var option in new[] { "--secret", "--secret-file", "--secret-env" })
        {
            UpdateSecretOptions.Aliases.All.Should().NotContainKey(option);
            UpdateSecretOptions.UsageText.Should().NotContain($", {option} ", "the usage text must not advertise one");
        }

        // And no other option inherited the prefixes they used to own.
        UpdateSecretOptions.Aliases.All.Values.Should().NotContain(["--s", "--se", "--sec"]);
    }

    [Fact]
    public void TheTrustStorePasswordOptionsHaveNoShortAliasAndTakeNoneFromAnother()
    {
        UpdateSecretOptions.Aliases.All.Should().NotContainKeys("--trust-store-password", "--trust-store-password-env");
        UpdateSecretOptions.Aliases.All.Values.Should().NotContain(["--tr", "--tru"]);
        UpdateSecretOptions.Aliases.Resolve("--t").Should().Be("--thumbprint");
        UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--t", "a password"]).Should().BeNull();
    }

    [Theory]
    [InlineData("--s")]
    [InlineData("--se")]
    [InlineData("--sec")]
    public void UpdateSecretRejectsTheFormerSecretAliasesAsUnknown(string alias)
    {
        UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, alias, "value"]).Should().BeNull();
    }

    [Fact]
    public void OtherCommandsAcceptAliases()
    {
        ConfigureRecoveryCommand.ParseArguments([ConfigureRecoveryCommand.Name, "--s", "Foo"]).ServiceName.Should().Be("Foo");

        var (path, account, error) = GrantDataAccessCommand.ParseArguments(
            [GrantDataAccessCommand.Name, "--p", "C:\\data", "--a", "NT SERVICE\\Jenkins"]);
        error.Should().BeNull();
        path.Should().NotBeNull();
        account.Should().Be("NT SERVICE\\Jenkins");
    }

    // ─── Explicit aliases: --svs for --skip-verification-steps ────────────────

    [Fact]
    public void SkipVerificationHasTheChosenAliasNotTheAllocatedOne()
    {
        // The allocator would have given --sk, one keystroke from the reserved --s of the --secret* family.
        UpdateSecretOptions.Aliases["--skip-verification-steps"].Should().Be("--svs");
        UpdateSecretOptions.Aliases.Resolve("--svs").Should().Be("--skip-verification-steps");
        UpdateSecretOptions.Aliases.All.Values.Should().NotContain("--sk");
        UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--sk"]).Should().BeNull("--sk is not an option");
    }

    [Fact]
    public void SkipVerificationIsListedInTheUsageText()
    {
        UpdateSecretOptions.UsageText.Should().Contain("--svs, --skip-verification-steps");
    }

    [Fact]
    public void AddingTheExplicitAliasMovedNoOtherAlias()
    {
        // Every pre-existing alias, as documented in configuration.html. An explicit alias takes no prefix in
        // the allocation, so the option could be added without renaming anything anyone has typed.
        var expected = new Dictionary<string, string>
        {
            ["--external-dll-exe-protection"] = "--edep", ["--url"] = "--u", ["--mode"] = "--mo", ["--dpapi-scope"] = "--d",
            ["--thumbprint"] = "--t", ["--service-account"] = "--ser", ["--set-data-dir"] = "--set",
            ["--agent-name"] = "--a", ["--java-path"] = "--j", ["--username"] = "--us", ["--method"] = "--me",
            ["--via-file"] = "--v", ["--custom-args"] = "--c", ["--sanitize-env"] = "--sa", ["--allowed-env"] = "--al",
            ["--debug"] = "--de", ["--compact-log"] = "--co", ["--retained-logs"] = "--r", ["--max-retries"] = "--ma",
            ["--silent"] = "--si", ["--impersonate"] = "--i", ["--merge"] = "--mer", ["--upgrade"] = "--up",
            ["--help"] = "--h",
        };

        foreach (var (option, alias) in expected)
        {
            UpdateSecretOptions.Aliases[option].Should().Be(alias, option);
        }
    }

    [Fact]
    public void AnExplicitAliasMustBeFree()
    {
        // Taken by a long option, by a reserved prefix, and by another explicit alias.
        var shadowsOption = () => new CliAliases(["--url", "--skip"], explicitAliases: new Dictionary<string, string> { ["--skip"] = "--url" });
        var takesReserved = () => new CliAliases(["--skip"], ["--secret"], new Dictionary<string, string> { ["--skip"] = "--se" });
        var twice = () => new CliAliases(["--a1", "--a2"],
            explicitAliases: new Dictionary<string, string> { ["--a1"] = "--x", ["--a2"] = "--x" });

        shadowsOption.Should().Throw<InvalidOperationException>();
        takesReserved.Should().Throw<InvalidOperationException>();
        twice.Should().Throw<InvalidOperationException>();
    }

    [Fact]
    public void AnExplicitAliasMustNameARealOptionAndLookLikeOne()
    {
        var unknown = () => new CliAliases(["--url"], explicitAliases: new Dictionary<string, string> { ["--nope"] = "--n" });
        var malformed = () => new CliAliases(["--url"], explicitAliases: new Dictionary<string, string> { ["--url"] = "-u" });

        unknown.Should().Throw<InvalidOperationException>();
        malformed.Should().Throw<InvalidOperationException>();
    }

    [Fact]
    public void AnExplicitAliasIsReservedBeforeAllocation()
    {
        // --svs-something's prefixes are --s, --sv, --svs; the first two go to earlier options, and the third is
        // the chosen alias of an option listed AFTER it. Reserved first, so it is not handed out twice: the
        // constructor fails instead, as for any option with no free prefix.
        var act = () => new CliAliases(["--s1", "--sv1", "--svs-something", "--skip"],
            explicitAliases: new Dictionary<string, string> { ["--skip"] = "--svs" });

        act.Should().Throw<InvalidOperationException>().WithMessage("*--svs-something*");
    }

    [Fact]
    public void HelpIsReachableAsDashDashH()
    {
        CliCommands.WantsHelp(["--h"]).Should().BeTrue();
    }

    [Theory]
    [InlineData("--help")]
    [InlineData("--h")]
    [InlineData("-h")]
    public void AHelpFlagAtAnOptionPositionIsHelp(string flag)
    {
        CliCommands.WantsHelp(["update-secret", "--silent", flag], a => a == "--url").Should().BeTrue();
    }

    [Theory]
    [InlineData("--help")]
    [InlineData("--h")]
    [InlineData("-h")]
    public void AHelpFlagInAValuePositionIsAValueNotHelp(string flag)
    {
        CliCommands.WantsHelp(["update-secret", "--silent", "--custom-args", flag], a => a == "--custom-args")
            .Should().BeFalse();
    }

    [Fact]
    public void AHelpFlagAfterAValueThatFollowsAValueOptionIsStillHelp()
    {
        // --url consumes "x"; the next token is back at an option position.
        CliCommands.WantsHelp(["update-secret", "--url", "x", "--h"], a => a == "--url").Should().BeTrue();
    }
}
