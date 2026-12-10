// Copyright (c) 2024 All rights reserved
using System.Reflection;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// <see cref="UpdateSecretCommand.OptionalFields"/> hands every parsed optional setting to the writer: a
/// <see cref="ConfigMergeFields"/> property it leaves out would be parsed and then silently dropped.
/// </summary>
public class UpdateSecretOptionalFieldsTests
{
    // Passed to the writer by each write path itself rather than through OptionalFields.
    private static readonly string[] PassedSeparately =
        [nameof(ConfigMergeFields.Url), nameof(ConfigMergeFields.AgentName), nameof(ConfigMergeFields.JavaPath)];

    [Fact]
    public void Every_merge_field_is_taken_from_the_parsed_options()
    {
        var state = new UpdateSecretCommand.ParseState();
        foreach (var field in typeof(UpdateSecretCommand.ParseState).GetFields(BindingFlags.Public | BindingFlags.Instance))
        {
            if (Sample(field.FieldType) is { } value)
            {
                field.SetValue(state, value);
            }
        }

        var fields = UpdateSecretCommand.OptionalFields(state);

        typeof(ConfigMergeFields).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(p => p.GetIndexParameters().Length == 0 && !PassedSeparately.Contains(p.Name))
            .Where(p => p.GetValue(fields) is null)
            .Select(p => p.Name)
            .Should().BeEmpty("every optional setting update-secret parses must reach the writer");
    }

    // A non-null value of an optional field's type: any string, or the default of a nullable value type.
    private static object? Sample(Type type) =>
        type == typeof(string) ? "x"
        : Nullable.GetUnderlyingType(type) is { } underlying ? Activator.CreateInstance(underlying)
        : null;
}
