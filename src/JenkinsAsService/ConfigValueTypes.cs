// Copyright (c) 2024 All rights reserved

using System.Globalization;
using System.Reflection;
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService;

/// <summary>
/// Refuses a setting whose value is not of its type: a number that is not a whole number (<c>"three"</c>, <c>7.5</c>),
/// a switch that is not <c>true</c>/<c>false</c> (<c>"yes"</c>), an enum value that names no member, a list or object
/// where a single value belongs, a single value where a list belongs, a duration that is not one (<c>"15"</c>, <c>"2w"</c>),
/// an <c>ExternalDllExeProtection</c> that is not a mitigation list. Such a value is a
/// parse error and fails the start, never a warning plus a default: a warning is easily missed, and the service
/// would run with a setting the operator did not choose.
/// <para>
/// Checked before the host is built, because the binder throws on these from inside it (the jar client and the
/// worker bind the settings), which ended the process before the service lifetime connected: an SCM start failure
/// that recovery never acts on, with a message quoting the value. Each value is converted by the binder itself
/// (<see cref="ConfigurationBinder.Get(IConfiguration, Type)"/> on its section), so what is refused here is exactly
/// what binding refuses. <see cref="Overrides"/> then stands in each refused value's default so the host can be built
/// and the start fails the same way as a failed validation (<c>Program.cs</c>).
/// </para>
/// </summary>
internal static class ConfigValueTypes
{
    /// <summary>A refused value: its full configuration key, the message naming it, and its default.</summary>
    internal sealed record Problem(string Key, string Message, string DefaultValue);

    /// <summary>Every refused value under <c>Jenkins</c> and <c>Telemetry</c> in <paramref name="configuration"/>.</summary>
    internal static IReadOnlyList<Problem> Check(IConfiguration configuration)
    {
        var problems = new List<Problem>();
        Walk(configuration.GetSection(ConfigKeys.Section), typeof(ServiceSettings), new ServiceSettings(), problems);

        // A string to the binder, but a closed set of names to the service: refused here like any other parse error.
        var mitigations = ExternalDllExeProtection.Setting(configuration.GetSection(ConfigKeys.Section));
        var mitigationProblem = mitigations.GetChildren().Any()
            ? $"'{ConfigKeys.ExternalDllExeProtection}' must be {ExternalDllExeProtectionMask.ValidForms}, not a list or object."
            : ExternalDllExeProtection.Problem(mitigations.Value);
        if (mitigationProblem is not null)
        {
            problems.Add(new Problem(mitigations.Path, mitigationProblem, ExternalDllExeProtectionMask.All.ToString()));
        }
        return problems;
    }

    /// <summary>The defaults to bind in place of <paramref name="problems"/>' values, keyed by configuration path.</summary>
    internal static IEnumerable<KeyValuePair<string, string?>> Overrides(IEnumerable<Problem> problems) =>
        problems.Select(p => new KeyValuePair<string, string?>(p.Key, p.DefaultValue));

    private static void Walk(IConfigurationSection section, Type type, object defaults, List<Problem> problems)
    {
        // The binder ignores a single value or a list where a section belongs ("Proxy": "off" or [1]),
        // keeping every default without a word. An empty object ({}) reads as null and a JSON null as "", so
        // only a real value is reported.
        if (!string.IsNullOrEmpty(section.Value))
        {
            problems.Add(new Problem(section.Path,
                $"'{DisplayName(section.Path)}' must be a section of settings, not a single value.", ""));
            return;
        }

        var children = section.GetChildren().ToList();
        if (children.Count > 0 && children.All(c => int.TryParse(c.Key, NumberStyles.None, CultureInfo.InvariantCulture, out _)))
        {
            problems.Add(new Problem(section.Path,
                $"'{DisplayName(section.Path)}' must be a section of settings, not a list.", ""));
            return;
        }

        foreach (var property in type.GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            if (!property.CanWrite || property.GetIndexParameters().Length > 0)
            {
                continue;
            }

            var child = section.GetSection(property.Name);
            var valueType = Nullable.GetUnderlyingType(property.PropertyType) ?? property.PropertyType;
            if (valueType == typeof(string))
            {
                // The binder leaves a string setting at its default for a list or object, without a word: an
                // array-valued ControllerCertThumbprint would turn certificate pinning off.
                // ExternalDllExeProtection is checked on its own in Check.
                if (child.GetChildren().Any() && !(type == typeof(ServiceSettings)
                        && property.Name == nameof(ServiceSettings.ExternalDllExeProtection)))
                {
                    problems.Add(new Problem(child.Path,
                        $"'{DisplayName(child.Path)}' must be a single value, not a list or object.",
                        Format(property.GetValue(defaults))));
                }

                continue;
            }

            if (valueType.IsArray)
            {
                // A list of values: the binder ignores a single value or an object here, keeping the default.
                var items = child.GetChildren().ToList();
                if (!string.IsNullOrEmpty(child.Value)
                    || items.Any(i => !int.TryParse(i.Key, NumberStyles.None, CultureInfo.InvariantCulture, out _)
                                      || i.GetChildren().Any()))
                {
                    problems.Add(new Problem(child.Path,
                        $"'{DisplayName(child.Path)}' must be a list of values, like [\"a\", \"b\"].", ""));
                }

                continue;
            }

            if (valueType.IsPrimitive || valueType.IsEnum || valueType == typeof(decimal)
                || valueType == typeof(Duration))
            {
                // The binder leaves the default in place of a list or object here, without a word.
                if (child.GetChildren().Any())
                {
                    problems.Add(new Problem(child.Path,
                        $"'{DisplayName(child.Path)}' must be {Expected(valueType)}, not a list or object.",
                        Format(property.GetValue(defaults))));
                }
                else if (child.Value is not null && !Converts(child, property.PropertyType))
                {
                    problems.Add(new Problem(child.Path, $"'{DisplayName(child.Path)}' must be {Expected(valueType)}.",
                        Format(property.GetValue(defaults))));
                }
            }
            else if (valueType.IsClass && property.GetValue(defaults) is { } nested)
            {
                Walk(child, valueType, nested, problems);
            }
        }
    }

    private static bool Converts(IConfigurationSection value, Type type)
    {
        try
        {
            // Binding accepts a number ("5", or "0" for a member) and a comma list whose OR names a member; only a
            // member's name is a value the operator meant (EnumNames).
            var underlying = Nullable.GetUnderlyingType(type) ?? type;
            if (underlying.IsEnum)
            {
                return EnumNames.TryParse(underlying, value.Value, out _);
            }

            // The integer type converters also take hex ("0x10", "#10"); a setting only takes a decimal number.
            if (IsInteger(underlying) && !DecimalInteger(value.Value))
            {
                return false;
            }

            _ = value.Get(type);
            return true;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private static bool IsInteger(Type type) =>
        type == typeof(int) || type == typeof(long) || type == typeof(short) || type == typeof(byte)
        || type == typeof(uint) || type == typeof(ulong) || type == typeof(ushort) || type == typeof(sbyte);

    private static bool DecimalInteger(string? text)
    {
        var trimmed = text.AsSpan().Trim();
        if (trimmed.Length > 0 && trimmed[0] is '+' or '-')
        {
            trimmed = trimmed[1..];
        }

        return trimmed.Length > 0 && !trimmed.ContainsAnyExceptInRange('0', '9');
    }

    // Settings are named relative to the Jenkins section everywhere else (ConfigKeys.*Path); Telemetry keeps its own.
    private static string DisplayName(string path) =>
        path.StartsWith(ConfigKeys.Section + ConfigurationPath.KeyDelimiter, StringComparison.OrdinalIgnoreCase)
            ? path[(ConfigKeys.Section.Length + 1)..]
            : path;

    private static string Expected(Type type) => type switch
    {
        _ when type == typeof(bool) => "true or false",
        _ when type.IsEnum => $"one of {string.Join(", ", Enum.GetNames(type))}",
        _ when type == typeof(int) || type == typeof(long) => "a whole number",
        _ when type == typeof(Duration) => Duration.Format,
        _ => "a number",
    };

    private static string Format(object? value) => value switch
    {
        null => "",
        bool b => b ? "true" : "false",
        IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
        _ => value.ToString() ?? "",
    };
}
