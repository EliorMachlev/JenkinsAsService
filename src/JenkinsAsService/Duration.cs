// Copyright (c) 2024 All rights reserved

using System.ComponentModel;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace JenkinsAsService;

/// <summary>
/// A length of time written with its unit, as configuration takes it: a whole number followed by <c>ms</c>, <c>s</c>,
/// <c>m</c>, <c>h</c> or <c>d</c> (<c>"30s"</c>, <c>"15m"</c>, <c>"2h"</c>), or <c>0</c>. The unit is part of the
/// value so a setting never needs one in its name, and the binder converts it through <see cref="DurationConverter"/>,
/// so a value with no unit or an unknown one is refused like any other value that does not parse.
/// </summary>
[TypeConverter(typeof(DurationConverter))]
[JsonConverter(typeof(DurationJsonConverter))]
public readonly partial record struct Duration(TimeSpan Value) : IComparable<Duration>
{
    /// <summary>What a duration setting accepts, for messages.</summary>
    internal const string Format = "a whole number with a unit (ms, s, m, h or d), such as 30s or 15m";

    internal static Duration FromMilliseconds(long value) => new(TimeSpan.FromMilliseconds(value));

    internal static Duration FromSeconds(long value) => new(TimeSpan.FromSeconds(value));

    internal static Duration FromMinutes(long value) => new(TimeSpan.FromMinutes(value));

    internal double TotalMilliseconds => Value.TotalMilliseconds;

    internal double TotalSeconds => Value.TotalSeconds;

    internal double TotalMinutes => Value.TotalMinutes;

    /// <summary>Parses <paramref name="text"/>; false for anything but a whole number with one of the units.</summary>
    internal static bool TryParse(string? text, out Duration duration)
    {
        duration = default;
        var match = Pattern().Match(text?.Trim() ?? "");
        if (!match.Success
            || !long.TryParse(match.Groups["n"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var n))
        {
            return false;
        }

        try
        {
            duration = match.Groups["u"].Value.ToLowerInvariant() switch
            {
                "" when n == 0 => default,
                "" => throw new FormatException(),
                "ms" => new Duration(TimeSpan.FromMilliseconds(n)),
                "s" => new Duration(TimeSpan.FromSeconds(n)),
                "m" => new Duration(TimeSpan.FromMinutes(n)),
                "h" => new Duration(TimeSpan.FromHours(n)),
                _ => new Duration(TimeSpan.FromDays(n)),
            };
            return true;
        }
        catch (Exception ex) when (ex is OverflowException or ArgumentOutOfRangeException or FormatException)
        {
            return false;
        }
    }

    /// <summary>The shortest exact form: <c>30m</c> rather than <c>1800s</c>; <c>0</c> for zero.</summary>
    public override string ToString()
    {
        var ms = (long)Value.TotalMilliseconds;
        if (ms == 0)
        {
            return "0";
        }

        foreach (var (unit, size) in Units)
        {
            if (ms % size == 0)
            {
                return (ms / size).ToString(CultureInfo.InvariantCulture) + unit;
            }
        }

        return ms.ToString(CultureInfo.InvariantCulture) + "ms";
    }

    public int CompareTo(Duration other) => Value.CompareTo(other.Value);

    public static bool operator <(Duration left, Duration right) => left.CompareTo(right) < 0;

    public static bool operator >(Duration left, Duration right) => left.CompareTo(right) > 0;

    public static bool operator <=(Duration left, Duration right) => left.CompareTo(right) <= 0;

    public static bool operator >=(Duration left, Duration right) => left.CompareTo(right) >= 0;

    private static readonly (string Unit, long Size)[] Units =
        [("d", 86_400_000), ("h", 3_600_000), ("m", 60_000), ("s", 1_000)];

    [GeneratedRegex(@"^(?<n>\d{1,12})(?<u>ms|s|m|h|d)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Pattern();
}

/// <summary>Lets the configuration binder read a <see cref="Duration"/> from its text.</summary>
public sealed class DurationConverter : TypeConverter
{
    public override bool CanConvertFrom(ITypeDescriptorContext? context, Type sourceType) =>
        sourceType == typeof(string) || base.CanConvertFrom(context, sourceType);

    public override object? ConvertFrom(ITypeDescriptorContext? context, CultureInfo? culture, object value) =>
        value is string text
            ? Duration.TryParse(text, out var duration)
                ? duration
                : throw new FormatException($"Not {Duration.Format}.")
            : base.ConvertFrom(context, culture, value);

    public override object? ConvertTo(ITypeDescriptorContext? context, CultureInfo? culture, object? value,
        Type destinationType) =>
        destinationType == typeof(string) && value is Duration duration
            ? duration.ToString()
            : base.ConvertTo(context, culture, value, destinationType);
}

/// <summary>Writes a <see cref="Duration"/> in a JSON file as its text (<c>"15m"</c>); reads that text, or the number 0.</summary>
public sealed class DurationJsonConverter : JsonConverter<Duration>
{
    public override Duration Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        reader.TokenType switch
        {
            JsonTokenType.String when Duration.TryParse(reader.GetString(), out var duration) => duration,
            JsonTokenType.Number when reader.TryGetInt64(out var n) && n == 0 => default,
            _ => throw new JsonException($"Not {Duration.Format}."),
        };

    public override void Write(Utf8JsonWriter writer, Duration value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value.ToString());
}
