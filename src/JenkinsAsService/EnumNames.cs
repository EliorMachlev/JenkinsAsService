namespace JenkinsAsService;

/// <summary>
/// Enum values by member name only, case-insensitive. <see cref="Enum.TryParse{TEnum}(string?, bool, out TEnum)"/>
/// (and the configuration binder) also take a number (<c>0</c> is <c>Unprotected</c>) and a comma list whose OR
/// names a member (<c>Dpapi,EnvironmentVariable</c> is <c>CredentialManager</c>); neither is what an operator means.
/// </summary>
internal static class EnumNames
{
    internal static bool TryParse<T>(string? value, out T result) where T : struct, Enum
    {
        if (TryParse(typeof(T), value, out var parsed))
        {
            result = (T)parsed;
            return true;
        }

        result = default;
        return false;
    }

    internal static bool TryParse(Type enumType, string? value, out object result)
    {
        var trimmed = value?.Trim();
        foreach (var name in Enum.GetNames(enumType))
        {
            if (string.Equals(name, trimmed, StringComparison.OrdinalIgnoreCase))
            {
                result = Enum.Parse(enumType, name);
                return true;
            }
        }

        result = null!;
        return false;
    }
}
