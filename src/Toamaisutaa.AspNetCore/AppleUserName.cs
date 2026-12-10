using System.Text.Json;

namespace Toamaisutaa.AspNetCore;

/// <summary>
/// The <c>user</c> form field a provider using <c>form_post</c> may send on a first authorization, such as
/// <c>{"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"ada@example.com"}</c>.
/// </summary>
/// <remarks>
/// Not signed, so it is only ever a display name. Anything malformed is ignored rather than refused: the
/// sign-in is already proven by the ID token, and a name is not worth failing it for.
/// </remarks>
internal static class AppleUserName
{
    private const int MaxLength = 100;

    internal static string? Read(string? userJson)
    {
        if (string.IsNullOrWhiteSpace(userJson) || userJson.Length > 4096)
            return null;

        try
        {
            using var document = JsonDocument.Parse(userJson);

            if (document.RootElement is not { ValueKind: JsonValueKind.Object } root
                || !root.TryGetProperty("name", out var name)
                || name.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            var full = string.Join(' ', new[] { Part(name, "firstName"), Part(name, "lastName") }.Where(part => part is not null));

            if (full.Length == 0)
                return null;

            return full.Length > MaxLength ? full[..MaxLength] : full;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string? Part(JsonElement name, string property)
    {
        if (!name.TryGetProperty(property, out var value) || value.ValueKind != JsonValueKind.String)
            return null;

        var text = new string(value.GetString()!.Where(c => !char.IsControl(c)).ToArray()).Trim();
        return text.Length == 0 ? null : text;
    }
}
