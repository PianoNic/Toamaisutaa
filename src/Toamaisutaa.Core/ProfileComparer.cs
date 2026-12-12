using Toamaisutaa.Abstractions;

namespace Toamaisutaa.Core;

internal static class ProfileComparer
{
    /// <summary>
    /// Whether writing <see cref="KeepStored"/>'s profile would change the row. A claim the token left out is not
    /// a change: an issuer that stops sending a claim has not asked for the stored value to be wiped.
    /// </summary>
    internal static bool HasChanges(ToamaisutaaUser user, ExternalUserProfile profile)
    {
        var merged = KeepStored(user, profile);
        return !Same(user.UserName, merged.UserName)
            || !Same(user.Email, merged.Email)
            || !Same(user.DisplayName, merged.DisplayName)
            || !Same(user.PictureUrl, merged.PictureUrl);
    }

    /// <summary>
    /// The profile to write: what the issuer sent, and the stored value wherever it sent nothing. Clearing a field
    /// takes an explicit write, never the absence of a claim - otherwise an issuer that moves its profile claims out
    /// of the access token (or a userinfo endpoint that is down) silently erases every account it touches.
    /// </summary>
    internal static ExternalUserProfile KeepStored(ToamaisutaaUser user, ExternalUserProfile profile) => profile with
    {
        UserName = Normalise(profile.UserName) ?? user.UserName,
        Email = Normalise(profile.Email) ?? user.Email,
        DisplayName = DisplayNameToWrite(user, profile),
        PictureUrl = Normalise(profile.PictureUrl) ?? user.PictureUrl,
    };

    /// <summary>
    /// The mapper falls back to the handle or the address when the token has no name. That fallback fills an empty
    /// field, but must not replace a real name already stored: a token that only carries an email would otherwise
    /// rename "Ada Lovelace" to "ada@example.com".
    /// </summary>
    private static string? DisplayNameToWrite(ToamaisutaaUser user, ExternalUserProfile profile)
    {
        var mapped = Normalise(profile.DisplayName);
        var stored = Normalise(user.DisplayName);
        if (mapped is null)
            return user.DisplayName;
        if (stored is null)
            return mapped;

        var mappedIsFallback = Same(mapped, profile.UserName) || Same(mapped, profile.Email);
        var storedIsRealName = !Same(stored, user.UserName) && !Same(stored, user.Email);
        return mappedIsFallback && storedIsRealName ? user.DisplayName : mapped;
    }

    private static bool Same(string? stored, string? mapped) =>
        string.Equals(Normalise(stored), Normalise(mapped), StringComparison.Ordinal);

    private static string? Normalise(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;
}
