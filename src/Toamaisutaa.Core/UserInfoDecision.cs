using System.Security.Claims;

namespace Toamaisutaa.Core;

internal static class UserInfoDecision
{
    /// <summary>
    /// Only when the token did not already answer the question: roles when it carries no role claim, and the profile
    /// when <paramref name="profileClaimTypes"/> is given and it carries none of those.
    /// </summary>
    internal static bool ShouldFetch(bool enabled, ClaimsPrincipal? principal, string roleClaim, IReadOnlyCollection<string>? profileClaimTypes = null)
    {
        if (!enabled || principal is null)
            return false;

        var missingRoles = !string.IsNullOrWhiteSpace(roleClaim)
            && !principal.HasClaim(claim => string.Equals(claim.Type, roleClaim, StringComparison.Ordinal));
        return missingRoles || (profileClaimTypes is { Count: > 0 } && !HasAny(principal, profileClaimTypes));
    }

    internal static bool HasAny(ClaimsPrincipal principal, IReadOnlyCollection<string> claimTypes) =>
        principal.HasClaim(claim => claimTypes.Contains(claim.Type) && !string.IsNullOrWhiteSpace(claim.Value));
}
