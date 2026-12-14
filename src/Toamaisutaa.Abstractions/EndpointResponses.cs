using System.Text.Json.Serialization;

namespace Toamaisutaa.Abstractions;

/// <summary>
/// The body every successful sign-in returns - <c>/auth/login</c>, <c>/auth/refresh</c>,
/// <c>/auth/register</c> and <c>/auth/2fa/verify</c>.
/// </summary>
/// <remarks>
/// Every name is pinned with <see cref="JsonPropertyNameAttribute"/> so an application's own
/// <c>JsonOptions</c> naming policy cannot reshape the RFC 6749 token response.
/// </remarks>
public sealed record TokenResponse
{
    [JsonPropertyName("access_token")]
    public required string AccessToken { get; init; }

    /// <summary>
    /// Absent when <c>LocalLogin:RefreshTokenCookie:Enabled</c> is on: the token travels in the
    /// <c>HttpOnly</c> cookie instead.
    /// </summary>
    [JsonPropertyName("refresh_token")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RefreshToken { get; init; }

    /// <summary>Seconds until <see cref="AccessToken"/> expires.</summary>
    [JsonPropertyName("expires_in")]
    public required int ExpiresIn { get; init; }

    [JsonPropertyName("token_type")]
    public string TokenType { get; init; } = "Bearer";

    /// <summary>
    /// <see langword="true"/> when a recovery code was spent to get here and few remain, and
    /// <see langword="null"/> otherwise - never <see langword="false"/>, because clients read it as
    /// truthy-or-absent.
    /// </summary>
    [JsonPropertyName("recovery_codes_running_low")]
    public bool? RecoveryCodesRunningLow { get; init; }

    /// <summary>
    /// Set when the caller asked to be remembered and the second factor was live, and on every
    /// device-trusted sign-in, which rotates the token. Store the new one and discard the old.
    /// </summary>
    [JsonPropertyName("device_token")]
    public string? DeviceToken { get; init; }

    /// <summary>
    /// Seconds until the device trust expires. Measured from when the family was established, so
    /// rotation returns a smaller number each time rather than starting again.
    /// </summary>
    [JsonPropertyName("device_expires_in")]
    public int? DeviceExpiresIn { get; init; }
}

/// <summary>
/// The second success shape of <c>/auth/login</c>: the password was right and the account carries a
/// confirmed second factor, so there are no tokens yet.
/// </summary>
/// <remarks>
/// Present <see cref="Challenge"/> with a code to <c>/auth/2fa/verify</c>.
/// </remarks>
public sealed record TwoFactorChallengeResponse
{
    /// <summary>Always <see langword="true"/>. It exists so a client can branch on one field.</summary>
    [JsonPropertyName("two_factor_required")]
    public bool TwoFactorRequired { get; init; } = true;

    [JsonPropertyName("challenge")]
    public required string Challenge { get; init; }

    /// <summary>Seconds until the challenge expires.</summary>
    [JsonPropertyName("expires_in")]
    public required int ExpiresIn { get; init; }

    /// <summary>
    /// <c>otp</c> to answer at <c>/auth/2fa/verify</c>, <c>passkey</c> to answer at
    /// <c>/auth/passkeys/second-factor</c>; an account with both may use either.
    /// </summary>
    [JsonPropertyName("second_factors")]
    public IReadOnlyList<string> SecondFactors { get; init; } = ["otp"];
}

/// <summary>
/// The third success shape of <c>/auth/login</c>, and the second of <c>/auth/register</c>: the password
/// is right but the address has never been confirmed, and
/// <see cref="ToamaisutaaLocalLoginOptions.RequireVerifiedEmailForSignIn"/> is on, so there are no
/// tokens yet.
/// </summary>
/// <remarks>
/// Present <see cref="Challenge"/> with what was sent to <c>/auth/email/verify-code</c>, or to
/// <c>/auth/email/resend-code</c> for another.
/// </remarks>
public sealed record EmailVerificationChallengeResponse
{
    /// <summary>Always <see langword="true"/>. It exists so a client can branch on one field.</summary>
    [JsonPropertyName("email_verification_required")]
    public bool EmailVerificationRequired { get; init; } = true;

    [JsonPropertyName("challenge")]
    public required string Challenge { get; init; }

    /// <summary>Seconds until the challenge expires. The code itself may expire sooner.</summary>
    [JsonPropertyName("expires_in")]
    public required int ExpiresIn { get; init; }

    /// <summary>Which screen to show: <c>code</c> for the default, a six-digit field.</summary>
    [JsonPropertyName("method")]
    public required string Method { get; init; }

    /// <summary>Where it was sent, masked: <c>a***@example.com</c>.</summary>
    [JsonPropertyName("email")]
    public required string Email { get; init; }
}

/// <summary>
/// What <c>/auth/2fa/step-up</c> returns: a challenge for a session that is already signed in.
/// </summary>
/// <remarks>
/// Not <see cref="TwoFactorChallengeResponse"/>, whose <c>two_factor_required: true</c> would be
/// false here.
/// </remarks>
public sealed record StepUpChallengeResponse
{
    [JsonPropertyName("challenge")]
    public required string Challenge { get; init; }

    /// <summary>Seconds until the challenge expires.</summary>
    [JsonPropertyName("expires_in")]
    public required int ExpiresIn { get; init; }
}

/// <summary>
/// What <c>/auth/2fa/step-up/verify</c> returns: a new access token for the same session.
/// </summary>
/// <remarks>
/// Not <see cref="TokenResponse"/>: a <c>refresh_token: null</c> would make a client that stores the
/// response blank the credential it needs to stay signed in.
/// </remarks>
public sealed record StepUpResponse
{
    [JsonPropertyName("access_token")]
    public required string AccessToken { get; init; }

    [JsonPropertyName("expires_in")]
    public required int ExpiresIn { get; init; }

    [JsonPropertyName("token_type")]
    public string TokenType { get; init; } = "Bearer";

    /// <summary>
    /// True or absent, never false - the same shape as the field on <see cref="TokenResponse"/>,
    /// because a recovery code can be spent here too.
    /// </summary>
    [JsonPropertyName("recovery_codes_running_low")]
    public bool? RecoveryCodesRunningLow { get; init; }
}

/// <summary>
/// A credential that was not accepted. RFC 6749 section 5.2 names these fields, so anything that
/// already reads OAuth error bodies reads this one.
/// </summary>
/// <remarks>
/// One body for every way a sign-in can fail, because telling them apart tells a caller which user
/// names are real.
/// </remarks>
public sealed record ErrorResponse
{
    [JsonPropertyName("error")]
    public required string Error { get; init; }

    [JsonPropertyName("error_description")]
    public required string ErrorDescription { get; init; }
}

/// <summary>
/// Input the caller can correct: the password they chose, a reset link that has expired, a user name
/// already taken.
/// </summary>
/// <remarks>
/// camelCase, unlike the OAuth-shaped token and error bodies, deliberately.
/// </remarks>
public sealed record ValidationErrorResponse
{
    [JsonPropertyName("errors")]
    public required IReadOnlyList<string> Errors { get; init; }
}

/// <summary>What <c>POST /auth/users</c> returns. Never a password - see
/// <see cref="IAdminPasswordIssuedNotifier"/>.</summary>
public sealed record AdminAccountResponse
{
    public required Guid UserId { get; init; }

    public required string UserName { get; init; }

    public string? Email { get; init; }
}

/// <summary>What <c>POST /auth/invitations</c> returns. Never the token - see
/// <see cref="IInvitationNotifier"/>.</summary>
public sealed record InvitationResponse
{
    public required Guid UserId { get; init; }

    public required string Email { get; init; }
}

/// <summary>
/// What <c>GET {EndpointPrefix}/.well-known/jwks.json</c> returns: the public halves of
/// <c>LocalLogin:SigningKeys</c>, in the RFC 7517 shape a gateway already knows how to read.
/// </summary>
/// <remarks>
/// Only mapped when there are asymmetric keys to publish; HS256 has no public half.
/// </remarks>
public sealed record JsonWebKeySetResponse
{
    [JsonPropertyName("keys")]
    public required IReadOnlyList<JsonWebKeyResponse> Keys { get; init; }
}

/// <summary>
/// One public key of <see cref="JsonWebKeySetResponse"/>, with RFC 7517 field names.
/// </summary>
/// <remarks>
/// The per-key-type members are omitted when null because a strict RFC 7517 parser may refuse a
/// member written as <c>null</c>.
/// </remarks>
public sealed record JsonWebKeyResponse
{
    [JsonPropertyName("kty")]
    public required string KeyType { get; init; }

    /// <summary>Always <c>sig</c>. These keys sign tokens and do nothing else.</summary>
    [JsonPropertyName("use")]
    public string Use { get; init; } = "sig";

    [JsonPropertyName("kid")]
    public required string KeyId { get; init; }

    /// <summary><c>RS256</c>, <c>ES256</c>, <c>ES384</c> or <c>ES512</c>.</summary>
    [JsonPropertyName("alg")]
    public required string Algorithm { get; init; }

    /// <summary>RSA modulus, base64url.</summary>
    [JsonPropertyName("n")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Modulus { get; init; }

    /// <summary>RSA public exponent, base64url.</summary>
    [JsonPropertyName("e")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Exponent { get; init; }

    /// <summary>EC curve name - <c>P-256</c>, <c>P-384</c> or <c>P-521</c>.</summary>
    [JsonPropertyName("crv")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Curve { get; init; }

    /// <summary>EC public point, x coordinate, base64url.</summary>
    [JsonPropertyName("x")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? X { get; init; }

    /// <summary>EC public point, y coordinate, base64url.</summary>
    [JsonPropertyName("y")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Y { get; init; }
}

/// <summary>One entry of <c>GET /auth/providers</c>: enough to draw a sign-in button.</summary>
public sealed record ExternalProviderResponse
{
    /// <summary>What the routes take: <c>/auth/external/{key}/start</c>.</summary>
    [JsonPropertyName("key")]
    public required string Key { get; init; }

    [JsonPropertyName("display_name")]
    public required string DisplayName { get; init; }

    [JsonPropertyName("icon_url")]
    public string? IconUrl { get; init; }
}

/// <summary>What <c>GET /auth/password</c> answers.</summary>
/// <remarks>
/// An account that arrived through an identity provider has no password until it sets one, and a client
/// needs to know which before it asks for the current password or offers a first one.
/// </remarks>
public sealed record PasswordStatusResponse
{
    [JsonPropertyName("has_password")]
    public required bool HasPassword { get; init; }
}

/// <summary>One provider linked to the caller's account.</summary>
public sealed record ExternalLoginResponse
{
    [JsonPropertyName("provider")]
    public required string Provider { get; init; }

    /// <summary>Null for a provider that is no longer configured, which can still be unlinked.</summary>
    [JsonPropertyName("display_name")]
    public string? DisplayName { get; init; }

    [JsonPropertyName("created_at")]
    public required DateTimeOffset CreatedAt { get; init; }

    [JsonPropertyName("last_sign_in_at")]
    public DateTimeOffset? LastSignInAt { get; init; }
}

/// <summary>What starting a link returns: where to send the browser.</summary>
public sealed record ExternalLinkResponse
{
    [JsonPropertyName("authorization_url")]
    public required string AuthorizationUrl { get; init; }
}
