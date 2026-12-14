namespace Toamaisutaa.Abstractions;

/// <summary>
/// <see cref="Identifier"/> is a user name or an email address. <see cref="DeviceToken"/> is
/// optional: send one from a previously trusted device to skip the two-factor challenge.
/// </summary>
public sealed record LoginRequest(string Identifier, string Password, string? DeviceToken = null);

/// <summary>
/// <see cref="RefreshToken"/> may be left out when <c>LocalLogin:RefreshTokenCookie:Enabled</c> is on and the
/// cookie carries it.
/// </summary>
public sealed record RefreshRequest(string? RefreshToken = null);

/// <inheritdoc cref="RefreshRequest"/>
public sealed record LogoutRequest(string? RefreshToken = null);

public sealed record RegisterRequest(string UserName, string? Email, string Password);

/// <summary><see cref="CurrentPassword"/> is required when the account already has one, and must be
/// absent when it does not.</summary>
public sealed record ChangePasswordRequest(string? CurrentPassword, string NewPassword);

public sealed record ForgotPasswordRequest(string Email);

public sealed record ResetPasswordRequest(string Token, string NewPassword);

/// <summary><see cref="Password"/> is optional - omit it and Toamaisutaa generates one, handed to
/// <see cref="IAdminPasswordIssuedNotifier"/> rather than returned from the endpoint.</summary>
public sealed record CreateUserRequest(string UserName, string? Email, string? Password);

/// <summary><see cref="Password"/> is optional - omit it and Toamaisutaa generates one, handed to
/// <see cref="IAdminPasswordIssuedNotifier"/> rather than returned from the endpoint.</summary>
public sealed record SetUserPasswordRequest(string? Password);

/// <summary><see cref="CurrentPassword"/> is always required. Send the current address as
/// <see cref="NewEmail"/> to resend a verification link.</summary>
public sealed record ChangeEmailRequest(string NewEmail, string CurrentPassword);

public sealed record VerifyEmailRequest(string Token);

/// <summary>
/// Answers an email-verification challenge from <c>/auth/register</c> or <c>/auth/login</c>.
/// <see cref="Code"/> is what was mailed: six digits, for the default method.
/// </summary>
public sealed record VerifyEmailCodeRequest(string Challenge, string Code);

/// <summary>Asks for another proof for an email-verification challenge.</summary>
public sealed record ResendEmailCodeRequest(string Challenge);

/// <summary>Moves an email-verification challenge to another address, for a mistyped one.</summary>
public sealed record ChangeEmailCodeAddressRequest(string Challenge, string NewEmail);

/// <summary>The address a magic link is asked for. Answered identically whether or not it belongs to
/// anybody.</summary>
public sealed record MagicLinkRequest(string Email);

public sealed record VerifyMagicLinkRequest(string Token);

public sealed record CreateInvitationRequest(string Email);

/// <summary>The address whose open invitation to withdraw.</summary>
public sealed record RevokeInvitationRequest(string Email);

public sealed record CompleteInvitationRequest(string Token, string UserName, string Password);
