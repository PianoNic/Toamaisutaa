using System.Diagnostics;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Toamaisutaa.Abstractions;
using Toamaisutaa.AspNetCore;
using Toamaisutaa.Core;

namespace Microsoft.AspNetCore.Builder;

public static class ToamaisutaaPasswordEndpointExtensions
{
    /// <summary>
    /// Maps the local sign-in endpoints under <c>LocalLogin:EndpointPrefix</c>.
    /// </summary>
    /// <remarks>
    /// The anonymous endpoints throttle themselves, so there is no rate-limiting middleware to add.
    /// </remarks>
    /// <param name="endpoints">The builder to map into. A <c>RouteGroupBuilder</c> is one.</param>
    /// <param name="endpointNamePrefix">
    /// Prepended to every endpoint name, so the same endpoints can be mapped into more than one
    /// group. Pass a distinct value per group - <c>"V1"</c> gives <c>V1ToamaisutaaLogin</c>.
    /// </param>
    public static IEndpointConventionBuilder MapToamaisutaaPasswordEndpoints(
        this IEndpointRouteBuilder endpoints,
        string? endpointNamePrefix = null)
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        var options = endpoints.ServiceProvider.GetRequiredService<IOptions<ToamaisutaaLocalLoginOptions>>().Value;

        var group = endpoints.MapGroup(options.EndpointPrefix).WithTags("Authentication");
        group.WithMetadata(RequestBodyLimit.For(endpoints.ServiceProvider));

        // /auth/password resolves the caller, so it can meet a token whose stamp has moved.
        group.AddEndpointFilter<StaleSecurityStampFilter>();

        group.MapPost("/login", LoginAsync)
            .AllowAnonymous()
            .AddEndpointFilter<PasswordRateLimitFilter>()
            .WithName($"{endpointNamePrefix}ToamaisutaaLogin")
            .WithSummary("Signs in with a password, or asks for a second factor.")
            // OpenAPI declares one schema per status code, so the second 200 shape is spelled out in prose.
            .WithDescription(
                "**Two success shapes, both 200.** Usually a token pair. For a user with a "
                + "confirmed second factor it is instead a challenge and no tokens:\n\n"
                + "```json\n{ \"two_factor_required\": true, \"challenge\": \"No1CXq9-...\", \"expires_in\": 300 }\n```\n\n"
                + "Branch on `two_factor_required`, which is absent from the token shape. Present "
                + "the challenge with a code to `/auth/2fa/verify` to finish signing in.\n\n"
                + "With `LocalLogin:RequireVerifiedEmailForSignIn` on, an account whose address was never confirmed "
                + "gets a third: `{ \"email_verification_required\": true, \"challenge\": \"...\", \"method\": \"code\", ... }`, "
                + "answered at `/auth/email/verify-code`.")
            .Produces<TwoFactorChallengeResponse>()
            .Produces<EmailVerificationChallengeResponse>()
            .Produces<TokenResponse>()
            .Produces<ErrorResponse>(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status429TooManyRequests);

        // Not mapped under HS256: an empty key set would be a 200 that makes a gateway silently refuse every token.
        var signingKeys = endpoints.ServiceProvider.GetRequiredService<LocalSigningKeyRing>();

        if (signingKeys.HasPublicKeys)
        {
            var jwks = signingKeys.PublicKeys();

            group.MapGet(ToamaisutaaDefaults.JwksEndpointPattern, () => Results.Ok(jwks))
                .AllowAnonymous()
                .WithName($"{endpointNamePrefix}ToamaisutaaJwks")
                .WithSummary("Publishes the public halves of the local signing keys.")
                .WithDescription(
                    "RFC 7517. Anonymous, because a gateway reads it before anyone has signed in. "
                    + "Mapped only when `LocalLogin:SigningKeys` is configured - a deployment "
                    + "signing HS256 has no public key to publish. Every configured key is here, "
                    + "not only the active one, so a token signed before a rotation still "
                    + "validates.")
                .Produces<JsonWebKeySetResponse>();
        }

        group.MapPost("/refresh", RefreshAsync)
            .AllowAnonymous()
            .WithName($"{endpointNamePrefix}ToamaisutaaRefresh")
            .WithSummary("Exchanges a refresh token for a new pair, rotating it.")
            .WithDescription(
                "Presenting a token that has already been rotated revokes the whole family, and "
                + "every trusted device with it.\n\n"
                + "With `LocalLogin:RefreshTokenCookie:Enabled` on, the body may be empty and the token is read "
                + "from the cookie, which needs the `LocalLogin:RefreshTokenCookie:CsrfHeaderName` header "
                + "(`X-Requested-With` by default): **400** without it, **403** on a request the browser marks "
                + "cross-site. A refused cookie is expired.")
            .Produces<TokenResponse>()
            .Produces<ErrorResponse>(StatusCodes.Status400BadRequest)
            .Produces<ErrorResponse>(StatusCodes.Status401Unauthorized)
            .Produces<ErrorResponse>(StatusCodes.Status403Forbidden);

        group.MapPost("/logout", LogoutAsync)
            .AllowAnonymous()
            .WithName($"{endpointNamePrefix}ToamaisutaaLogout")
            .WithSummary("Revokes the presented refresh token's family.")
            .WithDescription(
                "Always 204. Whether that token existed is not the caller's business. Trusted "
                + "devices are deliberately left alone - signing out is not a security event.\n\n"
                + "With `LocalLogin:RefreshTokenCookie:Enabled` on, the cookie is read and expired; presenting it "
                + "without the CSRF header is a **400** and signs nobody out.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ErrorResponse>(StatusCodes.Status400BadRequest);

        // Not mapped at all when self-registration is off, rather than mapped and answering 403.
        if (options.AllowSelfRegistration)
        {
            group.MapPost("/register", RegisterAsync)
                .AllowAnonymous()
                .AddEndpointFilter<PasswordRateLimitFilter>()
                .WithName($"{endpointNamePrefix}ToamaisutaaRegister")
                .WithSummary("Creates a local account and signs it in.")
                .WithDescription(
                    "Mapped only when `LocalLogin:AllowSelfRegistration` is true. With "
                    + "`LocalLogin:RequireVerifiedEmailForSignIn` on, `email` is required and the 201 carries an "
                    + "email-verification challenge instead of tokens; a code has been mailed to the address.")
                .Produces<TokenResponse>(StatusCodes.Status201Created)
                .Produces<ValidationErrorResponse>(StatusCodes.Status400BadRequest)
                .Produces<ValidationErrorResponse>(StatusCodes.Status409Conflict)
                .Produces(StatusCodes.Status429TooManyRequests);
        }

        // Explicitly authorised because an application may turn the fallback policy off, and limited
        // because it checks a password.
        group.MapPost("/password", ChangePasswordAsync)
            .RequireAuthorization()
            .AddEndpointFilter<PasswordRateLimitFilter>()
            .WithName($"{endpointNamePrefix}ToamaisutaaChangePassword")
            .WithSummary("Sets a first password or changes an existing one.")
            .WithDescription(
                "Send `currentPassword` when the account already has one and omit it when an "
                + "identity provider owns the account and it is gaining its first. A wrong "
                + "`currentPassword` counts toward the account lockout.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ValidationErrorResponse>(StatusCodes.Status400BadRequest)
            .Produces<ErrorResponse>(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status429TooManyRequests);

        group.MapGet("/password", PasswordStatusAsync)
            .RequireAuthorization()
            .WithName($"{endpointNamePrefix}ToamaisutaaPasswordStatus")
            .WithSummary("Whether the caller's account has a password.")
            .WithDescription(
                "`has_password` false means `POST /auth/password` takes no `currentPassword` and sets a first "
                + "password, which needs a sign-in within `LocalLogin:FirstPasswordProofWindow`.")
            .Produces<PasswordStatusResponse>()
            .Produces<ErrorResponse>(StatusCodes.Status401Unauthorized);

        group.MapPost("/password/forgot", ForgotPassword)
            .AllowAnonymous()
            .AddEndpointFilter<PasswordRateLimitFilter>()
            .WithName($"{endpointNamePrefix}ToamaisutaaForgotPassword")
            .WithSummary("Requests a password reset link.")
            .WithDescription(
                "Always 204 - for an unknown address and for an account an identity provider owns "
                + "alike. The log says which.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces(StatusCodes.Status429TooManyRequests);

        group.MapPost("/password/reset", ResetPasswordAsync)
            .AllowAnonymous()
            .WithName($"{endpointNamePrefix}ToamaisutaaResetPassword")
            .WithSummary("Redeems a reset token and sets a new password.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ValidationErrorResponse>(StatusCodes.Status400BadRequest);

        if (endpoints.ServiceProvider.GetService<IEmailVerificationNotifier>() is not null)
        {
            group.MapPost("/email", ChangeEmailAsync)
                .RequireAuthorization()
                .AddEndpointFilter<PasswordRateLimitFilter>()
                .WithName($"{endpointNamePrefix}ToamaisutaaChangeEmail")
                .WithSummary("Sends a verification link to an address, and changes nothing yet.")
                .WithDescription(
                    "`currentPassword` is required, including when `newEmail` is the address the account already has - "
                    + "which is how a verification link is asked for again. The account moves only when the link is "
                    + "redeemed at /auth/email/verify. A wrong `currentPassword` counts toward the account lockout.")
                .Produces(StatusCodes.Status204NoContent)
                .Produces<ValidationErrorResponse>(StatusCodes.Status400BadRequest)
                .Produces<ErrorResponse>(StatusCodes.Status401Unauthorized)

                // With a body, unlike the limiter's 429 elsewhere: the per-account cooldown says why.
                .Produces<ValidationErrorResponse>(StatusCodes.Status429TooManyRequests);

            group.MapPost("/email/verify", VerifyEmailAsync)
                .AllowAnonymous()
                .WithName($"{endpointNamePrefix}ToamaisutaaVerifyEmail")
                .WithSummary("Redeems a verification token and writes the address it names.")
                .WithDescription(
                    "Anonymous, because the link is opened from a mailbox and often on another device. The token is "
                    + "what proves anything here.")
                .Produces(StatusCodes.Status204NoContent)
                .Produces<ValidationErrorResponse>(StatusCodes.Status400BadRequest)
                .Produces<ValidationErrorResponse>(StatusCodes.Status409Conflict);
        }

        if (options.RequireVerifiedEmailForSignIn)
        {
            group.MapPost("/email/verify-code", VerifyEmailCodeAsync)
                .AllowAnonymous()
                .AddEndpointFilter<PasswordRateLimitFilter>()
                .WithName($"{endpointNamePrefix}ToamaisutaaVerifyEmailCode")
                .WithSummary("Confirms the address a sign-in was held back for, and finishes signing in.")
                .WithDescription(
                    "Answers the `email_verification_required` challenge from `/auth/register` or `/auth/login`. A token pair, "
                    + "or the two-factor challenge for an account with a second factor. **400** `invalid_code` is a wrong "
                    + "code that may be tried again; **400** `code_expired` means none is outstanding any more - expired, "
                    + "spent, or tried too often - so offer `/auth/email/resend-code`. **401** means the challenge itself is "
                    + "done: sign in again. Wrong codes count toward the account's lockout. Mapped only when "
                    + "`LocalLogin:RequireVerifiedEmailForSignIn` is on.")
                .Produces<TokenResponse>()
                .Produces<TwoFactorChallengeResponse>()
                .Produces<ErrorResponse>(StatusCodes.Status400BadRequest)
                .Produces<ErrorResponse>(StatusCodes.Status401Unauthorized)
                .Produces(StatusCodes.Status429TooManyRequests);

            group.MapPost("/email/resend-code", ResendEmailCodeAsync)
                .AllowAnonymous()
                .AddEndpointFilter<PasswordRateLimitFilter>()
                .WithName($"{endpointNamePrefix}ToamaisutaaResendEmailCode")
                .WithSummary("Sends another code for an email-verification challenge.")
                .WithDescription(
                    "Retires the code sent before. **429** inside `LocalLogin:MailRequestCooldown` of the last one, with "
                    + "`Retry-After`. **401** means the challenge is done: sign in again. Mapped only when "
                    + "`LocalLogin:RequireVerifiedEmailForSignIn` is on.")
                .Produces(StatusCodes.Status204NoContent)
                .Produces<ErrorResponse>(StatusCodes.Status401Unauthorized)
                .Produces<ValidationErrorResponse>(StatusCodes.Status429TooManyRequests)
                .Produces<ErrorResponse>(StatusCodes.Status502BadGateway);

            group.MapPost("/email/change-address", ChangeEmailCodeAddressAsync)
                .AllowAnonymous()
                .AddEndpointFilter<PasswordRateLimitFilter>()
                .WithName($"{endpointNamePrefix}ToamaisutaaChangeEmailCodeAddress")
                .WithSummary("Moves an email-verification challenge to another address, for a mistyped one.")
                .WithDescription(
                    "Send the `challenge` and `newEmail`. Answers with a new `email_verification_required` challenge, and "
                    + "the proof goes to the new address; the old challenge stops working. **400** for an address that is "
                    + "not one, **409** when another account uses it, **401** when the challenge is done: sign in again. "
                    + "Mapped only when `LocalLogin:RequireVerifiedEmailForSignIn` is on.")
                .Produces<EmailVerificationChallengeResponse>()
                .Produces<ValidationErrorResponse>(StatusCodes.Status400BadRequest)
                .Produces<ErrorResponse>(StatusCodes.Status401Unauthorized)
                .Produces<ValidationErrorResponse>(StatusCodes.Status409Conflict)
                .Produces(StatusCodes.Status429TooManyRequests);
        }

        if (endpoints.ServiceProvider.GetService<IMagicLinkNotifier>() is not null)
        {
            group.MapPost("/magic-link", RequestMagicLink)
                .AllowAnonymous()
                .AddEndpointFilter<PasswordRateLimitFilter>()
                .WithName($"{endpointNamePrefix}ToamaisutaaMagicLink")
                .WithSummary("Requests a single-use sign-in link.")
                .WithDescription(
                    "Always 204 - for an unknown address, for an account an identity provider owns, and for an "
                    + "address nobody has verified alike. The log says which. A link is only ever sent to a verified "
                    + "address, because redeeming one is a sign-in rather than a step towards one.")
                .Produces(StatusCodes.Status204NoContent)
                .Produces(StatusCodes.Status429TooManyRequests);

            group.MapPost("/magic-link/verify", VerifyMagicLinkAsync)
                .AllowAnonymous()
                .AddEndpointFilter<PasswordRateLimitFilter>()
                .WithName($"{endpointNamePrefix}ToamaisutaaVerifyMagicLink")
                .WithSummary("Redeems a sign-in link for a token pair, or asks for a second factor.")
                .WithDescription(
                    "**Two success shapes, both 200.** Usually a token pair, with `amr` carrying `email` rather than "
                    + "`pwd` - no password was typed. For a user with a confirmed second factor it is instead a "
                    + "challenge and no tokens:\n\n"
                    + "```json\n{ \"two_factor_required\": true, \"challenge\": \"No1CXq9-...\", \"expires_in\": 300 }\n```\n\n"
                    + "Present it with a code to `/auth/2fa/verify`, the same endpoint a password sign-in uses. A "
                    + "trusted device does not skip that challenge here.")
                .Produces<TwoFactorChallengeResponse>()
                .Produces<TokenResponse>()
                .Produces<ErrorResponse>(StatusCodes.Status401Unauthorized)
                .Produces(StatusCodes.Status429TooManyRequests);
        }

        // The admin endpoints act on any account by id, so they need the admin policy, not the default,
        // and are not mapped at all when no admin role is configured.
        var adminPolicy = AdminPolicyName(endpoints.ServiceProvider);

        var hasAdminPasswordNotifier = endpoints.ServiceProvider.GetService<IAdminPasswordIssuedNotifier>() is not null;
        var hasInvitationNotifier = endpoints.ServiceProvider.GetService<IInvitationNotifier>() is not null;

        if (adminPolicy is null && (hasAdminPasswordNotifier || hasInvitationNotifier))
        {
            endpoints.ServiceProvider.GetService<ILoggerFactory>()
                ?.CreateLogger(typeof(ToamaisutaaPasswordEndpointExtensions).FullName!)
                .LogWarning(
                    "A provisioning notifier is registered but Oidc:AdminRole is not set, so /auth/users, "
                    + "/auth/users/{{userId}}/password and /auth/invitations were not mapped. They act on any "
                    + "account by id, so they require an admin policy, and that policy is registered only when "
                    + "Oidc:AdminRole names a role.");
        }

        if (hasAdminPasswordNotifier && adminPolicy is not null)
        {
            group.MapPost("/users", CreateUserAsync)
                .RequireAuthorization(adminPolicy)
                .WithName($"{endpointNamePrefix}ToamaisutaaCreateUser")
                .WithSummary("Creates a local account on someone else's behalf.")
                .WithDescription(
                    "Never signs the caller in as the new account, and never returns a password - the raw value, "
                    + "typed or generated, goes to IAdminPasswordIssuedNotifier instead. Requires the admin role "
                    + "`Oidc:AdminRole` names.")
                .Produces<AdminAccountResponse>(StatusCodes.Status201Created)
                .Produces<ValidationErrorResponse>(StatusCodes.Status400BadRequest)
                .Produces(StatusCodes.Status403Forbidden)
                .Produces<ValidationErrorResponse>(StatusCodes.Status409Conflict);

            group.MapPost("/users/{userId:guid}/password", SetUserPasswordAsync)
                .RequireAuthorization(adminPolicy)
                .WithName($"{endpointNamePrefix}ToamaisutaaSetUserPassword")
                .WithSummary("Overwrites a user's password, generating one if none is given.")
                .WithDescription(
                    "Unconditional - no current password is checked, because the caller is acting on someone "
                    + "else's account - and revokes every local session the account holds. Requires the admin "
                    + "role `Oidc:AdminRole` names.\n\n"
                    + "**502** means the password was set and the sessions revoked but "
                    + "IAdminPasswordIssuedNotifier could not deliver it, so nobody has the new value. Set one "
                    + "again once delivery works.")
                .Produces(StatusCodes.Status204NoContent)
                .Produces<ValidationErrorResponse>(StatusCodes.Status400BadRequest)
                .Produces(StatusCodes.Status403Forbidden)
                .Produces<ErrorResponse>(StatusCodes.Status502BadGateway);
        }

        // No notifier needed: nothing is mailed, which is the point when the mailbox is the departing user's.
        if (adminPolicy is not null)
        {
            group.MapPost("/users/{userId:guid}/disable", DisableUserAsync)
                .RequireAuthorization(adminPolicy)
                .WithName($"{endpointNamePrefix}ToamaisutaaDisableUser")
                .WithSummary("Disables an account and ends every session it holds.")
                .WithDescription(
                    "Every way in refuses the account until it is enabled again: password, magic link, passkey, "
                    + "refresh and password reset. Its sessions, trusted devices and mailed links are revoked and "
                    + "nothing is sent to it. The password, passkeys and second factor are kept. Requires the admin "
                    + "role `Oidc:AdminRole` names.")
                .Produces(StatusCodes.Status204NoContent)
                .Produces(StatusCodes.Status403Forbidden)
                .Produces(StatusCodes.Status404NotFound);

            group.MapPost("/users/{userId:guid}/enable", EnableUserAsync)
                .RequireAuthorization(adminPolicy)
                .WithName($"{endpointNamePrefix}ToamaisutaaEnableUser")
                .WithSummary("Lets a disabled account sign in again.")
                .WithDescription("Requires the admin role `Oidc:AdminRole` names.")
                .Produces(StatusCodes.Status204NoContent)
                .Produces(StatusCodes.Status403Forbidden)
                .Produces(StatusCodes.Status404NotFound);

            group.MapPost("/users/{userId:guid}/sessions/revoke", RevokeUserSessionsAsync)
                .RequireAuthorization(adminPolicy)
                .WithName($"{endpointNamePrefix}ToamaisutaaRevokeUserSessions")
                .WithSummary("Ends every session and trusted device an account holds, and sends nothing.")
                .WithDescription(
                    "Leaves every credential as it is, so the owner can sign in again straight away. Requires the "
                    + "admin role `Oidc:AdminRole` names.")
                .Produces(StatusCodes.Status204NoContent)
                .Produces(StatusCodes.Status403Forbidden)
                .Produces(StatusCodes.Status404NotFound);
        }

        if (hasInvitationNotifier)
        {
            if (adminPolicy is not null)
            {
                group.MapPost("/invitations", CreateInvitationAsync)
                    .RequireAuthorization(adminPolicy)
                    .WithName($"{endpointNamePrefix}ToamaisutaaCreateInvitation")
                    .WithSummary("Reserves an account with nothing but an email.")
                    .WithDescription(
                        "No user name and no credential yet - the invited person chooses both at "
                        + "/auth/invitations/complete. Never returns the invitation token, which goes to "
                        + "IInvitationNotifier instead. Requires the admin role `Oidc:AdminRole` names.\n\n"
                        + "**502** means IInvitationNotifier could not deliver the token, and nothing was "
                        + "reserved - the row and the token are rolled back, so a retry is safe.")
                    .Produces<InvitationResponse>(StatusCodes.Status201Created)
                    .Produces<ValidationErrorResponse>(StatusCodes.Status400BadRequest)
                    .Produces(StatusCodes.Status403Forbidden)
                    .Produces<ErrorResponse>(StatusCodes.Status502BadGateway);

                group.MapPost("/invitations/revoke", RevokeInvitationAsync)
                    .RequireAuthorization(adminPolicy)
                    .WithName($"{endpointNamePrefix}ToamaisutaaRevokeInvitation")
                    .WithSummary("Withdraws an open invitation and removes the account it reserved.")
                    .WithDescription(
                        "404 when the address has no open invitation - including one already completed into "
                        + "an account, which this never touches. Requires the admin role `Oidc:AdminRole` names.")
                    .Produces(StatusCodes.Status204NoContent)
                    .Produces(StatusCodes.Status400BadRequest)
                    .Produces(StatusCodes.Status403Forbidden)
                    .Produces(StatusCodes.Status404NotFound);
            }

            // Mapped even without an admin role, because invitations may be created by a worker rather than over HTTP.
            group.MapPost("/invitations/complete", CompleteInvitationAsync)
                .AllowAnonymous()
                .WithName($"{endpointNamePrefix}ToamaisutaaCompleteInvitation")
                .WithSummary("Sets the user name and password on the one reserved account a token names.")
                .WithDescription(
                    "Signs in on success, the same shape /auth/register answers with. Not open "
                    + "registration - completing an invitation only ever touches the single row the "
                    + "token was issued for.")
                .Produces<TokenResponse>(StatusCodes.Status201Created)
                .Produces<ValidationErrorResponse>(StatusCodes.Status400BadRequest)
                .Produces<ValidationErrorResponse>(StatusCodes.Status409Conflict);
        }

        return group;
    }

    /// <summary>
    /// Uses the same condition that registers the policy, so a route can never require one that was never added.
    /// </summary>
    private static string? AdminPolicyName(IServiceProvider services)
    {
        var authorization = services.GetService<IOptions<ToamaisutaaAuthorizationOptions>>()?.Value;

        return string.IsNullOrWhiteSpace(authorization?.AdminRole) ? null : authorization.AdminPolicyName;
    }

    /// <summary>
    /// One body for every failure, because telling them apart tells a caller which user names are real.
    /// </summary>
    private static IResult SignInFailed() =>
        Results.Json(
            new ErrorResponse { Error = "invalid_grant", ErrorDescription = "The credentials are not valid." },
            statusCode: StatusCodes.Status401Unauthorized);

    private static async Task<IResult> LoginAsync(
        LoginRequest request,
        HttpContext context,
        IPasswordSignInService signIn,
        IOptions<ToamaisutaaLocalLoginOptions> options,
        CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrEmpty(request.Identifier) || string.IsNullOrEmpty(request.Password))
            return SignInFailed();

        var started = Stopwatch.GetTimestamp();

        var result = await signIn.SignInAsync(
            new PasswordSignInRequest
            {
                Identifier = request.Identifier,
                Password = request.Password,
                DeviceToken = request.DeviceToken,
                UserAgent = context.Request.Headers.UserAgent.ToString(),
                IpAddress = context.Connection.RemoteIpAddress?.ToString(),
            },
            cancellationToken);

        if (result.Outcome == SignInOutcome.TwoFactorRequired && result.Challenge is { } challenge)
        {
            return Results.Ok(new TwoFactorChallengeResponse
            {
                Challenge = challenge.Token,
                ExpiresIn = challenge.ExpiresIn,
                SecondFactors = challenge.SecondFactors,
            });
        }

        if (result.Outcome == SignInOutcome.EmailVerificationRequired && result.EmailVerification is { } verification)
            return EmailVerificationRequired(verification, StatusCodes.Status200OK);

        if (result.Succeeded)
            return SignInSucceeded(result);

        // Every refusal takes at least the floor, so response time cannot reveal which accounts exist.
        var remaining = options.Value.SignInRefusalFloor - Stopwatch.GetElapsedTime(started);
        if (remaining > TimeSpan.Zero)
            await Task.Delay(remaining, cancellationToken);

        return SignInFailed();
    }

    /// <summary>
    /// The one place a successful sign-in is shaped, so every endpoint returns the rotated device token;
    /// dropping it leaves the caller a dead token whose reuse revokes the family.
    /// </summary>
    internal static IResult SignInSucceeded(SignInResult result) =>
        Tokens(result.Tokens!, result.RecoveryCodesRunningLow, result.TrustedDevice, StatusCodes.Status200OK);

    internal static IResult Tokens(
        TokenPair tokens,
        bool recoveryCodesRunningLow,
        TrustedDeviceToken? trustedDevice,
        int statusCode) =>
        new TokenPairResult(tokens, recoveryCodesRunningLow, trustedDevice, statusCode);

    /// <summary>
    /// Every token pair leaves through here, so the cookie transport cannot be forgotten by one endpoint
    /// and leave a refresh token in a body a script can read.
    /// </summary>
    private sealed class TokenPairResult(
        TokenPair tokens,
        bool recoveryCodesRunningLow,
        TrustedDeviceToken? trustedDevice,
        int statusCode) : IResult
    {
        public Task ExecuteAsync(HttpContext httpContext)
        {
            var inCookie = RefreshTokenCookie.Enabled(httpContext);
            if (inCookie)
                RefreshTokenCookie.Append(httpContext, tokens.RefreshToken);

            // A response carrying a credential is never one a shared cache may keep.
            httpContext.Response.Headers.CacheControl = "no-store";

            return Results.Json(
                new TokenResponse
                {
                    AccessToken = tokens.AccessToken,
                    RefreshToken = inCookie ? null : tokens.RefreshToken,
                    ExpiresIn = tokens.ExpiresIn,
                    TokenType = tokens.TokenType,

                    // True or absent, never false: clients read it as truthy.
                    RecoveryCodesRunningLow = recoveryCodesRunningLow ? true : null,
                    DeviceToken = trustedDevice?.Token,
                    DeviceExpiresIn = trustedDevice?.ExpiresIn,
                },
                statusCode: statusCode).ExecuteAsync(httpContext);
        }
    }

    internal static IResult EmailVerificationRequired(EmailVerificationChallenge challenge, int statusCode) =>
        Results.Json(
            new EmailVerificationChallengeResponse
            {
                Challenge = challenge.Token,
                ExpiresIn = challenge.ExpiresIn,
                Method = challenge.Method,
                Email = challenge.Email,
            },
            statusCode: statusCode);

    private static async Task<IResult> VerifyEmailCodeAsync(
        VerifyEmailCodeRequest request,
        HttpContext context,
        IPasswordSignInService signIn,
        CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.Challenge))
            return SignInFailed();

        if (string.IsNullOrWhiteSpace(request.Code))
            return InvalidCode();

        var result = await signIn.VerifyEmailChallengeAsync(
            new EmailVerificationSignInRequest
            {
                ChallengeToken = request.Challenge,
                Proof = request.Code,
                UserAgent = context.Request.Headers.UserAgent.ToString(),
                IpAddress = context.Connection.RemoteIpAddress?.ToString(),
            },
            cancellationToken);

        if (result.Outcome == SignInOutcome.TwoFactorRequired && result.Challenge is { } challenge)
        {
            return Results.Ok(new TwoFactorChallengeResponse
            {
                Challenge = challenge.Token,
                ExpiresIn = challenge.ExpiresIn,
                SecondFactors = challenge.SecondFactors,
            });
        }

        // Only somebody who typed the password holds a challenge, so telling a wrong code from a spent one
        // tells nobody anything new.
        return result.Outcome switch
        {
            SignInOutcome.Succeeded => SignInSucceeded(result),
            SignInOutcome.InvalidEmailVerificationCode => InvalidCode(),
            SignInOutcome.EmailVerificationCodeExpired => Results.Json(
                new ErrorResponse
                {
                    Error = "code_expired",
                    ErrorDescription = "That code has expired or was tried too many times. Ask for a new one.",
                },
                statusCode: StatusCodes.Status400BadRequest),
            _ => SignInFailed(),
        };
    }

    private static IResult InvalidCode() =>
        Results.Json(
            new ErrorResponse { Error = "invalid_code", ErrorDescription = "That code is not right. Check it and try again." },
            statusCode: StatusCodes.Status400BadRequest);

    private static async Task<IResult> ResendEmailCodeAsync(
        ResendEmailCodeRequest request,
        HttpContext context,
        IPasswordSignInService signIn,
        CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.Challenge))
            return SignInFailed();

        var result = await signIn.ResendEmailVerificationAsync(request.Challenge, cancellationToken);

        switch (result.Outcome)
        {
            case EmailVerificationResendOutcome.Sent:
                return Results.NoContent();

            case EmailVerificationResendOutcome.CoolingDown:
                var wait = result.RetryAfter ?? TimeSpan.Zero;
                context.Response.Headers.RetryAfter = ((int)Math.Ceiling(wait.TotalSeconds)).ToString(System.Globalization.CultureInfo.InvariantCulture);

                return Results.Json(
                    new ValidationErrorResponse { Errors = [$"A code was sent a moment ago. Wait {Spoken(wait)} before asking for another."] },
                    statusCode: StatusCodes.Status429TooManyRequests);

            case EmailVerificationResendOutcome.NotificationFailed:
                return Results.Json(
                    new ErrorResponse { Error = "notification_failed", ErrorDescription = "The code could not be sent. Try again in a moment." },
                    statusCode: StatusCodes.Status502BadGateway);

            default:
                return SignInFailed();
        }
    }

    private static async Task<IResult> ChangeEmailCodeAddressAsync(
        ChangeEmailCodeAddressRequest request,
        IPasswordSignInService signIn,
        CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.Challenge))
            return SignInFailed();

        var result = await signIn.ChangeEmailVerificationAddressAsync(request.Challenge, request.NewEmail ?? string.Empty, cancellationToken);

        return result.Outcome switch
        {
            EmailVerificationAddressChangeOutcome.Changed => EmailVerificationRequired(result.Challenge!, StatusCodes.Status200OK),
            EmailVerificationAddressChangeOutcome.InvalidEmail => Results.BadRequest(new ValidationErrorResponse { Errors = ["Enter a valid email address."] }),
            EmailVerificationAddressChangeOutcome.Taken => Results.Conflict(new ValidationErrorResponse { Errors = ["Another account already uses that email address."] }),
            _ => SignInFailed(),
        };
    }

    // Nullable, so a cookie client may send no body at all.
    private static async Task<IResult> RefreshAsync(
        RefreshRequest? request,
        HttpContext context,
        IPasswordSignInService signIn,
        CancellationToken cancellationToken)
    {
        var presented = RefreshTokenCookie.Read(context, request?.RefreshToken);
        if (presented.Refusal is not null)
            return presented.Refusal;

        if (string.IsNullOrEmpty(presented.Token))
            return SignInFailed();

        var result = await signIn.RefreshAsync(presented.Token, cancellationToken);
        if (result.Succeeded)
            return SignInSucceeded(result);

        // A refused cookie is dead weight, and keeping it would send every later startup through the same refusal.
        if (presented.FromCookie)
            RefreshTokenCookie.Expire(context);

        return SignInFailed();
    }

    private static async Task<IResult> LogoutAsync(
        LogoutRequest? request,
        HttpContext context,
        IPasswordSignInService signIn,
        CancellationToken cancellationToken)
    {
        var presented = RefreshTokenCookie.Read(context, request?.RefreshToken);

        // Refused rather than a quiet 204, so a client that forgot the header learns it signed nobody out.
        if (presented.Refusal is not null)
            return presented.Refusal;

        if (!string.IsNullOrEmpty(presented.Token))
            await signIn.SignOutAsync(presented.Token, cancellationToken);

        if (RefreshTokenCookie.Enabled(context))
            RefreshTokenCookie.Expire(context);

        return Results.NoContent();
    }

    private static async Task<IResult> RegisterAsync(
        RegisterRequest request,
        IPasswordAccountService accounts,
        CancellationToken cancellationToken)
    {
        if (request is null)
            return Results.BadRequest();

        var result = await accounts.RegisterAsync(request, cancellationToken);

        if (result.Succeeded && result.EmailVerification is { } verification)
            return EmailVerificationRequired(verification, StatusCodes.Status201Created);

        if (result.Succeeded)
            return Tokens(result.Tokens!, false, null, StatusCodes.Status201Created);

        // 409 reveals the account exists, which is documented and why self-registration is off by default.
        return result.Conflict
            ? Results.Json(new ValidationErrorResponse { Errors = result.Errors }, statusCode: StatusCodes.Status409Conflict)
            : Results.BadRequest(new ValidationErrorResponse { Errors = result.Errors });
    }

    private static async Task<IResult> ChangePasswordAsync(
        ChangePasswordRequest request,
        HttpContext context,
        ICurrentUser currentUser,
        IPasswordAccountService accounts,
        CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrEmpty(request.NewPassword))
            return Results.BadRequest();

        var user = await currentUser.GetOrProvisionAsync(cancellationToken);

        var result = await accounts.SetPasswordAsync(
            user.Id,
            request.CurrentPassword,
            request.NewPassword,
            await CallerAuthentication.SignedInAtAsync(context, user.Id, cancellationToken),
            cancellationToken);

        return result.Succeeded
            ? Results.NoContent()
            : Results.BadRequest(new ValidationErrorResponse { Errors = result.Errors });
    }

    private static async Task<IResult> PasswordStatusAsync(
        ICurrentUser currentUser,
        IPasswordCredentialStore credentials,
        CancellationToken cancellationToken)
    {
        var user = await currentUser.GetOrProvisionAsync(cancellationToken);

        return Results.Ok(new PasswordStatusResponse
        {
            HasPassword = await credentials.FindByUserIdAsync(user.Id, cancellationToken) is not null,
        });
    }

    private static IResult ForgotPassword(
        ForgotPasswordRequest request,
        MailRequestQueue queue,
        MailRequestCooldown cooldown)
    {
        // Queued rather than awaited, so response time cannot reveal whether the address has an account.
        if (request is not null && !string.IsNullOrEmpty(request.Email) && cooldown.TryEnter("reset", request.Email))
        {
            var email = request.Email;

            // Dropped, so nothing was sent, and the cooldown must not also turn away the retry.
            if (!queue.Enqueue((services, cancellationToken) =>
                    services.GetRequiredService<IPasswordAccountService>().RequestPasswordResetAsync(email, cancellationToken)))
            {
                cooldown.Release("reset", email);
            }
        }

        return Results.NoContent();
    }

    private static async Task<IResult> ResetPasswordAsync(
        ResetPasswordRequest request,
        IPasswordAccountService accounts,
        CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrEmpty(request.Token) || string.IsNullOrEmpty(request.NewPassword))
            return Results.BadRequest();

        var result = await accounts.ResetPasswordAsync(request.Token, request.NewPassword, cancellationToken);

        return result.Succeeded
            ? Results.NoContent()
            : Results.BadRequest(new ValidationErrorResponse { Errors = result.Errors });
    }

    private static string Spoken(TimeSpan period) => period.TotalSeconds < 60
        ? $"{Math.Ceiling(period.TotalSeconds)} seconds"
        : Math.Ceiling(period.TotalMinutes) is 1 ? "a minute" : $"{Math.Ceiling(period.TotalMinutes)} minutes";

    private static async Task<IResult> ChangeEmailAsync(
        ChangeEmailRequest request,
        ICurrentUser currentUser,
        IPasswordAccountService accounts,
        MailRequestCooldown cooldown,
        CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrEmpty(request.NewEmail) || string.IsNullOrEmpty(request.CurrentPassword))
            return Results.BadRequest();

        var user = await currentUser.GetOrProvisionAsync(cancellationToken);
        var account = user.Id.ToString();

        // Per account, because the recipient is whatever the caller types; answered openly since it is their own account.
        if (!cooldown.TryEnter("email-change", account))
        {
            return Results.Json(
                new ValidationErrorResponse { Errors = [$"A verification link was sent a moment ago. Wait {Spoken(cooldown.Period)} before asking for another."] },
                statusCode: StatusCodes.Status429TooManyRequests);
        }

        AccountResult result;

        try
        {
            result = await accounts.RequestEmailChangeAsync(user.Id, request.NewEmail, request.CurrentPassword, cancellationToken);
        }
        catch
        {
            // A mail server that timed out sent nothing, and the retry must not be told it did.
            cooldown.Release("email-change", account);
            throw;
        }

        if (result.Succeeded)
            return Results.NoContent();

        cooldown.Release("email-change", account);

        // No 409: an address another account holds answers as a sent link does, so it reveals nothing.
        return Results.BadRequest(new ValidationErrorResponse { Errors = result.Errors });
    }

    private static async Task<IResult> VerifyEmailAsync(
        VerifyEmailRequest request,
        IPasswordAccountService accounts,
        CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrEmpty(request.Token))
            return Results.BadRequest();

        var result = await accounts.VerifyEmailAsync(request.Token, cancellationToken);

        if (result.Succeeded)
            return Results.NoContent();

        return result.Conflict
            ? Results.Json(new ValidationErrorResponse { Errors = result.Errors }, statusCode: StatusCodes.Status409Conflict)
            : Results.BadRequest(new ValidationErrorResponse { Errors = result.Errors });
    }

    private static IResult RequestMagicLink(
        MagicLinkRequest request,
        MailRequestQueue queue,
        MailRequestCooldown cooldown)
    {
        // Queued so response time cannot reveal whether the address has an account.
        if (request is not null && !string.IsNullOrEmpty(request.Email) && cooldown.TryEnter("magic-link", request.Email))
        {
            var email = request.Email;

            if (!queue.Enqueue((services, cancellationToken) =>
                    services.GetRequiredService<IPasswordAccountService>().RequestMagicLinkAsync(email, cancellationToken)))
            {
                cooldown.Release("magic-link", email);
            }
        }

        return Results.NoContent();
    }

    private static async Task<IResult> VerifyMagicLinkAsync(
        VerifyMagicLinkRequest request,
        HttpContext context,
        IPasswordSignInService signIn,
        CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrEmpty(request.Token))
            return SignInFailed();

        var result = await signIn.VerifyMagicLinkAsync(
            new MagicLinkSignInRequest
            {
                Token = request.Token,
                UserAgent = context.Request.Headers.UserAgent.ToString(),
                IpAddress = context.Connection.RemoteIpAddress?.ToString(),
            },
            cancellationToken);

        if (result.Outcome == SignInOutcome.TwoFactorRequired && result.Challenge is { } challenge)
        {
            return Results.Ok(new TwoFactorChallengeResponse
            {
                Challenge = challenge.Token,
                ExpiresIn = challenge.ExpiresIn,
                SecondFactors = challenge.SecondFactors,
            });
        }

        return result.Succeeded ? SignInSucceeded(result) : SignInFailed();
    }

    private static async Task<IResult> CreateUserAsync(
        CreateUserRequest request,
        IPasswordAccountService accounts,
        CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrEmpty(request.UserName))
            return Results.BadRequest();

        var result = await accounts.AdminCreateAccountAsync(request.UserName, request.Email, request.Password, cancellationToken);

        if (!result.Succeeded)
        {
            return result.Conflict
                ? Results.Json(new ValidationErrorResponse { Errors = result.Errors }, statusCode: StatusCodes.Status409Conflict)
                : Results.BadRequest(new ValidationErrorResponse { Errors = result.Errors });
        }

        return Results.Json(
            new AdminAccountResponse { UserId = result.UserId!.Value, UserName = request.UserName, Email = request.Email },
            statusCode: StatusCodes.Status201Created);
    }

    private static async Task<IResult> SetUserPasswordAsync(
        Guid userId,
        SetUserPasswordRequest? request,
        IPasswordAccountService accounts,
        CancellationToken cancellationToken)
    {
        var result = await accounts.AdminSetPasswordAsync(userId, request?.Password, cancellationToken);

        // Not a 204: the password was set but reached nobody, so success would leave an account nobody can open.
        if (result.NotificationFailed)
        {
            return Results.Json(
                new ErrorResponse
                {
                    Error = "notification_failed",
                    ErrorDescription =
                        "The password was set and every session revoked, but IAdminPasswordIssuedNotifier could "
                        + "not deliver it. Nobody has the new password. Set one again once delivery works.",
                },
                statusCode: StatusCodes.Status502BadGateway);
        }

        return result.Succeeded
            ? Results.NoContent()
            : Results.BadRequest(new ValidationErrorResponse { Errors = result.Errors });
    }

    private static async Task<IResult> DisableUserAsync(Guid userId, IPasswordAccountService accounts, CancellationToken cancellationToken) =>
        await accounts.AdminDisableAccountAsync(userId, cancellationToken) ? Results.NoContent() : Results.NotFound();

    private static async Task<IResult> EnableUserAsync(Guid userId, IPasswordAccountService accounts, CancellationToken cancellationToken) =>
        await accounts.AdminEnableAccountAsync(userId, cancellationToken) ? Results.NoContent() : Results.NotFound();

    private static async Task<IResult> RevokeUserSessionsAsync(Guid userId, IPasswordAccountService accounts, CancellationToken cancellationToken) =>
        await accounts.AdminRevokeSessionsAsync(userId, cancellationToken) ? Results.NoContent() : Results.NotFound();

    private static async Task<IResult> RevokeInvitationAsync(
        RevokeInvitationRequest request,
        IPasswordAccountService accounts,
        CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrEmpty(request.Email))
            return Results.BadRequest();

        return await accounts.RevokeInvitationAsync(request.Email, cancellationToken)
            ? Results.NoContent()
            : Results.NotFound();
    }

    private static async Task<IResult> CreateInvitationAsync(
        CreateInvitationRequest request,
        IPasswordAccountService accounts,
        CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrEmpty(request.Email))
            return Results.BadRequest();

        var result = await accounts.CreateInvitationAsync(request.Email, cancellationToken);

        // Not a 400: nothing the caller can correct, and the same request works once the notifier does.
        if (result.NotificationFailed)
        {
            return Results.Json(
                new ErrorResponse
                {
                    Error = "notification_failed",
                    ErrorDescription =
                        "IInvitationNotifier could not deliver the invitation, so no account was reserved. "
                        + "Try again once delivery works.",
                },
                statusCode: StatusCodes.Status502BadGateway);
        }

        if (!result.Succeeded)
            return Results.BadRequest(new ValidationErrorResponse { Errors = result.Errors });

        return Results.Json(
            new InvitationResponse { UserId = result.UserId!.Value, Email = request.Email },
            statusCode: StatusCodes.Status201Created);
    }

    private static async Task<IResult> CompleteInvitationAsync(
        CompleteInvitationRequest request,
        IPasswordAccountService accounts,
        CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrEmpty(request.Token) || string.IsNullOrEmpty(request.UserName) || string.IsNullOrEmpty(request.Password))
            return Results.BadRequest();

        var result = await accounts.CompleteInvitationAsync(request.Token, request.UserName, request.Password, cancellationToken);

        if (!result.Succeeded)
        {
            return result.Conflict
                ? Results.Json(new ValidationErrorResponse { Errors = result.Errors }, statusCode: StatusCodes.Status409Conflict)
                : Results.BadRequest(new ValidationErrorResponse { Errors = result.Errors });
        }

        return Tokens(result.Tokens!, false, null, StatusCodes.Status201Created);
    }
}
