using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Toamaisutaa.Abstractions;

namespace Toamaisutaa.Core;

internal sealed class PasswordSignInService(
    IPasswordCredentialStore credentials,
    IUserStore users,
    IRefreshTokenStore refreshTokens,
    IMagicLinkTokenStore magicLinkTokens,
    IPasswordHasher hasher,
    IAccessTokenIssuer accessTokens,
    IUserRoleProvider roles,
    LocalSessionIssuer sessions,
    DummyPasswordHash dummy,
    TwoFactorGate twoFactor,
    TrustedDeviceGate trustedDevices,
    EmailVerificationGate emailVerification,
    SignInThrottle throttle,
    ToamaisutaaMetrics metrics,
    AuthenticationEventPublisher events,
    IOptions<ToamaisutaaLocalLoginOptions> options,
    TimeProvider timeProvider,
    ILogger<PasswordSignInService> logger) : IPasswordSignInService
{
    public async Task<SignInResult> SignInAsync(PasswordSignInRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var password = request.Password;

        var now = timeProvider.GetUtcNow();

        // Before the lookup, so the answer is the same whether the account exists. No password this
        // long can have been set, and hashing it in full is the cost an attacker is after.
        if (password.Length > options.Value.MaximumPasswordLength)
        {
            VerifyDummy(password[..options.Value.MaximumPasswordLength]);
            logger.LogInformation("Sign-in refused: the password is longer than LocalLogin:MaximumPasswordLength, so it was not checked.");

            await events.PublishAsync(new SignInFailed { OccurredAt = now, Reason = SignInOutcome.InvalidPassword }, cancellationToken);
            return Refused(SignInOutcome.InvalidPassword);
        }

        var credential = await credentials.FindByIdentifierAsync(Normalizer.Normalize(request.Identifier), cancellationToken);

        if (credential is null)
        {
            // Timing equaliser: pay what a real account would, so the clock does not reveal existence.
            VerifyDummy(password);
            logger.LogInformation("Sign-in refused: no local credential matches the identifier presented.");

            // The tried identifier is deliberately not recorded: users sometimes type their password
            // into the user name box.
            await events.PublishAsync(new SignInFailed { OccurredAt = now, Reason = SignInOutcome.UnknownUser }, cancellationToken);

            return Refused(SignInOutcome.UnknownUser);
        }

        // Read before the password is checked, or a reset landing while the hash runs hands its fresh
        // stamp to a sign-in with the old password.
        var user = await users.FindByIdAsync(credential.UserId, cancellationToken)
            ?? throw new InvalidOperationException($"Credential for user {credential.UserId} has no user row.");

        // Ahead of the reservation, so a disabled account collects no failures; the caller hears the
        // same refusal as a wrong password either way.
        if (user.DisabledAt is not null)
        {
            VerifyDummy(password);
            return await RefuseDisabledAsync(user.Id, "Sign-in", now, cancellationToken);
        }

        // Only someone holding the password or a session can set this lock, with wrong codes or
        // current passwords. Wrong passwords here lock their own source instead, below.
        if (LockoutPolicy.IsLockedOut(credential, now))
        {
            VerifyDummy(password);
            return await RefuseLockedOutAsync(user.Id, credential.LockedOutUntil, "the account", now, cancellationToken);
        }

        // A remembered device is counted on its own and spared the ceiling, so its owner still gets in
        // while strangers have locked out a shared address, or the account as a whole.
        var device = await trustedDevices.PeekFamilyAsync(user, request.DeviceToken, now, cancellationToken);
        var source = device is { } family ? SignInThrottle.ForDevice(family) : SignInThrottle.ForAddress(request.IpAddress);

        // Counted before the hash is checked, so parallel guesses cannot each find the source open.
        var fromSource = await throttle.ReserveAsync(user.Id, source, options.Value.MaxFailedAttempts, now, cancellationToken);

        var acrossSources = fromSource.Allowed && device is null
            ? await throttle.ReserveAsync(user.Id, ToamaisutaaSignInThrottle.AccountWideSource, options.Value.MaxFailedAttemptsPerAccount, now, cancellationToken)
            : ThrottleReservation.NotCounted;

        if (!fromSource.Allowed || !acrossSources.Allowed)
        {
            // A source refused only by the ceiling did not guess this time.
            await throttle.RefundAsync(user.Id, fromSource, now, cancellationToken);

            VerifyDummy(password);

            return await RefuseLockedOutAsync(
                user.Id,
                (fromSource.Allowed ? acrossSources : fromSource).After.LockedOutUntil,
                fromSource.Allowed ? "every source" : device is null ? "this address" : "this trusted device",
                now,
                cancellationToken);
        }

        var startedVerifying = Stopwatch.GetTimestamp();
        var verification = hasher.Verify(password, credential.PasswordHash);
        metrics.PasswordVerified(startedVerifying, verification);

        if (verification == PasswordVerificationResult.Failed)
        {
            // Already counted by the reservations; only the attempt that set a lock reports it.
            await ReportThrottleLockAsync(user.Id, fromSource, sourceOnly: true, now, cancellationToken);
            await ReportThrottleLockAsync(user.Id, acrossSources, sourceOnly: false, now, cancellationToken);

            logger.LogWarning(
                "Sign-in refused for user {UserId}: wrong password. {SourceFailures} failed attempt(s) from this source "
                + "and {AccountFailures} from every source in the current window.",
                user.Id,
                fromSource.After.FailedAttemptCount,
                acrossSources.After.FailedAttemptCount);

            await events.PublishAsync(
                new SignInFailed { OccurredAt = now, UserId = user.Id, Reason = SignInOutcome.InvalidPassword },
                cancellationToken);

            return Refused(SignInOutcome.InvalidPassword);
        }

        // The source's own typos go with a right password. The ceiling only gives this attempt back,
        // or guesses spread across addresses would be wiped out by the owner signing in between them.
        if (!await throttle.TryRefundRightAsync(user.Id, acrossSources, now, cancellationToken)
            || !await throttle.TryClearAsync(user.Id, fromSource, now, cancellationToken))
        {
            return await LockedWhileVerifyingAsync(user.Id, now, cancellationToken);
        }

        // Held here rather than set on the tracked credential, where any later SaveChanges would
        // flush it unguarded over whatever had moved since.
        var rehash = verification == PasswordVerificationResult.SucceededRehashNeeded
            ? new Rehash(credential.PasswordHash, hasher.Hash(password))
            : (Rehash?)null;

        if (rehash is not null)
            logger.LogInformation("Rehashed the stored password for user {UserId} with current parameters.", credential.UserId);

        // After the password, so verification state is never told to somebody without it, and before
        // the second factor, which the challenge goes on to once the address is proven.
        if (emailVerification.Required && credential.EmailConfirmedAt is null)
            return await HoldForEmailVerificationAsync(user, credential, rehash, now, cancellationToken);

        // The device token is consulted only after lockout and the password, or holding one would
        // skip lockout and reveal device trust to somebody without the password.
        if (await twoFactor.RequiresChallengeAsync(user.Id, cancellationToken))
        {
            var trust = await trustedDevices.TryRedeemAsync(user, request.DeviceToken, now, cancellationToken);

            if (!string.IsNullOrWhiteSpace(request.DeviceToken))
                metrics.TwoFactorVerified(TwoFactorSource.Device, trust.Trusted);

            if (!trust.Trusted)
            {
                // The credential's count is left alone: it holds wrong codes, and clearing it would let
                // a password holder guess codes indefinitely by signing in again every few attempts.
                if (rehash is { } pending)
                {
                    await credentials.UpdateAsync(
                        credential,
                        current =>
                        {
                            pending.ApplyTo(current);
                            current.UpdatedAt = now;
                        },
                        cancellationToken);
                }

                var challenge = await twoFactor.IssueChallengeAsync(
                    user.Id,
                    now,
                    cancellationToken,
                    authenticationMethods: "pwd",
                    securityStamp: user.SecurityStamp);

                logger.LogInformation("Password accepted for user {UserId}; a second factor is required.", user.Id);

                metrics.SignInCompleted(SignInOutcome.TwoFactorRequired, methods: null);

                return new SignInResult { Outcome = SignInOutcome.TwoFactorRequired, Challenge = challenge };
            }

            if (!await credentials.TryRegisterSuccessAsync(credential, now, cancellationToken, rehash))
                return await LockedWhileVerifyingAsync(user.Id, now, cancellationToken);

            logger.LogInformation("Sign-in succeeded for user {UserId} with a cached second factor.", user.Id);

            // No otp: nothing one-time was presented now; toa_2fa_at says when it was.
            string[] cached = ["pwd", ToamaisutaaDefaults.MultiFactorMethod];

            var cachedResult = await IssueAsync(
                user,
                familyId: null,
                familyStartedAt: null,
                methods: cached,
                recoveryCodesRunningLow: false,
                twoFactorSource: TwoFactorSource.Device,
                secondFactorAt: trust.SecondFactorAt,
                trustedDevice: trust.RotatedToken,
                newSignIn: true,
                client: ClientMetadata.Describe(request.UserAgent, request.IpAddress, options.Value.IpAddressStorage),
                now,
                cancellationToken);

            metrics.SignInCompleted(cachedResult.Outcome, cached);
            return cachedResult;
        }

        if (!await credentials.TryRegisterSuccessAsync(credential, now, cancellationToken, rehash))
            return await LockedWhileVerifyingAsync(user.Id, now, cancellationToken);

        logger.LogInformation("Sign-in succeeded for user {UserId}.", user.Id);

        string[] passwordOnly = ["pwd"];

        var result = await IssueAsync(
            user,
            familyId: null,
            familyStartedAt: null,
            methods: passwordOnly,
            recoveryCodesRunningLow: false,
            twoFactorSource: null,
            secondFactorAt: null,
            trustedDevice: null,
            newSignIn: true,
            client: ClientMetadata.Describe(request.UserAgent, request.IpAddress, options.Value.IpAddressStorage),
            now,
            cancellationToken);

        metrics.SignInCompleted(result.Outcome, passwordOnly);
        return result;
    }

    public async Task<SignInResult> VerifyTwoFactorAsync(TwoFactorSignInRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var now = timeProvider.GetUtcNow();

        // Null for an account with no password, whose count lives on the enrolment.
        ToamaisutaaPasswordCredential? credential = null;
        AttemptReservation? reservation = null;
        EnrolmentReservation? enrolmentReservation = null;

        var redemption = await twoFactor.RedeemChallengeAsync(
            request.ChallengeToken,
            request.Code,
            now,
            cancellationToken,
            refuseAttempt: async userId =>
            {
                credential = await credentials.FindByUserIdAsync(userId, cancellationToken);

                // Reserved before the code is checked, or one challenge takes unlimited guesses.
                if (credential is not null)
                {
                    reservation = await credentials.ReserveAttemptAsync(credential, options.Value, now, cancellationToken);
                    credential = reservation.Value.Credential;
                    return !reservation.Value.Allowed;
                }

                enrolmentReservation = await twoFactor.ReserveEnrolmentAttemptAsync(userId, options.Value, now, cancellationToken);
                return !enrolmentReservation.Value.Allowed;
            });

        if (redemption.Outcome != SignInOutcome.Succeeded)
        {
            if (redemption.Outcome == SignInOutcome.InvalidTwoFactorCode && reservation is { } reserved)
                await ReportWrongCodeAsync(reserved, "Sign-in", now, cancellationToken);
            else if (redemption.Outcome == SignInOutcome.InvalidTwoFactorCode && enrolmentReservation?.LockedUntil is { } until)
                await ReportLockedOutAsync(redemption.UserId!.Value, until, enrolmentReservation.Value.After.Strikes, now, cancellationToken);
            else
                await GiveBackLostRaceAsync(redemption.Outcome, redemption.UserId, reservation, enrolmentReservation, now, cancellationToken);

            await events.PublishAsync(
                new TwoFactorFailed { OccurredAt = now, UserId = redemption.UserId, Reason = redemption.Outcome },
                cancellationToken);

            return Refused(redemption.Outcome);
        }

        // The count comes off only when a sign-in has finished, never after a first factor that
        // still owes a second.
        if (credential is not null)
            await credentials.RegisterSuccessAsync(credential, now, cancellationToken);
        else
            await twoFactor.RegisterEnrolmentSuccessAsync(redemption.UserId!.Value, cancellationToken);

        var user = await users.FindByIdAsync(redemption.UserId!.Value, cancellationToken)
            ?? throw new InvalidOperationException($"Challenge points at user {redemption.UserId}, which does not exist.");

        if (user.DisabledAt is not null)
            return await RefuseDisabledAsync(user.Id, "Two-factor sign-in", now, cancellationToken);

        // A reset can land after the challenge was checked. Read fresh: the user above may be the copy
        // this request read before the code was verified, which still carries the old stamp.
        if (redemption.SecurityStamp is not null
            && !string.Equals(await users.ReadSecurityStampAsync(user.Id, cancellationToken), redemption.SecurityStamp, StringComparison.Ordinal))
        {
            logger.LogWarning(
                "Two-factor sign-in for user {UserId} refused: the account's credentials changed while it was being verified.",
                user.Id);

            await events.PublishAsync(
                new TwoFactorFailed { OccurredAt = now, UserId = user.Id, Reason = SignInOutcome.InvalidChallenge },
                cancellationToken);

            return Refused(SignInOutcome.InvalidChallenge);
        }

        // A recovery code means the authenticator is gone, so devices are revoked explicitly; bumping
        // the stamp would revoke the session being established.
        if (redemption.UsedRecoveryCode)
        {
            await events.PublishAsync(
                new RecoveryCodeUsed { OccurredAt = now, UserId = user.Id, RunningLow = redemption.RecoveryCodesRunningLow },
                cancellationToken);

            await trustedDevices.RevokeAllAsync(user.Id, "recovery-code-redeemed", now, cancellationToken);
        }

        // Only after a live second factor, or a device family could renew itself forever.
        var issued = redemption.UsedRecoveryCode
            ? null
            : await trustedDevices.IssueAsync(user, request, now, cancellationToken);

        logger.LogInformation("Sign-in completed for user {UserId} with a second factor.", user.Id);

        // The first factor comes off the challenge, since a magic-link challenge proved no password.
        var methods = SecondFactorMethods(redemption.AuthenticationMethods, redemption.UsedRecoveryCode);

        var result = await IssueAsync(
            user,
            familyId: null,
            familyStartedAt: null,
            methods,
            redemption.RecoveryCodesRunningLow,
            twoFactorSource: redemption.UsedRecoveryCode ? TwoFactorSource.Recovery : TwoFactorSource.Otp,
            secondFactorAt: now,
            trustedDevice: issued,
            newSignIn: true,
            client: ClientMetadata.Describe(request.UserAgent, request.IpAddress, options.Value.IpAddressStorage),
            now,
            cancellationToken);

        metrics.SignInCompleted(result.Outcome, methods);
        return result;
    }

    public async Task<SignInResult> VerifyMagicLinkAsync(MagicLinkSignInRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var now = timeProvider.GetUtcNow();
        var stored = await magicLinkTokens.FindByHashAsync(SecureTokens.HashToken(request.Token), cancellationToken);

        // Unknown, spent and expired are deliberately one answer to whoever holds the link.
        if (stored is null || stored.ConsumedAt is not null || stored.ExpiresAt <= now)
        {
            logger.LogWarning("Magic-link sign-in refused: the token is unknown, already used or expired.");

            await events.PublishAsync(
                new SignInFailed { OccurredAt = now, UserId = stored?.UserId, Reason = SignInOutcome.InvalidMagicLink },
                cancellationToken);

            return Refused(SignInOutcome.InvalidMagicLink);
        }

        var user = await users.FindByIdAsync(stored.UserId, cancellationToken)
            ?? throw new InvalidOperationException($"Magic-link token {stored.Id} points at user {stored.UserId}, which does not exist.");

        if (user.DisabledAt is not null)
            return await RefuseDisabledAsync(user.Id, "Magic-link sign-in", now, cancellationToken);

        // Spent before the challenge, so no live credential stays in a mailbox, and only by whoever
        // wins the conditional write, since the check above is a separate step.
        if (!await magicLinkTokens.MarkConsumedAsync(stored.Id, now, cancellationToken))
        {
            logger.LogWarning("Magic-link sign-in refused for user {UserId}: the link was spent by another request.", stored.UserId);

            await events.PublishAsync(
                new SignInFailed { OccurredAt = now, UserId = stored.UserId, Reason = SignInOutcome.InvalidMagicLink },
                cancellationToken);

            return Refused(SignInOutcome.InvalidMagicLink);
        }

        await magicLinkTokens.InvalidateAllForUserAsync(stored.UserId, now, cancellationToken);

        // No device token here: a mailbox plus a cached factor is not two factors.
        if (await twoFactor.RequiresChallengeAsync(user.Id, cancellationToken))
        {
            var challenge = await twoFactor.IssueChallengeAsync(
                user.Id,
                now,
                cancellationToken,
                authenticationMethods: ToamaisutaaDefaults.MagicLinkMethod,
                securityStamp: user.SecurityStamp);

            logger.LogInformation("Magic link accepted for user {UserId}; a second factor is required.", user.Id);

            metrics.SignInCompleted(SignInOutcome.TwoFactorRequired, methods: null);

            return new SignInResult { Outcome = SignInOutcome.TwoFactorRequired, Challenge = challenge };
        }

        logger.LogInformation("Sign-in succeeded for user {UserId} with a magic link.", user.Id);

        string[] methods = [ToamaisutaaDefaults.MagicLinkMethod];

        var result = await IssueAsync(
            user,
            familyId: null,
            familyStartedAt: null,
            methods,
            recoveryCodesRunningLow: false,
            twoFactorSource: null,
            secondFactorAt: null,
            trustedDevice: null,
            newSignIn: true,
            client: ClientMetadata.Describe(request.UserAgent, request.IpAddress, options.Value.IpAddressStorage),
            now,
            cancellationToken);

        metrics.SignInCompleted(result.Outcome, methods);
        return result;
    }

    private async Task<SignInResult> HoldForEmailVerificationAsync(
        ToamaisutaaUser user,
        ToamaisutaaPasswordCredential credential,
        Rehash? rehash,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        // The count is left alone, as before a second factor: it holds wrong codes, and clearing it
        // would let a password holder guess codes indefinitely by signing in again.
        if (rehash is { } pending)
        {
            credential = await credentials.UpdateAsync(
                credential,
                current =>
                {
                    pending.ApplyTo(current);
                    current.UpdatedAt = now;
                },
                cancellationToken);
        }

        if (credential.Email is null)
        {
            logger.LogWarning(
                "Sign-in refused for user {UserId}: LocalLogin:RequireVerifiedEmailForSignIn is on and the credential has no "
                + "email address, so there is nothing to confirm. Add one at /auth/email from another session, or sign in another way.",
                user.Id);

            await events.PublishAsync(new SignInFailed { OccurredAt = now, UserId = user.Id, Reason = SignInOutcome.EmailNotVerified }, cancellationToken);
            return Refused(SignInOutcome.EmailNotVerified);
        }

        var challenge = await emailVerification.IssueChallengeAsync(user, credential, now, cancellationToken);

        logger.LogInformation("Password accepted for user {UserId}; the email address has to be confirmed first.", user.Id);
        metrics.SignInCompleted(SignInOutcome.EmailVerificationRequired, methods: null);

        return new SignInResult { Outcome = SignInOutcome.EmailVerificationRequired, EmailVerification = challenge };
    }

    public async Task<SignInResult> VerifyEmailChallengeAsync(EmailVerificationSignInRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var now = timeProvider.GetUtcNow();
        var guard = await GuardEmailChallengeAsync(request.ChallengeToken, now, cancellationToken);

        if (guard.Outcome != SignInOutcome.Succeeded)
            return await RefuseEmailVerificationAsync(guard.UserId, guard.Outcome, now, cancellationToken);

        var stored = guard.Challenge!;
        var user = guard.User!;
        var credential = guard.Credential!;

        if (LockoutPolicy.IsLockedOut(credential, now))
            return await RefuseLockedOutAsync(user.Id, credential.LockedOutUntil, "the account", now, cancellationToken);

        // Reserved before the proof is checked, so one challenge cannot take unlimited guesses.
        var reservation = await credentials.ReserveAttemptAsync(credential, options.Value, now, cancellationToken);
        credential = reservation.Credential;

        if (!reservation.Allowed)
            return await RefuseLockedOutAsync(user.Id, credential.LockedOutUntil, "the account", now, cancellationToken);

        var proof = await emailVerification.Method.VerifyAsync(
            new EmailVerificationProofRequest { User = user, Email = credential.Email!, Proof = request.Proof },
            cancellationToken);

        if (proof != EmailVerificationProofOutcome.Verified)
        {
            // Nothing was compared when nothing was outstanding, so that is no guess.
            if (proof == EmailVerificationProofOutcome.Expired)
                await credentials.TryRefundAsync(reservation, now, cancellationToken);
            else
                await ReportWrongCodeAsync(reservation, "Email verification", now, cancellationToken);

            var outcome = proof == EmailVerificationProofOutcome.Invalid
                ? SignInOutcome.InvalidEmailVerificationCode
                : SignInOutcome.EmailVerificationCodeExpired;

            return await RefuseEmailVerificationAsync(user.Id, outcome, now, cancellationToken);
        }

        // Spent only once the proof is right, so a mistyped code does not send the person back to the password.
        if (!await emailVerification.ConsumeAsync(stored.Id, now, cancellationToken))
        {
            await credentials.TryRefundAsync(reservation, now, cancellationToken);
            return await RefuseEmailVerificationAsync(user.Id, SignInOutcome.ChallengeAlreadyUsed, now, cancellationToken);
        }

        // A reset can land while the proof was checked; read fresh, as the two-factor path does.
        if (stored.SecurityStamp is not null
            && !string.Equals(await users.ReadSecurityStampAsync(user.Id, cancellationToken), stored.SecurityStamp, StringComparison.Ordinal))
        {
            return await RefuseEmailVerificationAsync(user.Id, SignInOutcome.InvalidChallenge, now, cancellationToken);
        }

        var confirmed = false;

        // Conditional on the address the challenge names, which another account proving it would have cleared.
        credential = await credentials.UpdateAsync(
            credential,
            current =>
            {
                confirmed = string.Equals(current.NormalizedEmail, stored.NormalizedEmail, StringComparison.Ordinal);

                if (!confirmed)
                    return;

                current.EmailConfirmedAt ??= now;
                current.UpdatedAt = now;
            },
            cancellationToken);

        if (!confirmed)
            return await RefuseEmailVerificationAsync(user.Id, SignInOutcome.InvalidChallenge, now, cancellationToken);

        // The writes a redeemed link makes. Sessions and the stamp stay: proving an address is not a credential change.
        await credentials.ReleaseUnverifiedHoldAsync(stored.NormalizedEmail, user.Id, now, events, logger, cancellationToken);
        await users.SetEmailAsync(user.Id, credential.Email!, cancellationToken);

        await events.PublishAsync(
            new EmailChanged { OccurredAt = now, UserId = user.Id, PreviousEmail = credential.Email, Email = credential.Email! },
            cancellationToken);

        logger.LogInformation("Email verified for user {UserId} with {Method}.", user.Id, emailVerification.Method.Name);

        if (await twoFactor.RequiresChallengeAsync(user.Id, cancellationToken))
        {
            // Only this attempt back: the count holds wrong second-factor codes as well.
            await credentials.RefundAsync(reservation with { Credential = credential }, now, cancellationToken);

            var challenge = await twoFactor.IssueChallengeAsync(
                user.Id,
                now,
                cancellationToken,
                authenticationMethods: "pwd",
                securityStamp: stored.SecurityStamp ?? user.SecurityStamp);

            logger.LogInformation("Email confirmed for user {UserId}; a second factor is required.", user.Id);
            metrics.SignInCompleted(SignInOutcome.TwoFactorRequired, methods: null);

            return new SignInResult { Outcome = SignInOutcome.TwoFactorRequired, Challenge = challenge };
        }

        await credentials.RegisterSuccessAsync(credential, now, cancellationToken);

        string[] passwordOnly = ["pwd"];

        var result = await IssueAsync(
            user,
            familyId: null,
            familyStartedAt: null,
            methods: passwordOnly,
            recoveryCodesRunningLow: false,
            twoFactorSource: null,
            secondFactorAt: null,
            trustedDevice: null,
            newSignIn: true,
            client: ClientMetadata.Describe(request.UserAgent, request.IpAddress, options.Value.IpAddressStorage),
            now,
            cancellationToken);

        metrics.SignInCompleted(result.Outcome, passwordOnly);
        return result;
    }

    public async Task<EmailVerificationResendResult> ResendEmailVerificationAsync(string challengeToken, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(challengeToken);

        var now = timeProvider.GetUtcNow();
        var guard = await GuardEmailChallengeAsync(challengeToken, now, cancellationToken);

        if (guard.Outcome != SignInOutcome.Succeeded)
        {
            logger.LogInformation("Email verification resend refused: the challenge is no longer usable ({Outcome}).", guard.Outcome);
            return new EmailVerificationResendResult { Outcome = EmailVerificationResendOutcome.InvalidChallenge };
        }

        try
        {
            var issued = await emailVerification.SendAsync(emailVerification.Method, guard.User!, guard.Credential!.Email!, now, cancellationToken);

            return issued.Outcome == EmailVerificationIssueOutcome.Sent
                ? new EmailVerificationResendResult { Outcome = EmailVerificationResendOutcome.Sent }
                : new EmailVerificationResendResult { Outcome = EmailVerificationResendOutcome.CoolingDown, RetryAfter = issued.RetryAfter };
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            logger.LogError(ex, "Email verification for user {UserId} could not be sent again.", guard.User!.Id);
            return new EmailVerificationResendResult { Outcome = EmailVerificationResendOutcome.NotificationFailed };
        }
    }

    public async Task<EmailVerificationAddressChangeResult> ChangeEmailVerificationAddressAsync(string challengeToken, string newEmail, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(challengeToken);

        var email = newEmail?.Trim() ?? string.Empty;

        if (!System.Net.Mail.MailAddress.TryCreate(email, out var parsed)
            || parsed.DisplayName.Length != 0
            || !string.Equals(parsed.Address, email, StringComparison.Ordinal)
            || !Normalizer.FoldsCleanly(email))
        {
            return new EmailVerificationAddressChangeResult { Outcome = EmailVerificationAddressChangeOutcome.InvalidEmail };
        }

        var now = timeProvider.GetUtcNow();
        var guard = await GuardEmailChallengeAsync(challengeToken, now, cancellationToken);

        if (guard.Outcome != SignInOutcome.Succeeded)
        {
            logger.LogInformation("Email verification address change refused: the challenge is no longer usable ({Outcome}).", guard.Outcome);
            return new EmailVerificationAddressChangeResult { Outcome = EmailVerificationAddressChangeOutcome.InvalidChallenge };
        }

        var normalized = Normalizer.Normalize(email);

        if (await credentials.IsTakenByAnotherAsync(guard.User!.Id, normalized, cancellationToken))
            return new EmailVerificationAddressChangeResult { Outcome = EmailVerificationAddressChangeOutcome.Taken };

        ToamaisutaaPasswordCredential credential;

        try
        {
            // The old challenge names the old address, so the guard refuses it from here on.
            credential = await credentials.UpdateAsync(
                guard.Credential!,
                current =>
                {
                    current.Email = email;
                    current.NormalizedEmail = normalized;
                    current.EmailConfirmedAt = null;
                    current.UpdatedAt = now;
                },
                cancellationToken);
        }
        catch (PasswordIdentifierConflictException)
        {
            return new EmailVerificationAddressChangeResult { Outcome = EmailVerificationAddressChangeOutcome.Taken };
        }

        logger.LogInformation("User {UserId} moved their pending email verification to another address.", guard.User.Id);

        return new EmailVerificationAddressChangeResult
        {
            Outcome = EmailVerificationAddressChangeOutcome.Changed,
            Challenge = await emailVerification.IssueChallengeAsync(guard.User, credential, now, cancellationToken),
        };
    }

    /// <summary>Everything a challenge has to still be true about before its proof is worth checking.</summary>
    private async Task<EmailChallengeGuard> GuardEmailChallengeAsync(string challengeToken, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var stored = await emailVerification.FindAsync(challengeToken, cancellationToken);

        if (stored is null)
            return EmailChallengeGuard.Failed(SignInOutcome.InvalidChallenge, null);

        if (stored.ConsumedAt is not null)
            return EmailChallengeGuard.Failed(SignInOutcome.ChallengeAlreadyUsed, stored.UserId);

        if (stored.ExpiresAt <= now)
            return EmailChallengeGuard.Failed(SignInOutcome.ChallengeExpired, stored.UserId);

        var user = await users.FindByIdAsync(stored.UserId, cancellationToken);

        if (user is null)
            return EmailChallengeGuard.Failed(SignInOutcome.InvalidChallenge, null);

        if (user.DisabledAt is not null)
            return EmailChallengeGuard.Failed(SignInOutcome.AccountDisabled, user.Id);

        if (stored.SecurityStamp is not null && !string.Equals(stored.SecurityStamp, user.SecurityStamp, StringComparison.Ordinal))
            return EmailChallengeGuard.Failed(SignInOutcome.InvalidChallenge, user.Id);

        // The address moved since - released to an account that proved it, or changed - so this proves nothing now.
        var credential = await credentials.FindByUserIdAsync(stored.UserId, cancellationToken);

        if (credential?.Email is null || !string.Equals(credential.NormalizedEmail, stored.NormalizedEmail, StringComparison.Ordinal))
            return EmailChallengeGuard.Failed(SignInOutcome.InvalidChallenge, user.Id);

        return new EmailChallengeGuard { Outcome = SignInOutcome.Succeeded, Challenge = stored, User = user, Credential = credential, UserId = user.Id };
    }

    private async Task<SignInResult> RefuseEmailVerificationAsync(Guid? userId, SignInOutcome outcome, DateTimeOffset now, CancellationToken cancellationToken)
    {
        logger.LogInformation("Email verification sign-in refused for user {UserId}: {Outcome}.", userId, outcome);

        await events.PublishAsync(new SignInFailed { OccurredAt = now, UserId = userId, Reason = outcome }, cancellationToken);

        return Refused(outcome);
    }

    private readonly record struct EmailChallengeGuard
    {
        internal SignInOutcome Outcome { get; init; }

        internal Guid? UserId { get; init; }

        internal ToamaisutaaEmailVerificationChallenge? Challenge { get; init; }

        internal ToamaisutaaUser? User { get; init; }

        internal ToamaisutaaPasswordCredential? Credential { get; init; }

        internal static EmailChallengeGuard Failed(SignInOutcome outcome, Guid? userId) => new() { Outcome = outcome, UserId = userId };
    }

    public async Task<StepUpChallengeResult> BeginStepUpAsync(StepUpRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var now = timeProvider.GetUtcNow();
        var guard = await GuardStepUpAsync(request.UserId, request.SessionId, now, cancellationToken);

        if (guard.Outcome != SignInOutcome.Succeeded)
            return new StepUpChallengeResult { Outcome = guard.Outcome };

        var challenge = await twoFactor.IssueChallengeAsync(
            request.UserId,
            now,
            cancellationToken,
            TwoFactorChallengePurpose.StepUp,
            request.SessionId);

        logger.LogInformation("Step-up challenge issued for user {UserId} on session {SessionId}.", request.UserId, request.SessionId);

        return new StepUpChallengeResult { Outcome = SignInOutcome.Succeeded, Challenge = challenge };
    }

    public async Task<StepUpResult> CompleteStepUpAsync(StepUpVerificationRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var now = timeProvider.GetUtcNow();
        var guard = await GuardStepUpAsync(request.UserId, request.SessionId, now, cancellationToken);

        if (guard.Outcome != SignInOutcome.Succeeded)
            return new StepUpResult { Outcome = guard.Outcome };

        var live = guard.Live!;
        var credential = guard.Credential!;
        AttemptReservation? reservation = null;

        var redemption = await twoFactor.RedeemChallengeAsync(
            request.ChallengeToken,
            request.Code,
            now,
            cancellationToken,
            TwoFactorChallengePurpose.StepUp,
            request.SessionId,
            refuseAttempt: async _ =>
            {
                // Reserved before the code is checked. A stolen access token can lock the owner out
                // of step-up, which beats handing it an unthrottled six-digit oracle.
                reservation = await credentials.ReserveAttemptAsync(credential, options.Value, now, cancellationToken);
                credential = reservation.Value.Credential;
                return !reservation.Value.Allowed;
            });

        if (redemption.Outcome != SignInOutcome.Succeeded)
        {
            if (redemption.Outcome == SignInOutcome.InvalidTwoFactorCode && reservation is { } reserved)
                await ReportWrongCodeAsync(reserved, "Step-up", now, cancellationToken);
            else
                await GiveBackLostRaceAsync(redemption.Outcome, request.UserId, reservation, null, now, cancellationToken);

            await events.PublishAsync(
                new TwoFactorFailed { OccurredAt = now, UserId = request.UserId, Reason = redemption.Outcome },
                cancellationToken);

            return new StepUpResult { Outcome = redemption.Outcome };
        }

        // Only this reservation back, not the whole count, which also holds wrong passwords; clearing
        // it would let a session holder reset password guessing with every step-up.
        if (reservation is { } spent)
            await credentials.RefundAsync(spent, now, cancellationToken);

        // A recovery code means the authenticator is gone, wherever it was typed.
        if (redemption.UsedRecoveryCode)
        {
            await events.PublishAsync(
                new RecoveryCodeUsed { OccurredAt = now, UserId = request.UserId, RunningLow = redemption.RecoveryCodesRunningLow },
                cancellationToken);

            await trustedDevices.RevokeAllAsync(request.UserId, "recovery-code-redeemed", now, cancellationToken);
        }

        var user = await users.FindByIdAsync(request.UserId, cancellationToken)
            ?? throw new InvalidOperationException($"Step-up names user {request.UserId}, which does not exist.");

        var source = redemption.UsedRecoveryCode ? TwoFactorSource.Recovery : TwoFactorSource.Otp;
        var methods = StepUpMethods(live.AuthenticationMethods, redemption.UsedRecoveryCode);

        // The refresh row FIRST, then the token: the other order can hand out a token claiming
        // freshness the row contradicts at the next refresh.
        if (!await refreshTokens.UpdateSecondFactorAsync(request.SessionId, string.Join(' ', methods), source, now, cancellationToken))
        {
            logger.LogWarning(
                "Step-up refused for user {UserId}: session {SessionId} stopped being live between the guard and the update.",
                request.UserId,
                request.SessionId);

            return new StepUpResult { Outcome = SignInOutcome.SessionEnded };
        }

        var access = await accessTokens.IssueAsync(
            new AccessTokenRequest
            {
                User = user,
                Roles = await roles.GetRolesAsync(user, cancellationToken),
                VerifiedEmail = await sessions.VerifiedEmailAsync(user.Id, cancellationToken),
                AuthenticationMethods = methods,
                TwoFactorEnrolmentRequired = await twoFactor.MustEnrolAsync(user.Id, cancellationToken),
                TwoFactorSource = source,
                SecondFactorAt = now,
                SessionId = request.SessionId,
            },
            cancellationToken);

        logger.LogInformation(
            "Step-up completed for user {UserId} on session {SessionId} with {Source}.",
            request.UserId,
            request.SessionId,
            source);

        return new StepUpResult
        {
            Outcome = SignInOutcome.Succeeded,
            AccessToken = access.Value,
            ExpiresIn = (int)Math.Max(0, (access.ExpiresAt - now).TotalSeconds),
            RecoveryCodesRunningLow = redemption.RecoveryCodesRunningLow,
        };
    }

    private async Task<StepUpGuard> GuardStepUpAsync(
        Guid userId,
        Guid sessionId,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        // The session, not just the user: a signed-out family's access token is still valid for a
        // while, and elevating it would resurrect a session the user ended.
        var live = await refreshTokens.FindLiveByFamilyAsync(sessionId, cancellationToken);

        if (live is null || live.UserId != userId)
        {
            logger.LogInformation("Step-up refused for user {UserId}: session {SessionId} is no longer live.", userId, sessionId);
            return StepUpGuard.Failed(SignInOutcome.SessionEnded);
        }

        // A code only: step-up has no passkey ceremony.
        if (!await twoFactor.HasTotpAsync(userId, cancellationToken))
            return StepUpGuard.Failed(SignInOutcome.TwoFactorNotEnrolled);

        // Fails closed: with no credential there is nothing to count lockout against, and the code
        // endpoint would be unthrottled.
        var credential = await credentials.FindByUserIdAsync(userId, cancellationToken);

        if (credential is null)
        {
            logger.LogWarning(
                "Step-up refused for user {UserId}: the session is locally issued but has no password credential, "
                + "so lockout cannot be enforced against it.",
                userId);

            return StepUpGuard.Failed(SignInOutcome.NotALocalSession);
        }

        if (LockoutPolicy.IsLockedOut(credential, now))
        {
            logger.LogWarning(
                "Step-up refused for user {UserId}: locked out until {LockedOutUntil}.",
                userId,
                credential.LockedOutUntil);

            return StepUpGuard.Failed(SignInOutcome.LockedOut);
        }

        return new StepUpGuard { Outcome = SignInOutcome.Succeeded, Live = live, Credential = credential };
    }

    /// <summary>
    /// Empty <paramref name="firstFactor"/> reads as <c>pwd</c> because older challenge rows were all
    /// password sign-ins.
    /// </summary>
    private static string[] SecondFactorMethods(string? firstFactor, bool usedRecoveryCode)
    {
        string[] proved = string.IsNullOrEmpty(firstFactor)
            ? ["pwd"]
            : firstFactor.Split(' ', StringSplitOptions.RemoveEmptyEntries);

        return usedRecoveryCode
            ? [.. proved, ToamaisutaaDefaults.MultiFactorMethod]
            : [.. proved, "otp", ToamaisutaaDefaults.MultiFactorMethod];
    }

    /// <summary>
    /// Monotonic, so no policy that passed before a step-up can fail after one. A recovery code adds
    /// only <c>mfa</c>, since RFC 8176 has no recovery value; <c>toa_2fa_source</c> says which it was.
    /// </summary>
    private static IReadOnlyList<string> StepUpMethods(string existing, bool usedRecoveryCode)
    {
        var methods = existing.Length == 0
            ? new List<string> { "pwd" }
            : [.. existing.Split(' ', StringSplitOptions.RemoveEmptyEntries)];

        Add(ToamaisutaaDefaults.MultiFactorMethod);

        if (!usedRecoveryCode)
            Add("otp");

        return methods;

        void Add(string method)
        {
            if (!methods.Contains(method, StringComparer.Ordinal))
                methods.Add(method);
        }
    }

    private readonly record struct StepUpGuard
    {
        internal SignInOutcome Outcome { get; init; }

        internal ToamaisutaaRefreshToken? Live { get; init; }

        internal ToamaisutaaPasswordCredential? Credential { get; init; }

        internal static StepUpGuard Failed(SignInOutcome outcome) => new() { Outcome = outcome };
    }

    public async Task<SignInResult> RefreshAsync(string refreshToken, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(refreshToken);

        var now = timeProvider.GetUtcNow();
        var stored = await refreshTokens.FindByHashAsync(SecureTokens.HashToken(refreshToken), cancellationToken);

        if (stored is null)
            return Failed(SignInOutcome.InvalidRefreshToken);

        if (stored.RotatedAt is not null)
        {
            if (await UnusedReplacementWithinGraceAsync(stored, now, cancellationToken) is not { } replacement)
                return await RefuseReusedAsync(stored, now, cancellationToken);

            logger.LogInformation(
                "Refresh token {TokenId} for user {UserId} came back {Elapsed} after it was rotated, before its "
                + "replacement was used; rotating the replacement in its place under LocalLogin:RefreshTokenReuseGracePeriod.",
                stored.Id,
                stored.UserId,
                now - stored.RotatedAt.Value);

            // Every check below, the conditional rotation included, now applies to the replacement.
            stored = replacement;
        }

        if (stored.RevokedAt is not null)
            return Failed(SignInOutcome.RefreshTokenRevoked);

        if (stored.ExpiresAt <= now)
            return Failed(SignInOutcome.RefreshTokenExpired);

        // Rotation alone would keep a session alive forever; the family's age ends it.
        if (now - stored.FamilyStartedAt >= options.Value.RefreshTokenAbsoluteLifetime)
        {
            logger.LogInformation(
                "Refresh refused for user {UserId}: family {FamilyId} reached its absolute lifetime.",
                stored.UserId,
                stored.FamilyId);

            await RevokeFamilyAsync(stored, "absolute-lifetime-reached", now, cancellationToken);
            return Failed(SignInOutcome.RefreshTokenExpired);
        }

        var user = await users.FindByIdAsync(stored.UserId, cancellationToken)
            ?? throw new InvalidOperationException($"Refresh token {stored.Id} points at user {stored.UserId}, which does not exist.");

        // Disabling revokes every family, so this is the backstop for a family minted alongside it.
        if (user.DisabledAt is not null)
        {
            logger.LogWarning("Refresh refused for user {UserId}: the account is disabled.", stored.UserId);

            await RevokeFamilyAsync(stored, "account-disabled", now, cancellationToken);
            return Failed(SignInOutcome.AccountDisabled);
        }

        // Credential changes revoke families outright, so a stale stamp on a live family means those
        // writes disagree, which is exactly when to refuse.
        if (!string.Equals(stored.SecurityStamp, user.SecurityStamp, StringComparison.Ordinal))
        {
            logger.LogWarning(
                "Refresh refused for user {UserId}: family {FamilyId} was minted before a credential changed.",
                stored.UserId,
                stored.FamilyId);

            await RevokeFamilyAsync(stored, "security-stamp-changed", now, cancellationToken);
            return Failed(SignInOutcome.SecurityStampChanged);
        }

        // Only a session a password started: one from a passkey, a provider or a magic link (which
        // needs a proven address anyway) did not go through the check this backs up. Without it, turning
        // the option on would leave every unverified account its sessions for the next ninety days.
        if (emailVerification.Required
            && IsPasswordSession(stored.AuthenticationMethods)
            && await credentials.FindByUserIdAsync(stored.UserId, cancellationToken) is { EmailConfirmedAt: null })
        {
            logger.LogInformation(
                "Refresh refused for user {UserId}: the address was never verified and LocalLogin:RequireVerifiedEmailForSignIn "
                + "is on. Signing in again offers the verification challenge.",
                stored.UserId);

            await RevokeFamilyAsync(stored, "email-not-verified", now, cancellationToken);
            return Failed(SignInOutcome.EmailNotVerified);
        }

        // The conditional write decides: the loser presented a token another request is exchanging,
        // which is reuse.
        if (!await refreshTokens.MarkRotatedAsync(stored.Id, now, cancellationToken))
        {
            // Losing to a sign-out or revocation is not reuse, and must not cost every trusted device.
            if (await refreshTokens.FindByHashAsync(stored.TokenHash, cancellationToken) is { RotatedAt: null, RevokedAt: not null })
                return Failed(SignInOutcome.RefreshTokenRevoked);

            return await RefuseReusedAsync(stored, now, cancellationToken);
        }

        var issued = await IssueAsync(
            user,
            stored.FamilyId,
            stored.FamilyStartedAt,
            stored.AuthenticationMethods.Length == 0 ? ["pwd"] : stored.AuthenticationMethods.Split(' '),
            recoveryCodesRunningLow: false,

            // Carried, never recomputed, or step-up policies start failing one access-token lifetime
            // after a good two-factor sign-in.
            twoFactorSource: stored.TwoFactorSource,
            secondFactorAt: stored.SecondFactorAt,
            trustedDevice: null,
            newSignIn: false,

            // Carried: refresh is made by background timers, which would otherwise redescribe the
            // session as whatever last renewed it.
            client: new ClientMetadata.SessionClient(stored.UserAgent, stored.IpAddress),
            now,
            cancellationToken);

        // Re-read after the insert: a revocation landing between rotation and insert missed the new
        // token, so either this sees the revocation or the revocation saw the token.
        if (issued.Succeeded
            && await refreshTokens.FindByHashAsync(stored.TokenHash, cancellationToken) is { RevokedAt: not null } revoked)
        {
            logger.LogWarning(
                "Refresh refused for user {UserId}: family {FamilyId} was revoked while it was being rotated.",
                stored.UserId,
                stored.FamilyId);

            await RevokeFamilyAsync(stored, revoked.RevokedReason ?? "revoked-during-refresh", now, cancellationToken);
            return Failed(SignInOutcome.RefreshTokenRevoked);
        }

        return issued;
    }

    /// <summary>
    /// The live row a rotated token was replaced by, when it was rotated within the grace period and that
    /// replacement has never been used: its client most likely never received the answer.
    /// </summary>
    private async Task<ToamaisutaaRefreshToken?> UnusedReplacementWithinGraceAsync(
        ToamaisutaaRefreshToken rotated,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var grace = options.Value.RefreshTokenReuseGracePeriod;
        if (grace <= TimeSpan.Zero || rotated.RevokedAt is not null || now - rotated.RotatedAt!.Value > grace)
            return null;

        // A rotation issues the replacement in the same instant it retires the old token. Had the
        // replacement been used, the family's live row would be one issued later.
        var live = await refreshTokens.FindLiveByFamilyAsync(rotated.FamilyId, cancellationToken);
        return live is not null && live.CreatedAt == rotated.RotatedAt ? live : null;
    }

    /// <summary>Empty is how families issued before methods were recorded read, and they were all passwords.</summary>
    private static bool IsPasswordSession(string authenticationMethods) =>
        authenticationMethods.Length == 0 || authenticationMethods.Split(' ').Contains("pwd", StringComparer.Ordinal);

    /// <summary>
    /// Two parties hold the chain and there is no way to tell which is the owner, so neither keeps it.
    /// </summary>
    private async Task<SignInResult> RefuseReusedAsync(ToamaisutaaRefreshToken stored, DateTimeOffset now, CancellationToken cancellationToken)
    {
        logger.LogWarning(
            "Refresh token reuse detected for user {UserId}. Token {TokenId} was already rotated; "
            + "revoking the whole family {FamilyId}. Treat this as a possible stolen token.",
            stored.UserId,
            stored.Id,
            stored.FamilyId);

        metrics.RefreshTokenReuseDetected();

        await events.PublishAsync(
            new RefreshTokenReuseDetected { OccurredAt = now, UserId = stored.UserId, SessionId = stored.FamilyId },
            cancellationToken);

        await RevokeFamilyAsync(stored, "refresh-token-reuse", now, cancellationToken);

        // Explicit, because bumping the stamp would also revoke the user's other legitimate sessions.
        await trustedDevices.RevokeAllAsync(stored.UserId, "refresh-token-reuse", now, cancellationToken);

        return Failed(SignInOutcome.RefreshTokenReused);
    }

    public async Task SignOutAsync(string refreshToken, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(refreshToken);

        var stored = await refreshTokens.FindByHashAsync(SecureTokens.HashToken(refreshToken), cancellationToken);
        if (stored is null)
            return;

        await RevokeFamilyAsync(stored, "signed-out", timeProvider.GetUtcNow(), cancellationToken);
        logger.LogInformation("Signed out user {UserId}; revoked refresh family {FamilyId}.", stored.UserId, stored.FamilyId);
    }

    private async Task RevokeFamilyAsync(
        ToamaisutaaRefreshToken stored,
        string reason,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        await refreshTokens.RevokeFamilyAsync(stored.FamilyId, reason, now, cancellationToken);

        await events.PublishAsync(
            new SessionRevoked
            {
                OccurredAt = now,
                UserId = stored.UserId,
                SessionId = stored.FamilyId,
                Reason = reason,
            },
            cancellationToken);
    }

    private async Task<SignInResult> IssueAsync(
        ToamaisutaaUser user,
        Guid? familyId,
        DateTimeOffset? familyStartedAt,
        IReadOnlyList<string> methods,
        bool recoveryCodesRunningLow,
        string? twoFactorSource,
        DateTimeOffset? secondFactorAt,
        TrustedDeviceToken? trustedDevice,
        bool newSignIn,
        ClientMetadata.SessionClient client,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var issued = await sessions.IssueAsync(
            new LocalSessionRequest
            {
                User = user,
                FamilyId = familyId,
                FamilyStartedAt = familyStartedAt,
                Methods = methods,
                TwoFactorSource = twoFactorSource,
                SecondFactorAt = secondFactorAt,
                NewSignIn = newSignIn,
                Client = client,
                Now = now,
            },
            cancellationToken);

        return new SignInResult
        {
            Outcome = SignInOutcome.Succeeded,
            RecoveryCodesRunningLow = recoveryCodesRunningLow,
            TrustedDevice = trustedDevice,
            Tokens = issued.Tokens,
        };
    }

    private static SignInResult Failed(SignInOutcome outcome) => new() { Outcome = outcome };

    /// <summary>
    /// Refresh uses <see cref="Failed"/> instead, or the sign-in attempt rate would rise with session
    /// length rather than traffic.
    /// </summary>
    private SignInResult Refused(SignInOutcome outcome)
    {
        metrics.SignInCompleted(outcome, methods: null);
        return Failed(outcome);
    }

    private void VerifyDummy(string password)
    {
        var started = Stopwatch.GetTimestamp();
        dummy.Verify(password);
        metrics.PasswordVerified(started, result: null);
    }

    /// <summary>
    /// A right code that lost a race is not a wrong guess, so its reservation is given back, or a
    /// double-click on Verify leaves a failure behind.
    /// </summary>
    private async Task GiveBackLostRaceAsync(
        SignInOutcome outcome,
        Guid? userId,
        AttemptReservation? reservation,
        EnrolmentReservation? enrolmentReservation,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        if (outcome != SignInOutcome.ChallengeAlreadyUsed)
            return;

        if (reservation is { Allowed: true } reserved)
            await credentials.TryRefundAsync(reserved, now, cancellationToken);
        else if (enrolmentReservation is { } enrolmentReserved && userId is { } id)
            await twoFactor.TryRefundEnrolmentAttemptAsync(id, enrolmentReserved, now, cancellationToken);
    }

    private async Task<SignInResult> RefuseLockedOutAsync(
        Guid userId,
        DateTimeOffset? lockedOutUntil,
        string scope,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        logger.LogWarning("Sign-in refused for user {UserId}: {Scope} is locked out until {LockedOutUntil}.", userId, scope, lockedOutUntil);

        await events.PublishAsync(
            new SignInFailed { OccurredAt = now, UserId = userId, Reason = SignInOutcome.LockedOut },
            cancellationToken);

        return Refused(SignInOutcome.LockedOut);
    }

    private async Task ReportThrottleLockAsync(
        Guid userId,
        ThrottleReservation reservation,
        bool sourceOnly,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        if (!reservation.LockedByThisAttempt || reservation.After.LockedOutUntil is not { } lockedOutUntil)
            return;

        metrics.LockedOut();

        await events.PublishAsync(
            new AccountLockedOut { OccurredAt = now, UserId = userId, LockedOutUntil = lockedOutUntil, SourceOnly = sourceOnly },
            cancellationToken);
    }

    private async Task<SignInResult> RefuseDisabledAsync(Guid userId, string ceremony, DateTimeOffset now, CancellationToken cancellationToken)
    {
        logger.LogWarning("{Ceremony} refused for user {UserId}: the account is disabled.", ceremony, userId);

        await events.PublishAsync(
            new SignInFailed { OccurredAt = now, UserId = userId, Reason = SignInOutcome.AccountDisabled },
            cancellationToken);

        return Refused(SignInOutcome.AccountDisabled);
    }

    private async Task<SignInResult> LockedWhileVerifyingAsync(Guid userId, DateTimeOffset now, CancellationToken cancellationToken)
    {
        logger.LogWarning("Sign-in refused for user {UserId}: the password was right, but other attempts locked the account while it was being checked.", userId);

        await events.PublishAsync(
            new SignInFailed { OccurredAt = now, UserId = userId, Reason = SignInOutcome.LockedOut },
            cancellationToken);

        return Refused(SignInOutcome.LockedOut);
    }

    /// <summary>A wrong second factor, already counted by its reservation exactly as a wrong password
    /// is, wherever it was typed. What is left is to say so, and to say once if it set the lock.</summary>
    private async Task ReportWrongCodeAsync(
        AttemptReservation reservation,
        string ceremony,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var credential = reservation.Credential;

        logger.LogWarning(
            "{Ceremony} refused for user {UserId}: wrong code. {FailedAttempts} failed attempt(s) in the current window{Locked}.",
            ceremony,
            credential.UserId,
            credential.FailedAttemptCount,
            credential.LockedOutUntil is { } until ? $"; locked out until {until:O}" : string.Empty);

        if (reservation.LockedByThisAttempt && credential.LockedOutUntil is { } lockedOutUntil)
            await ReportLockedOutAsync(credential.UserId, lockedOutUntil, credential.LockoutStrikes, now, cancellationToken);
    }

    private async Task ReportLockedOutAsync(Guid userId, DateTimeOffset lockedOutUntil, int strikes, DateTimeOffset now, CancellationToken cancellationToken)
    {
        logger.LogWarning("User {UserId} is locked out until {LockedOutUntil}.", userId, lockedOutUntil);
        metrics.LockedOut();

        await events.PublishAsync(
            new AccountLockedOut { OccurredAt = now, UserId = userId, LockedOutUntil = lockedOutUntil, Strikes = strikes },
            cancellationToken);
    }
}
