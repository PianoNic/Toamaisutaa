namespace Toamaisutaa.Abstractions;

/// <summary>
/// Everything read from the <c>LocalLogin</c> configuration section. Local password login is the
/// fallback for deployments that cannot run an identity provider; OIDC is the recommended path.
/// </summary>
public sealed class ToamaisutaaLocalLoginOptions
{
    /// <summary>Base64, at least 32 bytes. Signs the access tokens this package issues with HS256,
    /// unless <see cref="SigningKeys"/> is set. There is deliberately no generated fallback, which
    /// would silently invalidate tokens on restart and disagree between instances.</summary>
    public string? SigningKey { get; set; }

    /// <summary>
    /// Asymmetric signing keys, active one first. Every entry validates; the first also signs.
    /// Empty by default, which leaves <see cref="SigningKey"/> and HS256 in charge.
    /// </summary>
    /// <remarks>
    /// Public halves are published at <c>{EndpointPrefix}/.well-known/jwks.json</c>. To rotate, put
    /// the new entry at the front and drop the old one once one <see cref="AccessTokenLifetime"/> has
    /// passed. A validate-only entry may carry the public half alone.
    /// </remarks>
    public IList<ToamaisutaaSigningKeyOptions> SigningKeys { get; set; } = [];

    /// <summary>The <c>iss</c> of locally issued tokens, and the value that tells the rest of the
    /// package a token is ours. Changing it invalidates every token in flight.</summary>
    public string Issuer { get; set; } = "toamaisutaa";

    /// <summary>Defaults to <c>Oidc:ClientId</c>, so local tokens satisfy the same audience check
    /// as the identity provider's.</summary>
    public string? Audience { get; set; }

    public TimeSpan AccessTokenLifetime { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Off by default. Compares a local token's <c>toa_stamp</c> with the user row on every request,
    /// so a password change, a revoked session or a disabled account ends the access token at once
    /// rather than when <see cref="AccessTokenLifetime"/> runs out. Costs one primary-key read per
    /// request.
    /// </summary>
    /// <remarks>
    /// Endpoints carrying the admin policy are checked whether this is on or not.
    /// </remarks>
    public bool CheckSecurityStampOnEveryRequest { get; set; }

    public TimeSpan RefreshTokenLifetime { get; set; } = TimeSpan.FromDays(14);

    /// <summary>How long a chain of rotated refresh tokens may live before the person has to sign
    /// in again. Rotation alone never ends a session that is used regularly.</summary>
    public TimeSpan RefreshTokenAbsoluteLifetime { get; set; } = TimeSpan.FromDays(90);

    /// <summary>How long after a rotation the token it replaced is still accepted in place of its
    /// replacement, as long as that replacement has never been used. Zero, the default, keeps reuse
    /// detection strict.</summary>
    /// <remarks>
    /// Covers a refresh whose answer never arrived - a page reloaded or navigated away mid-request, a
    /// dropped connection. The client still holds the token it just exchanged, and without a grace
    /// period its next refresh reads as reuse and ends the session. Within the window the replacement
    /// is rotated instead and a fresh pair issued in the same family. The cost is that a stolen token
    /// replayed within the window, before its owner refreshes again, is accepted rather than caught,
    /// so keep it to seconds.
    /// </remarks>
    public TimeSpan RefreshTokenReuseGracePeriod { get; set; } = TimeSpan.Zero;

    /// <summary>PBKDF2-HMAC-SHA256 iterations. The OWASP figure, and the floor that startup
    /// validation enforces.</summary>
    public int Pbkdf2Iterations { get; set; } = 600_000;

    public int SaltSizeBytes { get; set; } = 16;

    public int HashSizeBytes { get; set; } = 32;

    /// <summary>
    /// Optional secret mixed into every password before derivation, as
    /// <c>HMAC-SHA256(pepper, password)</c>. Base64, at least 32 bytes. Off by default.
    /// </summary>
    /// <remarks>
    /// Keep it out of the database (an environment variable or secret store), or it protects nothing.
    /// Losing it makes every stored password unverifiable.
    /// </remarks>
    public string? Pepper { get; set; }

    /// <summary>Written into the hash of every new password, so a row says which pepper made it.
    /// Alphanumeric.</summary>
    public string PepperVersion { get; set; } = "1";

    /// <summary>
    /// Superseded peppers, keyed by version marker, so rows from before a rotation still verify.
    /// Each row rehashes to the current pepper at its owner's next login.
    /// </summary>
    public IDictionary<string, string> RetiredPeppers { get; set; } = new Dictionary<string, string>(StringComparer.Ordinal);

    public bool LockoutEnabled { get; set; } = true;

    /// <summary>
    /// Wrong passwords at sign-in from one source - an address, or a trusted device - before that
    /// source is locked out of the account. Also wrong second-factor codes and current passwords
    /// before the account itself is locked, since those need the password or a session already.
    /// </summary>
    public int MaxFailedAttempts { get; set; } = 5;

    /// <summary>
    /// Wrong passwords at sign-in from every source together before the account is locked out for
    /// everyone. Well above <see cref="MaxFailedAttempts"/>, so one source cannot lock out the owner,
    /// and low enough to stop guessing spread across many.
    /// </summary>
    /// <remarks>
    /// A caller presenting a valid trusted-device token is counted on that device alone and is not
    /// held to this, so the owner of a remembered device still signs in while the ceiling is reached.
    /// </remarks>
    public int MaxFailedAttemptsPerAccount { get; set; } = 50;

    /// <summary>Failures further apart than this do not accumulate.</summary>
    public TimeSpan LockoutWindow { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// The first lock on an account. A wrong second-factor code or current password that locks it
    /// again before a sign-in completes doubles the last one, up to <see cref="LockoutMaxDuration"/>.
    /// </summary>
    public TimeSpan LockoutDuration { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>The longest a repeated lock grows to.</summary>
    public TimeSpan LockoutMaxDuration { get; set; } = TimeSpan.FromDays(1);

    /// <summary>
    /// The least time a refused <c>/auth/login</c> takes, so unknown users, wrong passwords and locked
    /// accounts are indistinguishable by timing. Raise it if hash verification is slower. Zero turns it off.
    /// </summary>
    public TimeSpan SignInRefusalFloor { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// How recently a caller must have authenticated to give a passwordless account its first
    /// password, so a lifted bearer token cannot add a way in that outlives it.
    /// </summary>
    public TimeSpan FirstPasswordProofWindow { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>A length floor and nothing else, per NIST: no composition rules, no forced
    /// rotation. Add a breach-list check with <c>Toamaisutaa.PasswordValidation.Hibp</c>, which
    /// wraps this rather than replacing it, or your own <see cref="IPasswordValidator"/>.</summary>
    public int MinimumPasswordLength { get; set; } = 8;

    /// <summary>
    /// An upper bound, because the endpoint is anonymous and extra length buys no strength - it only
    /// lets an unauthenticated caller make the server hash huge inputs.
    /// </summary>
    /// <summary>
    /// Also the longest password sign-in will hash: a longer one is refused unchecked, since no
    /// password that long can have been set. Lowering it cuts off any longer password set before.
    /// </summary>
    public int MaximumPasswordLength { get; set; } = 128;

    /// <summary>
    /// The largest request body any of this package's endpoints reads. The server's own limit is
    /// 30 MB, and every byte of a password is hashed. Large enough for a passkey's attestation.
    /// </summary>
    public long MaxRequestBodyBytes { get; set; } = 256 * 1024;

    public TimeSpan PasswordResetTokenLifetime { get; set; } = TimeSpan.FromHours(1);

    /// <summary>
    /// How long after a reset or magic-link request for an address the next one is quietly dropped,
    /// and how long an account waits between email-change requests. Stops inbox flooding and relay
    /// abuse. Zero turns it off.
    /// </summary>
    public TimeSpan MailRequestCooldown { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Longer than <see cref="PasswordResetTokenLifetime"/> because an invitation often sits unread for days.
    /// </summary>
    public TimeSpan InvitationTokenLifetime { get; set; } = TimeSpan.FromDays(7);

    /// <summary>How long an email-verification link stays valid.</summary>
    public TimeSpan EmailVerificationTokenLifetime { get; set; } = TimeSpan.FromDays(1);

    /// <summary>
    /// Shorter than <see cref="PasswordResetTokenLifetime"/> because this link is itself the session,
    /// so a message left in a shared or forwarded mailbox must stop being a credential quickly.
    /// </summary>
    public TimeSpan MagicLinkTokenLifetime { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// On by default. <c>/auth/password/forgot</c> issues nothing for a credential whose address was
    /// never verified, and an administrator-set password is refused for it rather than mailed to it:
    /// a mistyped address belongs to whoever owns the typo, and a reset link there is the account.
    /// </summary>
    /// <remarks>
    /// Every account with a null <see cref="ToamaisutaaPasswordCredential.EmailConfirmedAt"/> has no
    /// password reset until it verifies its address. Accounts an administrator creates are best made
    /// with an invitation, which proves the mailbox; turn this off only to keep resetting addresses
    /// nobody has proven, knowing what that hands to a typo's owner.
    /// </remarks>
    public bool RequireVerifiedEmailForPasswordReset { get; set; } = true;

    /// <summary>
    /// Off by default. A password sign-in, a registration and a refresh of a password session issue no
    /// tokens for a credential whose address was never verified; the password is answered with an
    /// email-verification challenge instead, and the address is proven by whatever
    /// <see cref="IEmailVerificationMethod"/> is registered - a six-digit code by default.
    /// </summary>
    /// <remarks>
    /// Turning it on stops every unverified account signing in with a password until it confirms its
    /// address, and refuses their refresh tokens. A credential with no address at all cannot be
    /// confirmed, so it cannot sign in with a password either.
    /// </remarks>
    public bool RequireVerifiedEmailForSignIn { get; set; }

    /// <summary>How long a mailed verification code stays valid. Asking for another retires it.</summary>
    public TimeSpan EmailVerificationCodeLifetime { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// How long the challenge handed back instead of tokens can be answered or used to ask for another
    /// code. Past it, signing in again starts a new one.
    /// </summary>
    public TimeSpan EmailVerificationChallengeLifetime { get; set; } = TimeSpan.FromHours(1);

    /// <summary>How often the opt-in cleanup service deletes expired refresh, reset, invitation,
    /// email-verification (links, codes and challenges) and magic-link rows, plus expired two-factor challenge, trusted-device
    /// and passkey-challenge rows when those features are registered.</summary>
    public TimeSpan TokenCleanupInterval { get; set; } = TimeSpan.FromHours(6);

    /// <summary>Off by default. When off, the registration endpoint is not mapped at all rather
    /// than answering 403.</summary>
    public bool AllowSelfRegistration { get; set; }

    public string EndpointPrefix { get; set; } = "/auth";

    /// <summary>A suffix composed onto <see cref="EndpointPrefix"/>, not a full path.</summary>
    public string SessionEndpointPrefix { get; set; } = "/sessions";

    /// <summary>
    /// How much of the caller's address to keep against a refresh family, so the session list can
    /// say where a session was established.
    /// </summary>
    public IpAddressStorage IpAddressStorage { get; set; } = IpAddressStorage.None;

    public ToamaisutaaRateLimitOptions RateLimit { get; set; } = new();

    /// <summary>
    /// Off by default. Moves the refresh token out of the response body into an <c>HttpOnly</c> cookie,
    /// for a browser client that must not hold it where a script can read it.
    /// </summary>
    public ToamaisutaaRefreshTokenCookieOptions RefreshTokenCookie { get; set; } = new();
}

/// <summary>
/// One entry of <see cref="ToamaisutaaLocalLoginOptions.SigningKeys"/>: a key id, and the key
/// material as either PEM or a JWK.
/// </summary>
public sealed class ToamaisutaaSigningKeyOptions
{
    /// <summary>
    /// The token's <c>kid</c> header. Required for <see cref="Pem"/>; optional for <see cref="Jwk"/>,
    /// which may carry its own. Anything stable and unique.
    /// </summary>
    public string? Kid { get; set; }

    /// <summary>
    /// An RSA or EC key in PEM, private half included for the active entry. Set this or
    /// <see cref="Jwk"/>, not both.
    /// </summary>
    public string? Pem { get; set; }

    /// <summary>
    /// The same key as a JSON Web Key, the JSON object itself rather than a set. Set this or
    /// <see cref="Pem"/>, not both.
    /// </summary>
    public string? Jwk { get; set; }
}

/// <summary>
/// Per-IP limits on the unauthenticated endpoints. Lockout is per account, and every unknown-user
/// attempt still costs a full key derivation, so without this they are a cheap denial of service.
/// </summary>
/// <remarks>
/// A signed-in caller on an endpoint that requires it spends a budget of its own, keyed on its
/// subject rather than its address. Budgets live in each process's memory, so several instances
/// behind one balancer each grant the full limit.
/// </remarks>
public sealed class ToamaisutaaRateLimitOptions
{
    public bool Enabled { get; set; } = true;

    public int PermitLimit { get; set; } = 10;

    public TimeSpan Window { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// What one IPv6 /48 may spend per <see cref="Window"/> across all of its /64s, on top of each /64's
    /// own <see cref="PermitLimit"/>.
    /// </summary>
    /// <remarks>
    /// A /48 is free from a tunnel broker and holds 65,536 /64s, each of which would otherwise get a
    /// budget of its own. Raise it if many unrelated users reach you from one carrier's /48.
    /// </remarks>
    public int Ipv6SitePermitLimit { get; set; } = 100;

    /// <summary>
    /// Network-specific NAT64 prefixes in front of this deployment, such as <c>2001:db8:64::/96</c>,
    /// with a length of 32, 40, 48, 56, 64 or 96. A client behind one is keyed on the IPv4 address
    /// inside it, as it already is for the well-known <c>64:ff9b::/96</c> and <c>64:ff9b:1::/48</c>.
    /// </summary>
    /// <remarks>
    /// Without it, every IPv4 client behind the gateway shares one budget.
    /// </remarks>
    public IList<string> Nat64Prefixes { get; set; } = [];

    /// <summary>
    /// Networks many people share one address from - a school's or an office's public address - in
    /// CIDR form, such as <c>203.0.113.7/32</c>. A caller in one spends the network's budget of
    /// <see cref="SharedNetworkPermitLimit"/> instead of its address's.
    /// </summary>
    /// <remarks>
    /// Account lockout is per source as well, so a shared network that one person floods with wrong
    /// passwords is locked out of that account. Its owner still gets in with a trusted device.
    /// </remarks>
    public IList<string> SharedNetworks { get; set; } = [];

    /// <summary>What each of <see cref="SharedNetworks"/> may spend per <see cref="Window"/>.</summary>
    public int SharedNetworkPermitLimit { get; set; } = 300;

    /// <summary>
    /// Password and code checks this process runs at once, across every caller. Each one is a full
    /// key derivation, so a few dozen addresses inside their own budgets could otherwise saturate the
    /// processor or, with Argon2, memory. Not switched off by <see cref="Enabled"/>.
    /// </summary>
    public int MaxConcurrentChecks { get; set; } = Math.Max(4, Environment.ProcessorCount * 2);

    /// <summary>Checks that wait for a free slot before the rest are answered 503.</summary>
    public int MaxQueuedChecks { get; set; } = 100;
}
