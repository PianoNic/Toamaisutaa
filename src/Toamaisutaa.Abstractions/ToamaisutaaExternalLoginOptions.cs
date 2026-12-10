namespace Toamaisutaa.Abstractions;

/// <summary>Everything read from the <c>ExternalLogin</c> configuration section.</summary>
/// <remarks>
/// Sign-in through another identity provider that ends in this application's own tokens, as opposed to
/// <c>Oidc:Authority</c>, which accepts that provider's tokens as they are. With no providers configured
/// nothing is mapped.
/// </remarks>
public sealed class ToamaisutaaExternalLoginOptions
{
    /// <summary>
    /// The providers to offer, by key. The key is what the routes, the stored link and the client's
    /// buttons name, so changing one orphans every account linked under it.
    /// </summary>
    public IDictionary<string, ToamaisutaaExternalProviderOptions> Providers { get; set; } =
        new Dictionary<string, ToamaisutaaExternalProviderOptions>(StringComparer.Ordinal);

    /// <summary>
    /// Where a finished sign-in or link may send the browser, compared exactly - scheme, host, port and
    /// path, without the query. Required once a provider is configured. <c>https://</c>, or a custom
    /// scheme such as <c>myapp://auth/callback</c> for a native app; <c>http://</c> only for localhost.
    /// </summary>
    /// <remarks>
    /// Exact rather than by prefix, because whatever is allowed here receives a code that signs somebody
    /// in, and a prefix match is one open redirect away from handing it to someone else.
    /// </remarks>
    public IList<string> AllowedReturnUrls { get; set; } = [];

    /// <summary>
    /// The scheme and host this application is reached on, such as <c>https://api.example.com</c>, used
    /// to build the callback address registered with each provider. Defaults to the request's own, which
    /// is wrong behind a proxy that does not forward the original host and scheme.
    /// </summary>
    public string? CallbackBaseUrl { get; set; }

    /// <summary>How long a begun sign-in stays completable at the provider.</summary>
    public TimeSpan RequestLifetime { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>
    /// How long the code handed to the return URL can be exchanged for tokens. Short, because the client
    /// exchanges it the moment it arrives.
    /// </summary>
    public TimeSpan ExchangeCodeLifetime { get; set; } = TimeSpan.FromMinutes(2);

    /// <summary>
    /// How recently an account with neither a password nor a second factor must have signed in to link
    /// another provider. Accounts with either prove that instead.
    /// </summary>
    public TimeSpan LinkProofWindow { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// A relative suffix composed onto <see cref="ToamaisutaaLocalLoginOptions.EndpointPrefix"/>, so
    /// moving local login moves these with it.
    /// </summary>
    public string EndpointPrefix { get; set; } = "/external";
}

/// <summary>One identity provider, found through its discovery document.</summary>
public sealed class ToamaisutaaExternalProviderOptions
{
    /// <summary>What the sign-in button says. Defaults to the key.</summary>
    public string? DisplayName { get; set; }

    /// <summary>An icon for the button, passed to clients as is.</summary>
    public string? IconUrl { get; set; }

    /// <summary>
    /// The issuer, whose <c>/.well-known/openid-configuration</c> names everything else. <c>https://</c>
    /// is required outside Development.
    /// </summary>
    public string? Authority { get; set; }

    public string? ClientId { get; set; }

    /// <summary>
    /// Sent to the token endpoint when set. Leave it unset for a provider that registers this
    /// application as a public client; PKCE is used either way.
    /// </summary>
    public string? ClientSecret { get; set; }

    public IList<string> Scopes { get; set; } = ["openid", "profile", "email"];

    /// <summary>
    /// How the provider returns the browser to the callback. <see cref="ToamaisutaaExternalResponseMode.Query"/>
    /// unless the provider insists otherwise; Apple does, once <c>name</c> or <c>email</c> is requested.
    /// </summary>
    public ToamaisutaaExternalResponseMode ResponseMode { get; set; } = ToamaisutaaExternalResponseMode.Query;

    /// <summary>
    /// Set for Sign in with Apple, whose client secret is not a stored string but a short-lived JWT signed
    /// with a private key. Mutually exclusive with <see cref="ClientSecret"/>.
    /// </summary>
    public ToamaisutaaAppleOptions? Apple { get; set; }

    /// <summary>
    /// Off by default. Whether somebody this application has never seen may create an account by
    /// signing in here. Off, only accounts already linked to this provider can use it.
    /// </summary>
    public bool AllowSignUp { get; set; }

    /// <summary>
    /// Off by default. With <see cref="AllowSignUp"/> on, a new account is only created when the provider
    /// says it verified the address (<c>email_verified</c> true); otherwise the sign-in comes back with
    /// <c>error=email_not_verified</c>.
    /// </summary>
    /// <remarks>
    /// An account an identity provider owns has no local address to confirm with a code, so the
    /// provider's word is the only proof there is. Accounts already linked keep signing in.
    /// </remarks>
    public bool RequireVerifiedEmailForSignUp { get; set; }

    /// <summary>
    /// Off by default. Whether a first sign-in whose address matches an existing account joins that
    /// account, provided the provider says it verified the address.
    /// </summary>
    /// <remarks>
    /// Only turn this on for a provider that really does verify addresses before asserting
    /// <c>email_verified</c>. One that lets users type any address and claims it verified hands over
    /// every account here whose address its users can name. Off, a matching address is refused and the
    /// owner links the provider from a signed-in session instead.
    /// </remarks>
    public bool LinkByVerifiedEmail { get; set; }

    /// <summary>
    /// Off by default. Whether an address this provider says it verified counts as the account's verified
    /// address, for an account without a verified address of its own. On, tokens carry it as
    /// <c>email</c>, the way they do after verifying an address here.
    /// </summary>
    /// <remarks>
    /// The same caution as <see cref="LinkByVerifiedEmail"/>: an application that grants anything by
    /// address - an administrator list, a domain allow-list - grants it to whoever this provider lets
    /// claim that address.
    /// </remarks>
    public bool TrustEmailVerified { get; set; }
}

/// <summary>How an authorization response travels from the provider back to the callback.</summary>
public enum ToamaisutaaExternalResponseMode
{
    /// <summary>A redirect to the callback with <c>code</c> and <c>state</c> in the query string.</summary>
    Query,

    /// <summary>
    /// <c>response_mode=form_post</c>: the provider's page posts a form to the callback. The callback then
    /// accepts <c>POST</c> and no longer <c>GET</c>.
    /// </summary>
    FormPost,
}

/// <summary>
/// The Apple Developer account values a Sign in with Apple client secret is generated from. The
/// <see cref="ToamaisutaaExternalProviderOptions.ClientId"/> of the provider is the Services ID.
/// </summary>
public sealed class ToamaisutaaAppleOptions
{
    /// <summary>The 10-character Team ID, shown under Membership in the Apple Developer account.</summary>
    public string? TeamId { get; set; }

    /// <summary>The Key ID of the key with Sign in with Apple enabled.</summary>
    public string? KeyId { get; set; }

    /// <summary>
    /// The contents of the downloaded <c>AuthKey_XXXX.p8</c> file, as PEM text. Keep it in a secret store;
    /// <c>\n</c> written as two characters, as environment variables often force, is accepted for a newline.
    /// </summary>
    public string? PrivateKey { get; set; }
}
