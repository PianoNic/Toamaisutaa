namespace Toamaisutaa.Abstractions;

/// <summary>
/// <c>LocalLogin:RefreshTokenCookie</c>. Carries the refresh token in an <c>HttpOnly</c> cookie instead of
/// the JSON body, so a script running in a browser client's origin can never read it.
/// </summary>
/// <remarks>
/// Off by default, because a mobile or server-side client has no cookie jar worth the name and reads the
/// token from the body. With it on, every response that issues a token pair sets the cookie and leaves
/// <c>refresh_token</c> out of the body, and <c>/auth/refresh</c> and <c>/auth/logout</c> read the cookie
/// when the body carries no token. A body token is still accepted there, so a client holding one from
/// before the switch can exchange it once for the cookie.
/// </remarks>
public sealed class ToamaisutaaRefreshTokenCookieOptions
{
    public bool Enabled { get; set; }

    /// <summary>
    /// The <c>__Secure-</c> prefix makes a browser refuse the cookie unless it is <c>Secure</c> and set
    /// over HTTPS (or from <c>localhost</c>), so nothing on plain HTTP can plant or overwrite it.
    /// </summary>
    public string Name { get; set; } = "__Secure-toa_refresh";

    /// <summary>
    /// Defaults to <c>LocalLogin:EndpointPrefix</c>, which keeps the cookie off every request but the
    /// package's own. Both <c>/refresh</c> and <c>/logout</c> need it, so it cannot be narrower than that.
    /// </summary>
    public string? Path { get; set; }

    /// <summary>
    /// Strict by default: the refresh endpoint is only ever called by the client's own script, never by a
    /// top-level navigation from another site, so nothing needs the looser modes.
    /// </summary>
    public RefreshTokenCookieSameSite SameSite { get; set; } = RefreshTokenCookieSameSite.Strict;

    /// <summary>
    /// The header a request presenting the cookie must carry, with any non-empty value. A cross-site form
    /// cannot set a header at all, and a cross-origin script cannot without passing a CORS preflight.
    /// </summary>
    public string CsrfHeaderName { get; set; } = "X-Requested-With";
}

/// <summary>Mirrors the browser's values without pulling ASP.NET into <c>Abstractions</c>.</summary>
public enum RefreshTokenCookieSameSite
{
    Strict,
    Lax,
}
