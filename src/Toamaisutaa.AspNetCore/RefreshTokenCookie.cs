using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Toamaisutaa.Abstractions;

namespace Toamaisutaa.AspNetCore;

/// <summary>
/// The cookie transport of <see cref="ToamaisutaaRefreshTokenCookieOptions"/>: where a token pair's refresh
/// half goes when it is on, and where <c>/auth/refresh</c> and <c>/auth/logout</c> find it.
/// </summary>
internal static class RefreshTokenCookie
{
    /// <summary>Where a refresh or sign-out found the token, or why it refused to look.</summary>
    internal readonly record struct Presented(string? Token, bool FromCookie, IResult? Refusal);

    internal static ToamaisutaaLocalLoginOptions Options(HttpContext context) =>
        context.RequestServices.GetRequiredService<IOptions<ToamaisutaaLocalLoginOptions>>().Value;

    internal static bool Enabled(HttpContext context) => Options(context).RefreshTokenCookie.Enabled;

    /// <summary>
    /// Expires with the refresh token rather than with the browser, so a session survives a restart the
    /// way it did in <c>localStorage</c>. The server still decides: an absolute lifetime or a revocation
    /// ends it whatever the cookie says.
    /// </summary>
    internal static void Append(HttpContext context, string refreshToken)
    {
        var options = Options(context);
        var time = context.RequestServices.GetService<TimeProvider>() ?? TimeProvider.System;

        context.Response.Cookies.Append(
            options.RefreshTokenCookie.Name,
            refreshToken,
            CookieOptions(options, time.GetUtcNow() + options.RefreshTokenLifetime));
    }

    /// <summary>Written with the same attributes it was set with, or a browser keeps the original.</summary>
    internal static void Expire(HttpContext context)
    {
        var options = Options(context);
        context.Response.Cookies.Delete(options.RefreshTokenCookie.Name, CookieOptions(options, expires: null));
    }

    /// <summary>
    /// A body token wins and needs nothing more: it is not ambient, so a forged request cannot carry it.
    /// The cookie is, so presenting it needs proof the request came from the client's own script.
    /// </summary>
    internal static Presented Read(HttpContext context, string? bodyToken)
    {
        if (!string.IsNullOrEmpty(bodyToken))
            return new Presented(bodyToken, FromCookie: false, Refusal: null);

        var options = Options(context);
        if (!options.RefreshTokenCookie.Enabled)
            return new Presented(null, FromCookie: false, Refusal: null);

        if (!context.Request.Cookies.TryGetValue(options.RefreshTokenCookie.Name, out var cookie) || string.IsNullOrEmpty(cookie))
            return new Presented(null, FromCookie: false, Refusal: null);

        // A browser that says the request crossed sites is believed, whatever headers came with it.
        if (string.Equals(context.Request.Headers["Sec-Fetch-Site"].ToString(), "cross-site", StringComparison.OrdinalIgnoreCase))
            return new Presented(null, FromCookie: true, CrossSiteRefused());

        if (string.IsNullOrWhiteSpace(context.Request.Headers[options.RefreshTokenCookie.CsrfHeaderName].ToString()))
            return new Presented(null, FromCookie: true, MissingHeader(options.RefreshTokenCookie.CsrfHeaderName));

        return new Presented(cookie, FromCookie: true, Refusal: null);
    }

    private static CookieOptions CookieOptions(ToamaisutaaLocalLoginOptions options, DateTimeOffset? expires) => new()
    {
        HttpOnly = true,
        Secure = true,
        SameSite = options.RefreshTokenCookie.SameSite == RefreshTokenCookieSameSite.Lax ? SameSiteMode.Lax : SameSiteMode.Strict,

        // No Domain, so the cookie is host-only and a sibling subdomain never sees it.
        Path = string.IsNullOrEmpty(options.RefreshTokenCookie.Path) ? options.EndpointPrefix : options.RefreshTokenCookie.Path,
        Expires = expires,
        IsEssential = true,
    };

    private static IResult MissingHeader(string header) =>
        Results.Json(
            new ErrorResponse
            {
                Error = "invalid_request",
                ErrorDescription = $"A request presenting the refresh token cookie must carry the {header} header.",
            },
            statusCode: StatusCodes.Status400BadRequest);

    private static IResult CrossSiteRefused() =>
        Results.Json(
            new ErrorResponse
            {
                Error = "invalid_request",
                ErrorDescription = "The refresh token cookie is not accepted on a cross-site request.",
            },
            statusCode: StatusCodes.Status403Forbidden);
}
