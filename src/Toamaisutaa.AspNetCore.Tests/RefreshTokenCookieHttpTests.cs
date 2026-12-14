using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using Toamaisutaa.Abstractions;

namespace Toamaisutaa.AspNetCore.Tests;

/// <summary>
/// The test client keeps no cookie jar, so every cookie is read off <c>Set-Cookie</c> and sent back by hand.
/// That keeps the attributes visible to the assertions instead of trusting a jar to have honoured them.
/// </summary>
public class RefreshTokenCookieHttpTests
{
    private const string CookieName = "__Secure-toa_refresh";

    private static Task<TestApp> StartWithCookieAsync(Action<Dictionary<string, string?>>? configure = null) =>
        TestApp.StartAsync(configure: settings =>
        {
            settings["LocalLogin:RefreshTokenCookie:Enabled"] = "true";
            configure?.Invoke(settings);
        });

    [Test]
    public async Task Signing_in_sets_the_refresh_token_as_an_HttpOnly_Secure_Strict_host_only_cookie_on_the_auth_path()
    {
        await using var app = await StartWithCookieAsync();
        var account = await Account.RegisterAsync(app);

        var response = await account.LoginAsync();

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
        var header = SetCookie(response, CookieName);
        await Assert.That(header).IsNotNull();

        var attributes = Attributes(header!);
        await Assert.That(attributes).Contains("httponly");
        await Assert.That(attributes).Contains("secure");
        await Assert.That(attributes).Contains("samesite=strict");
        await Assert.That(attributes).Contains("path=/auth");
        await Assert.That(attributes.Any(attribute => attribute.StartsWith("domain", StringComparison.Ordinal))).IsFalse();
        await Assert.That(attributes.Any(attribute => attribute.StartsWith("expires=", StringComparison.Ordinal))).IsTrue();
        await Assert.That(Value(header!)).IsNotEmpty();
    }

    [Test]
    public async Task The_body_carries_no_refresh_token_in_cookie_mode()
    {
        await using var app = await StartWithCookieAsync();
        var account = await Account.RegisterAsync(app);

        var body = await (await account.LoginAsync()).Json();

        await Assert.That(body.Names()).DoesNotContain("refresh_token");
        await Assert.That(body.String("access_token")).IsNotNull();
    }

    [Test]
    public async Task Registration_and_a_second_factor_sign_in_set_the_cookie_too()
    {
        await using var app = await StartWithCookieAsync();

        var registered = await app.Client.PostJson(
            "/auth/register",
            new { userName = "grace", email = "grace@example.com", password = Account.DefaultPassword });
        await Assert.That(SetCookie(registered, CookieName)).IsNotNull();
        await Assert.That((await registered.Json()).Names()).DoesNotContain("refresh_token");

        var account = Account.SignedIn(app, "grace", (await registered.Json()).String("access_token")!);
        await account.EnrolForRecoveryCodesAsync();

        var challenge = (await (await account.LoginAsync()).Json()).String("challenge")!;
        app.Time.AdvanceToNextTotpStep();
        var verified = await app.Client.PostJson(
            "/auth/2fa/verify",
            new { challenge, code = Totp.Code(account.Secret!, app.Time.Now) });

        await Assert.That(verified.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(SetCookie(verified, CookieName)).IsNotNull();
        await Assert.That((await verified.Json()).Names()).DoesNotContain("refresh_token");
    }

    [Test]
    public async Task Refresh_reads_the_cookie_and_rotates_it()
    {
        await using var app = await StartWithCookieAsync();
        var account = await Account.RegisterAsync(app);
        var first = Value(SetCookie(await account.LoginAsync(), CookieName)!);

        var refreshed = await Refresh(app, first);

        await Assert.That(refreshed.StatusCode).IsEqualTo(HttpStatusCode.OK);
        var second = Value(SetCookie(refreshed, CookieName)!);
        await Assert.That(second).IsNotEqualTo(first);
        await Assert.That((await refreshed.Json()).String("access_token")).IsNotNull();
        await Assert.That((await refreshed.Json()).Names()).DoesNotContain("refresh_token");

        var again = await Refresh(app, second);
        await Assert.That(again.StatusCode).IsEqualTo(HttpStatusCode.OK);
    }

    [Test]
    public async Task A_rotated_cookie_presented_again_revokes_the_family()
    {
        await using var app = await StartWithCookieAsync();
        var account = await Account.RegisterAsync(app);
        var first = Value(SetCookie(await account.LoginAsync(), CookieName)!);
        var second = Value(SetCookie(await Refresh(app, first), CookieName)!);

        var reuse = await Refresh(app, first);
        await Assert.That(reuse.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);

        var afterwards = await Refresh(app, second);
        await Assert.That(afterwards.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
    }

    [Test]
    public async Task A_cookie_without_the_csrf_header_is_refused_and_not_spent()
    {
        await using var app = await StartWithCookieAsync();
        var account = await Account.RegisterAsync(app);
        var cookie = Value(SetCookie(await account.LoginAsync(), CookieName)!);

        var forged = await Refresh(app, cookie, csrfHeader: null);

        await Assert.That(forged.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
        await Assert.That((await forged.Json()).String("error")).IsEqualTo("invalid_request");
        await Assert.That(SetCookie(forged, CookieName)).IsNull();

        // Not rotated, so the real client's next refresh is not mistaken for reuse.
        var genuine = await Refresh(app, cookie);
        await Assert.That(genuine.StatusCode).IsEqualTo(HttpStatusCode.OK);
    }

    [Test]
    public async Task A_cookie_on_a_request_the_browser_marks_cross_site_is_refused()
    {
        await using var app = await StartWithCookieAsync();
        var account = await Account.RegisterAsync(app);
        var cookie = Value(SetCookie(await account.LoginAsync(), CookieName)!);

        var request = RefreshRequest(cookie, "XMLHttpRequest");
        request.Headers.Add("Sec-Fetch-Site", "cross-site");
        var response = await app.Client.SendAsync(request);

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
        await Assert.That((await Refresh(app, cookie)).StatusCode).IsEqualTo(HttpStatusCode.OK);
    }

    [Test]
    public async Task The_csrf_header_name_is_configurable()
    {
        await using var app = await StartWithCookieAsync(settings => settings["LocalLogin:RefreshTokenCookie:CsrfHeaderName"] = "X-Tessaly");
        var account = await Account.RegisterAsync(app);
        var cookie = Value(SetCookie(await account.LoginAsync(), CookieName)!);

        var withDefault = await Refresh(app, cookie);
        await Assert.That(withDefault.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);

        var request = RefreshRequest(cookie, csrfHeader: null);
        request.Headers.Add("X-Tessaly", "1");
        await Assert.That((await app.Client.SendAsync(request)).StatusCode).IsEqualTo(HttpStatusCode.OK);
    }

    [Test]
    public async Task A_refused_cookie_is_expired()
    {
        await using var app = await StartWithCookieAsync();

        var refused = await Refresh(app, "not-a-token");

        await Assert.That(refused.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
        await Assert.That(IsExpiry(SetCookie(refused, CookieName))).IsTrue();
    }

    [Test]
    public async Task Sign_out_revokes_the_cookie_session_and_expires_the_cookie()
    {
        await using var app = await StartWithCookieAsync();
        var account = await Account.RegisterAsync(app);
        var cookie = Value(SetCookie(await account.LoginAsync(), CookieName)!);

        var request = new HttpRequestMessage(HttpMethod.Post, "/auth/logout");
        request.Headers.Add("Cookie", $"{CookieName}={cookie}");
        request.Headers.Add("X-Requested-With", "XMLHttpRequest");
        var signedOut = await app.Client.SendAsync(request);

        await Assert.That(signedOut.StatusCode).IsEqualTo(HttpStatusCode.NoContent);
        var expiry = SetCookie(signedOut, CookieName);
        await Assert.That(IsExpiry(expiry)).IsTrue();
        await Assert.That(Attributes(expiry!)).Contains("path=/auth");

        await Assert.That((await Refresh(app, cookie)).StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
    }

    [Test]
    public async Task Sign_out_without_the_csrf_header_is_refused_and_signs_nobody_out()
    {
        await using var app = await StartWithCookieAsync();
        var account = await Account.RegisterAsync(app);
        var cookie = Value(SetCookie(await account.LoginAsync(), CookieName)!);

        var request = new HttpRequestMessage(HttpMethod.Post, "/auth/logout");
        request.Headers.Add("Cookie", $"{CookieName}={cookie}");
        var forged = await app.Client.SendAsync(request);

        await Assert.That(forged.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
        await Assert.That((await Refresh(app, cookie)).StatusCode).IsEqualTo(HttpStatusCode.OK);
    }

    [Test]
    public async Task Sign_out_with_no_cookie_still_answers_204_and_expires_any_cookie()
    {
        await using var app = await StartWithCookieAsync();

        var response = await app.Client.PostAsync("/auth/logout", content: null);

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.NoContent);
        await Assert.That(IsExpiry(SetCookie(response, CookieName))).IsTrue();
    }

    /// <summary>How a client that kept the token in storage before the switch moves over without signing in again.</summary>
    [Test]
    public async Task A_body_token_is_still_accepted_and_answered_with_the_cookie()
    {
        string legacy;
        await using var app = await StartWithCookieAsync();
        var account = await Account.RegisterAsync(app);

        // Minted by the service directly, as a token handed out in a body before the switch was.
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var signIn = scope.ServiceProvider.GetRequiredService<IPasswordSignInService>();
            var result = await signIn.SignInAsync(new PasswordSignInRequest { Identifier = account.UserName, Password = account.Password });
            legacy = result.Tokens!.RefreshToken;
        }

        var exchanged = await app.Client.PostJson("/auth/refresh", new { refreshToken = legacy });

        await Assert.That(exchanged.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(SetCookie(exchanged, CookieName)).IsNotNull();
        await Assert.That((await exchanged.Json()).Names()).DoesNotContain("refresh_token");
    }

    [Test]
    public async Task With_the_cookie_off_nothing_changes()
    {
        await using var app = await TestApp.StartAsync();
        var account = await Account.RegisterAsync(app);

        var response = await account.LoginAsync();

        await Assert.That(SetCookie(response, CookieName)).IsNull();
        var refreshToken = (await response.Json()).String("refresh_token");
        await Assert.That(refreshToken).IsNotNull();

        // And a cookie sent anyway is not read.
        var cookieOnly = await Refresh(app, refreshToken!);
        await Assert.That(cookieOnly.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
        await Assert.That(SetCookie(cookieOnly, CookieName)).IsNull();
    }

    [Test]
    public async Task A_token_response_is_never_cached()
    {
        await using var app = await StartWithCookieAsync();
        var account = await Account.RegisterAsync(app);

        var response = await account.LoginAsync();

        await Assert.That(response.Headers.CacheControl?.NoStore).IsTrue();
    }

    [Test]
    public async Task A_path_that_misses_the_refresh_endpoint_refuses_to_start()
    {
        var refused = false;

        try
        {
            await using var app = await StartWithCookieAsync(settings => settings["LocalLogin:RefreshTokenCookie:Path"] = "/auth/refresh");
        }
        catch (Exception exception) when (exception.Message.Contains("LocalLogin:RefreshTokenCookie:Path", StringComparison.Ordinal))
        {
            refused = true;
        }

        await Assert.That(refused).IsTrue();
    }

    private static HttpRequestMessage RefreshRequest(string cookie, string? csrfHeader)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/auth/refresh") { Content = JsonContent.Create(new { }) };
        request.Headers.Add("Cookie", $"{CookieName}={cookie}");
        if (csrfHeader is not null)
            request.Headers.Add("X-Requested-With", csrfHeader);
        return request;
    }

    private static Task<HttpResponseMessage> Refresh(TestApp app, string cookie, string? csrfHeader = "XMLHttpRequest") =>
        app.Client.SendAsync(RefreshRequest(cookie, csrfHeader));

    private static string? SetCookie(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues("Set-Cookie", out var values)
            ? values.FirstOrDefault(value => value.StartsWith(name + "=", StringComparison.Ordinal))
            : null;

    private static string Value(string header) => header[(header.IndexOf('=') + 1)..header.IndexOf(';')];

    private static IReadOnlyList<string> Attributes(string header) =>
        [.. header.Split(';').Skip(1).Select(attribute => attribute.Trim().ToLowerInvariant())];

    private static bool IsExpiry(string? header) =>
        header is not null
        && Value(header).Length == 0
        && Attributes(header).Any(attribute => attribute.StartsWith("expires=thu, 01 jan 1970", StringComparison.Ordinal));
}
