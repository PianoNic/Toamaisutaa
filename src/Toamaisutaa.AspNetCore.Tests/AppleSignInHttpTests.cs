using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Toamaisutaa.Abstractions;

namespace Toamaisutaa.AspNetCore.Tests;

/// <summary>
/// Sign in with Apple's differences, driven the way a browser drives them: a generated client secret,
/// an answer that arrives as a cross-site form POST, and tokens whose booleans are strings.
/// </summary>
public class AppleSignInHttpTests
{
    private const string Apple = "apple";
    private const string ReturnUrl = "https://app.test/auth/callback";
    private const string TeamId = "TEAM123456";
    private const string KeyId = "KEY1234567";

    [Test]
    public async Task The_authorization_request_asks_for_a_form_post()
    {
        await using var app = await StartAsync(Idp(out _, out _));

        var start = await app.Client.GetAsync(StartPath(NewVerifier()));

        await Assert.That(start.StatusCode).IsEqualTo(HttpStatusCode.Redirect);
        var query = QueryHelpers.ParseQuery(start.Headers.Location!.Query);

        await Assert.That(query["response_mode"].ToString()).IsEqualTo("form_post");

        // The default profile scope reaches Apple as name, and nothing Apple would refuse goes out.
        await Assert.That(query["scope"].ToString()).IsEqualTo("openid name email");
    }

    [Test]
    public async Task A_form_post_answer_signs_in_and_redirects_with_a_303()
    {
        var idp = Idp(out var publicKey, out _);
        await using var app = await StartAsync(idp);
        var verifier = NewVerifier();

        var response = await PostAnswerAsync(app, idp, verifier, new Person("apple-sub-1", "ada@example.com", Name: null, StringBooleans: true));

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.SeeOther);
        await Assert.That(response.Headers.Location!.GetLeftPart(UriPartial.Path)).IsEqualTo(ReturnUrl);

        var code = QueryHelpers.ParseQuery(response.Headers.Location.Query)["code"].ToString();
        var exchange = await app.Client.PostJson("/auth/external/exchange", new { code, codeVerifier = verifier });

        await Assert.That(exchange.StatusCode).IsEqualTo(HttpStatusCode.OK);

        // The provider was given a secret it could verify against the account's public key.
        await Assert.That(idp.TokenRequests.Single()["client_secret"]).IsNotEmpty();
        await Assert.That(publicKey).IsNotNull();
    }

    [Test]
    public async Task The_start_response_sets_no_cookie_because_the_sign_in_is_found_by_its_state()
    {
        await using var app = await StartAsync(Idp(out _, out _));

        var start = await app.Client.GetAsync(StartPath(NewVerifier()));

        await Assert.That(start.Headers.Contains("Set-Cookie")).IsFalse();
    }

    [Test]
    public async Task A_posted_answer_is_accepted_once()
    {
        var idp = Idp(out _, out _);
        await using var app = await StartAsync(idp);
        var form = await AuthorizedFormAsync(app, idp, new Person("apple-sub-1", "ada@example.com", StringBooleans: true));

        var first = await app.Client.PostAsync($"/auth/external/{Apple}/callback", new FormUrlEncodedContent(form));
        var replay = await app.Client.PostAsync($"/auth/external/{Apple}/callback", new FormUrlEncodedContent(form));

        await Assert.That(first.StatusCode).IsEqualTo(HttpStatusCode.SeeOther);
        await Assert.That(replay.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
        await Assert.That(replay.Headers.Location).IsNull();
    }

    [Test]
    public async Task A_posted_answer_with_a_forged_state_is_refused()
    {
        await using var app = await StartAsync(Idp(out _, out _));

        var response = await app.Client.PostAsync(
            $"/auth/external/{Apple}/callback",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["code"] = "anything", ["state"] = "made-up" }));

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
        await Assert.That(response.Headers.Location).IsNull();
    }

    [Test]
    public async Task A_post_that_is_not_a_form_is_refused()
    {
        await using var app = await StartAsync(Idp(out _, out _));

        var response = await app.Client.PostAsync(
            $"/auth/external/{Apple}/callback",
            new StringContent("{\"code\":\"x\",\"state\":\"y\"}", Encoding.UTF8, "application/json"));

        // Routing refuses it before the handler, as a 415 the fallback policy turns into a 401.
        await Assert.That(response.StatusCode).IsNotEqualTo(HttpStatusCode.SeeOther);
        await Assert.That(response.Headers.Location).IsNull();
    }

    [Test]
    public async Task A_form_post_provider_does_not_answer_a_get_and_a_query_provider_does_not_answer_a_post()
    {
        var idp = Idp(out _, out _);
        await using var app = await StartAsync(idp);

        var get = await app.Client.GetAsync($"/auth/external/{Apple}/callback?code=x&state=y");
        var post = await app.Client.PostAsync(
            "/auth/external/plain/callback",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["code"] = "x", ["state"] = "y" }));

        await Assert.That(get.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
        await Assert.That(post.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
    }

    [Test]
    public async Task A_provider_error_arrives_by_post_and_is_passed_on()
    {
        var idp = Idp(out _, out _);
        await using var app = await StartAsync(idp);

        var start = await app.Client.GetAsync(StartPath(NewVerifier()));
        var state = QueryHelpers.ParseQuery(start.Headers.Location!.Query)["state"].ToString();

        var response = await app.Client.PostAsync(
            $"/auth/external/{Apple}/callback",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["error"] = "user_cancelled_authorize", ["state"] = state }));

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.SeeOther);
        await Assert.That(QueryHelpers.ParseQuery(response.Headers.Location!.Query)["error"].ToString()).IsEqualTo("external_login_failed");
    }

    [Test]
    public async Task The_name_in_the_first_post_becomes_the_display_name_and_never_the_address()
    {
        var idp = Idp(out _, out _);
        await using var app = await StartAsync(idp);

        const string user = "{\"name\":{\"firstName\":\"Ada\",\"lastName\":\"Lovelace\"},\"email\":\"someone.else@example.com\"}";
        await PostAnswerAsync(app, idp, NewVerifier(), new Person("apple-sub-1", "ada@example.com", StringBooleans: true), user);

        await using var scope = app.Services.CreateAsyncScope();
        var created = await scope.ServiceProvider.GetRequiredService<IUserStore>().FindByEmailAsync("ada@example.com");

        await Assert.That(created).IsNotNull();
        await Assert.That(created!.DisplayName).IsEqualTo("Ada Lovelace");
        await Assert.That(await scope.ServiceProvider.GetRequiredService<IUserStore>().FindByEmailAsync("someone.else@example.com")).IsNull();
    }

    [Test]
    public async Task A_malformed_user_field_is_ignored_and_the_sign_in_still_works()
    {
        var idp = Idp(out _, out _);
        await using var app = await StartAsync(idp);

        var response = await PostAnswerAsync(app, idp, NewVerifier(), new Person("apple-sub-1", "ada@example.com", StringBooleans: true), "{not json");

        await Assert.That(QueryHelpers.ParseQuery(response.Headers.Location!.Query)["code"].ToString()).IsNotEmpty();
    }

    [Test]
    public async Task String_booleans_count_as_true_for_sign_up_and_as_false_when_they_say_so()
    {
        var idp = Idp(out _, out _);
        await using var app = await StartAsync(idp, settings => settings[$"ExternalLogin:Providers:{Apple}:RequireVerifiedEmailForSignUp"] = "true");

        var verified = await PostAnswerAsync(app, idp, NewVerifier(), new Person("apple-sub-1", "ada@example.com", EmailVerified: true, StringBooleans: true));
        var unverified = await PostAnswerAsync(app, idp, NewVerifier(), new Person("apple-sub-2", "bob@example.com", EmailVerified: false, StringBooleans: true));

        await Assert.That(QueryHelpers.ParseQuery(verified.Headers.Location!.Query)["code"].ToString()).IsNotEmpty();
        await Assert.That(QueryHelpers.ParseQuery(unverified.Headers.Location!.Query)["error"].ToString()).IsEqualTo("email_not_verified");
    }

    [Test]
    public async Task Startup_refuses_incomplete_apple_settings()
    {
        var started = async () =>
        {
            await using var app = await StartAsync(Idp(out _, out _), settings =>
            {
                settings.Remove($"ExternalLogin:Providers:{Apple}:Apple:TeamId");
                settings[$"ExternalLogin:Providers:{Apple}:Apple:PrivateKey"] = "not a key";
                settings[$"ExternalLogin:Providers:{Apple}:ClientSecret"] = "also-set";
                settings[$"ExternalLogin:Providers:{Apple}:ResponseMode"] = "Query";
            });
        };

        var thrown = await Assert.That(started).Throws<InvalidOperationException>();

        await Assert.That(thrown!.Message).Contains("Apple:TeamId is not set");
        await Assert.That(thrown.Message).Contains("not a PEM-encoded P-256 private key");
        await Assert.That(thrown.Message).Contains("ClientSecret and");
        await Assert.That(thrown.Message).DoesNotContain("not a key");
    }

    [Test]
    public async Task Startup_asks_for_form_post_when_apple_is_asked_for_the_name_and_email()
    {
        var started = async () =>
        {
            await using var app = await StartAsync(Idp(out _, out _), settings => settings[$"ExternalLogin:Providers:{Apple}:ResponseMode"] = "Query");
        };

        var thrown = await Assert.That(started).Throws<InvalidOperationException>();
        await Assert.That(thrown!.Message).Contains("ResponseMode must be FormPost");
    }

    /// <summary>A provider that checks the secret is a JWT signed by the account's key, as Apple does.</summary>
    private static FakeIdentityProvider Idp(out ECDsa publicKey, out string privatePem)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        privatePem = key.ExportPkcs8PrivateKeyPem();
        publicKey = key;
        Pem = privatePem;

        var verifying = new ECDsaSecurityKey(key) { KeyId = KeyId };

        return new FakeIdentityProvider
        {
            RequiredResponseMode = "form_post",
            AcceptSecret = secret => secret is not null
                && new JsonWebTokenHandler().ValidateTokenAsync(secret, new TokenValidationParameters
                {
                    ValidIssuer = TeamId,
                    ValidAudience = "https://appleid.apple.com",
                    IssuerSigningKey = verifying,
                }).GetAwaiter().GetResult() is { IsValid: true } valid
                && valid.SecurityToken is JsonWebToken { Subject: FakeIdentityProvider.ClientId },
        };
    }

    // Set by Idp, read by StartAsync, so one test builds one key.
    [ThreadStatic]
    private static string? Pem;

    private static Task<TestApp> StartAsync(FakeIdentityProvider idp, Action<Dictionary<string, string?>>? configure = null) =>
        TestApp.StartAsync(
            configure: settings =>
            {
                foreach (var key in new[] { Apple, "plain" })
                {
                    settings[$"ExternalLogin:Providers:{key}:Authority"] = FakeIdentityProvider.Authority;
                    settings[$"ExternalLogin:Providers:{key}:ClientId"] = FakeIdentityProvider.ClientId;
                    settings[$"ExternalLogin:Providers:{key}:AllowSignUp"] = "true";
                }

                settings["ExternalLogin:Providers:plain:ClientSecret"] = FakeIdentityProvider.ClientSecret;

                settings[$"ExternalLogin:Providers:{Apple}:Apple:TeamId"] = TeamId;
                settings[$"ExternalLogin:Providers:{Apple}:Apple:KeyId"] = KeyId;
                settings[$"ExternalLogin:Providers:{Apple}:Apple:PrivateKey"] = Pem;
                settings[$"ExternalLogin:Providers:{Apple}:ResponseMode"] = "FormPost";
                settings["ExternalLogin:AllowedReturnUrls:0"] = ReturnUrl;

                configure?.Invoke(settings);
            },
            configureServices: services =>
                services.AddHttpClient(ToamaisutaaDefaults.ExternalLoginHttpClientName).ConfigurePrimaryHttpMessageHandler(() => idp));

    /// <summary>The fields Apple's page would post, for a person who has just signed in there.</summary>
    private static async Task<Dictionary<string, string>> AuthorizedFormAsync(TestApp app, FakeIdentityProvider idp, Person person, string? verifier = null, string? user = null)
    {
        var start = await app.Client.GetAsync(StartPath(verifier ?? NewVerifier()));

        if (start.StatusCode != HttpStatusCode.Redirect)
            throw new InvalidOperationException($"Start failed: {start.StatusCode} {await start.Content.ReadAsStringAsync()}");

        var answer = new Uri(idp.Authorize(start.Headers.Location!.ToString(), person));
        var query = QueryHelpers.ParseQuery(answer.Query);
        var form = new Dictionary<string, string> { ["code"] = query["code"].ToString(), ["state"] = query["state"].ToString() };

        if (user is not null)
            form["user"] = user;

        return form;
    }

    private static async Task<HttpResponseMessage> PostAnswerAsync(TestApp app, FakeIdentityProvider idp, string verifier, Person person, string? user = null) =>
        await app.Client.PostAsync(
            $"/auth/external/{Apple}/callback",
            new FormUrlEncodedContent(await AuthorizedFormAsync(app, idp, person, verifier, user)));

    private static string StartPath(string verifier) =>
        QueryHelpers.AddQueryString($"/auth/external/{Apple}/start", new Dictionary<string, string?>
        {
            ["returnUrl"] = ReturnUrl,
            ["codeChallenge"] = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))),
            ["codeChallengeMethod"] = "S256",
        });

    private static string NewVerifier() => Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
}
