using System.Collections.Concurrent;
using System.Net;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Toamaisutaa.Abstractions;
using Toamaisutaa.OpenIdConnect;

namespace Toamaisutaa.AspNetCore.Tests;

/// <summary>
/// Counted at the message handler rather than asserted on the cache, because the call is the thing
/// an issuer's rate limiter sees.
/// </summary>
public class UserInfoCacheTests
{
    private const string RolesBody = """{"roles":["admin","staff"]}""";

    [Test]
    public async Task Two_concurrent_enrichments_for_one_subject_call_userinfo_once()
    {
        var userInfo = new CountingUserInfo(RolesBody);
        var enricher = Enricher(userInfo);

        var firstContext = Context("sub-1");
        var first = enricher.EnrichAsync(firstContext);

        await WaitUntil(() => userInfo.Calls == 1);

        var secondContext = Context("sub-1");
        var second = enricher.EnrichAsync(secondContext);

        // Without stampede protection this is 2 as soon as the second call reaches the handler.
        await Task.Delay(250);
        await Assert.That(userInfo.Calls).IsEqualTo(1);

        userInfo.Release.SetResult();
        await first;
        await second;

        await Assert.That(userInfo.Calls).IsEqualTo(1);
        await Assert.That(Roles(firstContext)).IsEquivalentTo(new[] { "admin", "staff" });
        await Assert.That(Roles(secondContext)).IsEquivalentTo(new[] { "admin", "staff" });
    }

    [Test]
    public async Task A_second_enrichment_for_one_subject_reads_the_cached_claims()
    {
        var userInfo = new CountingUserInfo(RolesBody);
        userInfo.Release.SetResult();

        var enricher = Enricher(userInfo);

        await enricher.EnrichAsync(Context("sub-1"));

        var second = Context("sub-1");
        await enricher.EnrichAsync(second);

        await Assert.That(userInfo.Calls).IsEqualTo(1);
        await Assert.That(Roles(second)).IsEquivalentTo(new[] { "admin", "staff" });
    }

    [Test]
    public async Task Two_subjects_are_cached_apart()
    {
        var userInfo = new CountingUserInfo(RolesBody);
        userInfo.Release.SetResult();

        var enricher = Enricher(userInfo);

        await enricher.EnrichAsync(Context("sub-1"));
        await enricher.EnrichAsync(Context("sub-2"));

        await Assert.That(userInfo.Calls).IsEqualTo(2);
    }

    /// <summary>Userinfo answers per grant, so groups fetched for a token with the groups scope went
    /// to a token for the same person that was never granted it.</summary>
    [Test]
    public async Task A_token_without_a_scope_is_not_served_what_one_with_it_fetched()
    {
        var userInfo = new CountingUserInfo(RolesBody);
        userInfo.Release.SetResult();

        var enricher = Enricher(userInfo);

        // One client, so only the scope tells the two apart.
        await enricher.EnrichAsync(Context("sub-1", scope: "openid groups", client: "trusted"));
        await enricher.EnrichAsync(Context("sub-1", scope: "openid", client: "trusted"));

        await Assert.That(userInfo.Calls).IsEqualTo(2);
    }

    [Test]
    public async Task A_client_is_not_served_what_another_client_fetched()
    {
        var userInfo = new CountingUserInfo(RolesBody);
        userInfo.Release.SetResult();

        var enricher = Enricher(userInfo);

        // One scope, so only the client tells the two apart.
        await enricher.EnrichAsync(Context("sub-1", scope: "openid groups", client: "trusted"));
        await enricher.EnrichAsync(Context("sub-1", scope: "openid groups", client: "integration"));

        await Assert.That(userInfo.Calls).IsEqualTo(2);
    }

    [Test]
    public async Task Two_tokens_with_the_same_grant_share_an_entry()
    {
        var userInfo = new CountingUserInfo(RolesBody);
        userInfo.Release.SetResult();

        var enricher = Enricher(userInfo);

        await enricher.EnrichAsync(Context("sub-1", scope: "openid groups", client: "trusted"));

        // Same grant in another order, on another token.
        var second = Context("sub-1", scope: "groups openid", client: "trusted");
        await enricher.EnrichAsync(second);

        await Assert.That(userInfo.Calls).IsEqualTo(1);
        await Assert.That(Roles(second)).IsEquivalentTo(new[] { "admin", "staff" });
    }

    [Test]
    public async Task A_userinfo_endpoint_answering_500_leaves_the_token_claims_deciding()
    {
        var userInfo = new CountingUserInfo(RolesBody) { Status = HttpStatusCode.InternalServerError };
        userInfo.Release.SetResult();

        var enricher = Enricher(userInfo);
        var context = Context("sub-1");

        await enricher.EnrichAsync(context);

        await Assert.That(Roles(context)).IsEmpty();
    }

    [Test]
    public async Task A_failed_userinfo_read_is_not_cached()
    {
        var userInfo = new CountingUserInfo(RolesBody) { Status = HttpStatusCode.ServiceUnavailable };
        userInfo.Release.SetResult();

        var enricher = Enricher(userInfo);

        await enricher.EnrichAsync(Context("sub-1"));
        await enricher.EnrichAsync(Context("sub-1"));

        await Assert.That(userInfo.Calls).IsEqualTo(2);
    }

    /// <summary>
    /// An exception raised inside the cache factory has to reach the handler that swallows it as the
    /// type it was thrown as.
    /// </summary>
    [Test]
    public async Task A_userinfo_endpoint_that_cannot_be_reached_leaves_the_token_claims_deciding()
    {
        var enricher = Enricher(new UnreachableUserInfo());
        var context = Context("sub-1");

        await enricher.EnrichAsync(context);

        await Assert.That(Roles(context)).IsEmpty();
    }

    [Test]
    public async Task Claims_never_reach_a_distributed_cache_by_default()
    {
        var userInfo = new CountingUserInfo(RolesBody);
        userInfo.Release.SetResult();

        var shared = new RecordingDistributedCache();
        var enricher = Enricher(userInfo, shared);

        await enricher.EnrichAsync(Context("sub-1"));

        // The write does not have to finish before the caller does, so give it the chance to happen.
        await Task.Delay(250);

        // HybridCache reads a housekeeping key of its own out of L2 whatever the entry flags say.
        await Assert.That(shared.Reads.Where(Ours)).IsEmpty();
        await Assert.That(shared.Writes.Where(Ours)).IsEmpty();
    }

    [Test]
    public async Task Opting_in_serves_a_second_instance_without_calling_userinfo()
    {
        var shared = new RecordingDistributedCache();

        var first = new CountingUserInfo(RolesBody);
        first.Release.SetResult();
        await Enricher(first, shared, Sharing("admin-api")).EnrichAsync(Context("sub-1"));

        await WaitUntil(() => shared.Writes.Any(Ours));

        var second = new CountingUserInfo(RolesBody);
        second.Release.SetResult();
        var context = Context("sub-1");

        // Its own HybridCache, so an empty first level and only the shared store between the two.
        await Enricher(second, shared, Sharing("admin-api")).EnrichAsync(context);

        await Assert.That(second.Calls).IsEqualTo(0);
        await Assert.That(Roles(context)).IsEquivalentTo(new[] { "admin", "staff" });
    }

    /// <summary>
    /// The scheme name is "Bearer" in both, so a key of scheme and subject alone would let whichever
    /// audience fetched first decide for the other.
    /// </summary>
    [Test]
    public async Task Two_audiences_against_one_issuer_do_not_share_an_entry()
    {
        var shared = new RecordingDistributedCache();

        var admin = new CountingUserInfo(RolesBody);
        admin.Release.SetResult();
        await Enricher(admin, shared, Sharing("admin-api")).EnrichAsync(Context("sub-1"));

        await WaitUntil(() => shared.Writes.Any(Ours));

        var other = new CountingUserInfo("""{"roles":["staff"]}""");
        other.Release.SetResult();
        var context = Context("sub-1");

        await Enricher(other, shared, Sharing("public-api")).EnrichAsync(context);

        await Assert.That(other.Calls).IsEqualTo(1);
        await Assert.That(Roles(context)).IsEquivalentTo(new[] { "staff" });
    }

    [Test]
    public async Task A_token_without_a_profile_gets_it_from_userinfo_but_nothing_that_vouches()
    {
        var userInfo = new CountingUserInfo(
            """{"sub":"sub-1","name":"Ada Lovelace","preferred_username":"ada","email":"ada@example.com","picture":"https://example.com/ada.png","amr":"mfa","toa_stamp":"forged"}""");
        userInfo.Release.SetResult();
        var context = Context("sub-1");

        await Enricher(userInfo).EnrichAsync(context);

        await Assert.That(context.Principal!.FindFirst("name")?.Value).IsEqualTo("Ada Lovelace");
        await Assert.That(context.Principal!.FindFirst("preferred_username")?.Value).IsEqualTo("ada");
        await Assert.That(context.Principal!.FindFirst("email")?.Value).IsEqualTo("ada@example.com");
        await Assert.That(context.Principal!.FindFirst("picture")?.Value).IsEqualTo("https://example.com/ada.png");
        await Assert.That(context.Principal!.FindFirst("amr")).IsNull();
        await Assert.That(context.Principal!.FindFirst("toa_stamp")).IsNull();
    }

    [Test]
    public async Task An_answer_about_somebody_else_is_not_used_at_all()
    {
        var userInfo = new CountingUserInfo("""{"sub":"mallory","name":"Mallory","roles":["admin"]}""");
        userInfo.Release.SetResult();
        var context = Context("sub-1");

        await Enricher(userInfo).EnrichAsync(context);

        await Assert.That(context.Principal!.FindFirst("name")).IsNull();
        await Assert.That(Roles(context)).IsEmpty();
    }

    [Test]
    public async Task An_answer_without_a_subject_gives_roles_but_no_profile()
    {
        var userInfo = new CountingUserInfo("""{"name":"Somebody","roles":["admin"]}""");
        userInfo.Release.SetResult();
        var context = Context("sub-1");

        await Enricher(userInfo).EnrichAsync(context);

        await Assert.That(Roles(context)).IsEquivalentTo(["admin"]);
        await Assert.That(context.Principal!.FindFirst("name")).IsNull();
    }

    [Test]
    public async Task A_token_that_already_has_roles_and_a_profile_is_not_looked_up()
    {
        var userInfo = new CountingUserInfo("""{"sub":"sub-1","name":"Other"}""");
        userInfo.Release.SetResult();
        var context = Context("sub-1");
        var identity = (ClaimsIdentity)context.Principal!.Identity!;
        identity.AddClaim(new Claim("roles", "staff"));
        identity.AddClaim(new Claim("preferred_username", "ada"));

        await Enricher(userInfo).EnrichAsync(context);

        await Assert.That(userInfo.Calls).IsEqualTo(0);
        await Assert.That(context.Principal!.FindFirst("name")).IsNull();
    }

    [Test]
    public async Task With_profile_fetching_off_a_token_with_roles_is_not_looked_up()
    {
        var userInfo = new CountingUserInfo("""{"sub":"sub-1","name":"Ada"}""");
        userInfo.Release.SetResult();
        var context = Context("sub-1");
        ((ClaimsIdentity)context.Principal!.Identity!).AddClaim(new Claim("roles", "staff"));

        await Enricher(userInfo, settings: new ToamaisutaaOidcOptions { FetchProfileFromUserInfo = false }).EnrichAsync(context);

        await Assert.That(userInfo.Calls).IsEqualTo(0);
    }

    [Test]
    public async Task An_oversized_answer_is_not_read_and_the_token_stands_on_its_own()
    {
        var userInfo = new CountingUserInfo($$"""{"sub":"sub-1","name":"{{new string('a', UserInfoClaimsEnricher.MaxUserInfoBytes)}}"}""");
        userInfo.Release.SetResult();
        var context = Context("sub-1");

        await Enricher(userInfo).EnrichAsync(context);

        await Assert.That(context.Principal!.FindFirst("name")).IsNull();
    }

    private static UserInfoClaimsEnricher Enricher(
        HttpMessageHandler handler,
        IDistributedCache? distributed = null,
        ToamaisutaaOidcOptions? settings = null)
    {
        var services = new ServiceCollection();

        if (distributed is not null)
            services.AddSingleton(distributed);

        var cache = services
            .AddHybridCache()
            .Services
            .BuildServiceProvider()
            .GetRequiredService<HybridCache>();

        return new UserInfoClaimsEnricher(
            Options.Create(settings ?? new ToamaisutaaOidcOptions()),
            Options.Create(new ToamaisutaaLocalLoginOptions()),
            Options.Create(new ToamaisutaaProvisioningOptions()),
            new OneHandlerFactory(handler),
            cache,
            NullLoggerFactory.Instance);
    }

    private static bool Ours(string key) => key.StartsWith("toamaisutaa:userinfo:", StringComparison.Ordinal);

    private static ToamaisutaaOidcOptions Sharing(string audience) => new()
    {
        Authority = "https://issuer.test",
        ClientId = audience,
        ShareUserInfoCacheAcrossInstances = true,
    };

    private static TokenValidatedContext Context(string subject, string? scope = null, string? client = null)
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers.Authorization = $"Bearer token-for-{subject}-{client}-{scope}";

        List<Claim> claims = [new Claim("sub", subject)];

        if (scope is not null)
            claims.Add(new Claim("scope", scope));

        if (client is not null)
            claims.Add(new Claim("azp", client));

        var options = new JwtBearerOptions
        {
            Configuration = new OpenIdConnectConfiguration { UserInfoEndpoint = "https://issuer.test/userinfo" },
        };

        var scheme = new AuthenticationScheme(
            JwtBearerDefaults.AuthenticationScheme,
            displayName: null,
            handlerType: typeof(JwtBearerHandler));

        return new TokenValidatedContext(httpContext, scheme, options)
        {
            Principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "Test")),
        };
    }

    private static IEnumerable<string> Roles(TokenValidatedContext context) =>
        context.Principal!.FindAll("roles").Select(claim => claim.Value);

    private static async Task WaitUntil(Func<bool> condition)
    {
        for (var attempt = 0; attempt < 500 && !condition(); attempt++)
            await Task.Delay(10);

        await Assert.That(condition()).IsTrue();
    }

    private sealed class OneHandlerFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class CountingUserInfo(string body) : HttpMessageHandler
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public HttpStatusCode Status { get; init; } = HttpStatusCode.OK;

        /// <summary>Held closed so a second enrichment starts while the first waits, the only
        /// arrangement that tells stampede protection from a cache hit.</summary>
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _calls);
            await Release.Task.WaitAsync(cancellationToken);

            return new HttpResponseMessage(Status)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            };
        }
    }

    /// <summary>
    /// A dictionary rather than <c>AddDistributedMemoryCache()</c>, because HybridCache declines to
    /// use <c>MemoryDistributedCache</c> as a second level, so that arrangement records nothing.
    /// </summary>
    private sealed class RecordingDistributedCache : IDistributedCache
    {
        private readonly ConcurrentDictionary<string, byte[]> _entries = new(StringComparer.Ordinal);
        private readonly ConcurrentQueue<string> _reads = new();
        private readonly ConcurrentQueue<string> _writes = new();

        public IReadOnlyCollection<string> Reads => _reads;

        public IReadOnlyCollection<string> Writes => _writes;

        public byte[]? Get(string key)
        {
            _reads.Enqueue(key);

            return _entries.TryGetValue(key, out var value) ? value : null;
        }

        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) =>
            Task.FromResult(Get(key));

        public void Set(string key, byte[] value, DistributedCacheEntryOptions options)
        {
            _writes.Enqueue(key);
            _entries[key] = value;
        }

        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
        {
            Set(key, value, options);

            return Task.CompletedTask;
        }

        public void Refresh(string key)
        {
        }

        public Task RefreshAsync(string key, CancellationToken token = default) => Task.CompletedTask;

        public void Remove(string key) => _entries.TryRemove(key, out _);

        public Task RemoveAsync(string key, CancellationToken token = default)
        {
            Remove(key);

            return Task.CompletedTask;
        }
    }

    private sealed class UnreachableUserInfo : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new HttpRequestException("No such host is known.");
    }
}
