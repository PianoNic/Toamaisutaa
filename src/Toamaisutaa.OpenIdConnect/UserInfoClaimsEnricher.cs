using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Toamaisutaa.Abstractions;
using Toamaisutaa.Core;

namespace Toamaisutaa.OpenIdConnect;

/// <summary>
/// Pocket ID, Okta and Entra leave groups out of the access token, so without userinfo those
/// deployments could never satisfy a role requirement.
/// </summary>
/// <remarks>
/// <see cref="HybridCache"/> joins the concurrent requests a cold page load fires with one token into
/// one userinfo call.
/// </remarks>
internal sealed class UserInfoClaimsEnricher(
    IOptions<ToamaisutaaOidcOptions> options,
    IOptions<ToamaisutaaLocalLoginOptions> localLogin,
    IOptions<ToamaisutaaProvisioningOptions> provisioning,
    IHttpClientFactory httpClientFactory,
    HybridCache cache,
    ILoggerFactory loggerFactory)
{
    private readonly ILogger _logger = loggerFactory.CreateLogger("Toamaisutaa.Auth");

    /// <summary>A userinfo answer is a handful of claims; anything this large is not one, and is not read into memory.</summary>
    internal const int MaxUserInfoBytes = 64 * 1024;

    /// <summary>
    /// The profile claims taken from userinfo: the ones the claims mapper reads, plus the name parts and email_verified.
    /// Nothing that vouches for anything (amr, acr, toa_*): those must come from the token the issuer signed.
    /// </summary>
    private string[] ProfileClaimTypes
    {
        get
        {
            var names = provisioning.Value.ClaimNames;
            return [names.UserName, names.Email, names.DisplayName, names.Picture, "email_verified", "given_name", "family_name"];
        }
    }

    /// <summary>The claims whose presence means the token already describes the user.</summary>
    private string[] IdentifyingClaimTypes
    {
        get
        {
            var names = provisioning.Value.ClaimNames;
            return [names.UserName, names.Email, names.DisplayName];
        }
    }

    public async Task EnrichAsync(TokenValidatedContext context)
    {
        var settings = options.Value;

        // Never send a locally signed token to the identity provider, which would hand it a local credential.
        // Read off the base type: under UseSecurityTokenValidators the token is a JwtSecurityToken.
        if (string.Equals(context.SecurityToken?.Issuer, localLogin.Value.Issuer, StringComparison.Ordinal))
            return;

        var profileTypes = settings.FetchProfileFromUserInfo ? IdentifyingClaimTypes : null;
        if (!UserInfoDecision.ShouldFetch(settings.FetchClaimsFromUserInfo, context.Principal, settings.RoleClaim, profileTypes))
            return;

        if (context.Principal?.Identity is not ClaimsIdentity identity)
            return;

        var accessToken = ReadAccessToken(context);
        if (accessToken is null)
            return;

        try
        {
            var claims = await FetchAsync(context, accessToken, context.HttpContext.RequestAborted);

            // OIDC Core 5.3.2: an answer about somebody else must not be used at all.
            var tokenSubject = context.Principal.FindFirst("sub")?.Value ?? context.Principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
            var answerSubject = claims.FirstOrDefault(claim => claim.Type == "sub")?.Value;
            if (answerSubject is not null && !string.Equals(answerSubject, tokenSubject, StringComparison.Ordinal))
            {
                _logger.LogWarning("userinfo answered for a different subject; deciding on the token's own claims.");
                return;
            }

            // The role claim, which is what userinfo is fetched for. A toa_2fa_at, amr or toa_stamp among the rest
            // would vouch for things the provider never checked, so nothing else is taken over blindly.
            foreach (var claim in claims)
            {
                if (string.Equals(claim.Type, settings.RoleClaim, StringComparison.Ordinal) && !identity.HasClaim(claim.Type, claim.Value))
                    identity.AddClaim(new Claim(claim.Type, claim.Value));
            }

            // And the profile, when the token has none: only the listed types, only types the token doesn't carry,
            // and only from an answer that names this subject (a role-only answer may omit sub; a profile may not).
            if (profileTypes is not null && answerSubject is not null && !UserInfoDecision.HasAny(context.Principal, profileTypes))
            {
                foreach (var type in ProfileClaimTypes.Distinct(StringComparer.Ordinal))
                {
                    if (identity.HasClaim(claim => claim.Type == type))
                        continue;
                    if (claims.FirstOrDefault(claim => claim.Type == type && !string.IsNullOrWhiteSpace(claim.Value)) is { } found)
                        identity.AddClaim(new Claim(type, found.Value));
                }
            }
        }
        catch (UserInfoUnavailableException)
        {
            // Thrown rather than returned empty, because an empty set would be cached as "no groups".
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or JsonException or InvalidOperationException)
        {
            // A userinfo endpoint that is down must not turn a valid login into a 500.
            _logger.LogWarning(exception, "Could not read userinfo; deciding on the token's own claims.");
        }
    }

    private async Task<UserInfoClaim[]> FetchAsync(
        TokenValidatedContext context,
        string accessToken,
        CancellationToken cancellationToken)
    {
        var endpoint = await EndpointAsync(context, cancellationToken);
        if (endpoint is null)
        {
            _logger.LogWarning("The issuer publishes no userinfo endpoint, so roles must come from the token itself.");
            return [];
        }

        var settings = options.Value;
        var duration = settings.UserInfoCacheDuration;

        return await cache.GetOrCreateAsync(
            CacheKey(settings, context, accessToken),
            (Enricher: this, Endpoint: endpoint, AccessToken: accessToken),
            static (state, cancellation) => state.Enricher.ReadAsync(state.Endpoint, state.AccessToken, cancellation),
            new HybridCacheEntryOptions
            {
                Expiration = duration,
                LocalCacheExpiration = duration,
                Flags = settings.ShareUserInfoCacheAcrossInstances
                    ? HybridCacheEntryFlags.None
                    : HybridCacheEntryFlags.DisableDistributedCache,
            },
            cancellationToken: cancellationToken);
    }

    private async ValueTask<UserInfoClaim[]> ReadAsync(string endpoint, string accessToken, CancellationToken cancellationToken)
    {
        var http = httpClientFactory.CreateClient(ToamaisutaaDefaults.UserInfoHttpClientName);

        using var request = new HttpRequestMessage(HttpMethod.Get, endpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);

        if (!response.IsSuccessStatusCode)
        {
            _logger.LogWarning("userinfo answered {Status}; deciding on the token's own claims.", (int)response.StatusCode);
            throw new UserInfoUnavailableException();
        }

        var claims = ClaimsJsonFlattener.Parse(await ReadCappedAsync(response.Content, cancellationToken));

        return [.. claims.Select(claim => new UserInfoClaim(claim.Type, claim.Value))];
    }

    /// <summary>
    /// Reads at most <see cref="MaxUserInfoBytes"/>, decompressed, so a hostile or broken endpoint can't fill memory.
    /// Too large is treated as unavailable, which is not cached.
    /// </summary>
    private async Task<string> ReadCappedAsync(HttpContent content, CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength > MaxUserInfoBytes)
        {
            _logger.LogWarning("userinfo answered with more than {Limit} bytes; deciding on the token's own claims.", MaxUserInfoBytes);
            throw new UserInfoUnavailableException();
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken);
        var buffer = new byte[MaxUserInfoBytes + 1];
        var total = 0;
        int read;
        while (total < buffer.Length && (read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken)) > 0)
            total += read;
        if (total > MaxUserInfoBytes)
        {
            _logger.LogWarning("userinfo answered with more than {Limit} bytes; deciding on the token's own claims.", MaxUserInfoBytes);
            throw new UserInfoUnavailableException();
        }

        return Encoding.UTF8.GetString(buffer, 0, total);
    }

    /// <summary>
    /// Never keyed on a 32-bit hash code, which would let one caller's roles be served to another.
    /// Shared across a subject's tokens only when they were granted the same scopes by the same
    /// client, because userinfo answers per grant: a token without a groups scope must not be handed
    /// groups fetched with one that had it.
    /// </summary>
    private static string CacheKey(ToamaisutaaOidcOptions settings, TokenValidatedContext context, string accessToken)
    {
        var scope = ScopeDigest(settings);

        var subject = context.Principal?.FindFirst("sub")?.Value
            ?? context.Principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value;

        if (subject is not null && GrantDigest(context.Principal!) is { } grant)
            return $"toamaisutaa:userinfo:{context.Scheme.Name}:{scope}:sub:{subject}:{grant}";

        var digest = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(accessToken)));
        return $"toamaisutaa:userinfo:{context.Scheme.Name}:{scope}:tok:{digest}";
    }

    /// <summary>
    /// Without the issuer and audiences in the key, two services sharing one distributed cache would
    /// serve each other's claims for the same subject.
    /// </summary>
    private static string ScopeDigest(ToamaisutaaOidcOptions settings)
    {
        var audiences = settings.ValidAudiences.Count > 0
            ? string.Join(',', settings.ValidAudiences.Order(StringComparer.Ordinal))
            : settings.ClientId;

        var identity = $"{settings.Authority}\n{audiences}";

        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(identity)));
    }

    /// <summary>Null when the token names no scopes, which leaves nothing to share a key on.</summary>
    private static string? GrantDigest(ClaimsPrincipal principal)
    {
        var scopes = principal.FindAll("scope").Concat(principal.FindAll("scp"))
            .SelectMany(claim => claim.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .ToList();

        if (scopes.Count == 0)
            return null;

        var client = principal.FindFirst("azp")?.Value ?? principal.FindFirst("client_id")?.Value ?? string.Empty;
        var grant = $"{client}\n{string.Join(' ', scopes)}";

        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(grant)));
    }

    private static async Task<string?> EndpointAsync(TokenValidatedContext context, CancellationToken cancellationToken)
    {
        if (context.Options.ConfigurationManager is null)
            return context.Options.Configuration?.UserInfoEndpoint;

        var configuration = await context.Options.ConfigurationManager.GetConfigurationAsync(cancellationToken);
        return configuration.UserInfoEndpoint;
    }

    /// <summary>Prefers the validated token over the header, so a query-string token works too.</summary>
    private static string? ReadAccessToken(TokenValidatedContext context)
    {
        if (context.SecurityToken is JsonWebToken jsonWebToken && !string.IsNullOrEmpty(jsonWebToken.EncodedToken))
            return jsonWebToken.EncodedToken;

        var header = context.HttpContext.Request.Headers.Authorization.ToString();

        return header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
            ? header["Bearer ".Length..].Trim()
            : null;
    }

    private sealed class UserInfoUnavailableException : Exception;
}
