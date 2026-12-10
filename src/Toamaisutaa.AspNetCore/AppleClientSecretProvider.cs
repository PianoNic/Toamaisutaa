using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Toamaisutaa.Abstractions;

namespace Toamaisutaa.AspNetCore;

/// <summary>
/// Builds the client secret Sign in with Apple wants in place of a stored string: an ES256 JWT signed with
/// the account's .p8 key. Apple accepts one for at most six months, so it is made for 30 days and made
/// again once under 7 remain, which keeps a long-running process from ever presenting one near its end.
/// </summary>
internal sealed class AppleClientSecretProvider(TimeProvider timeProvider) : IExternalClientSecretProvider
{
    internal const string Audience = "https://appleid.apple.com";
    internal static readonly TimeSpan Lifetime = TimeSpan.FromDays(30);
    internal static readonly TimeSpan RenewWithin = TimeSpan.FromDays(7);

    private readonly ConcurrentDictionary<string, Cached> _cache = new(StringComparer.Ordinal);

    public ValueTask<string?> GetClientSecretAsync(
        string providerKey,
        ToamaisutaaExternalProviderOptions provider,
        CancellationToken cancellationToken)
    {
        if (provider.Apple is not { } apple)
            return ValueTask.FromResult<string?>(null);

        var now = timeProvider.GetUtcNow();
        var inputs = new Inputs(apple.TeamId!, apple.KeyId!, provider.ClientId!, apple.PrivateKey!);

        // Keyed on the inputs too, so a rotated key in reloaded configuration is picked up at once.
        if (_cache.TryGetValue(providerKey, out var cached) && cached.Inputs == inputs && cached.ExpiresAt - now > RenewWithin)
            return ValueTask.FromResult<string?>(cached.Secret);

        var expiresAt = now + Lifetime;
        var secret = Create(inputs, now, expiresAt);

        _cache[providerKey] = new Cached(inputs, secret, expiresAt);
        return ValueTask.FromResult<string?>(secret);
    }

    private static string Create(Inputs inputs, DateTimeOffset issuedAt, DateTimeOffset expiresAt)
    {
        using var key = ECDsa.Create();
        key.ImportFromPem(NormalizePem(inputs.PrivateKey));

        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = inputs.TeamId,
            Audience = Audience,
            IssuedAt = issuedAt.UtcDateTime,
            Expires = expiresAt.UtcDateTime,
            Claims = new Dictionary<string, object> { ["sub"] = inputs.ClientId },
            SigningCredentials = new SigningCredentials(new ECDsaSecurityKey(key) { KeyId = inputs.KeyId }, SecurityAlgorithms.EcdsaSha256)
            {
                // Otherwise the factory keeps a signer over a key that is disposed on the way out.
                CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false },
            },
        });
    }

    /// <summary>
    /// What Apple understands of a provider's scopes: <c>openid</c>, <c>name</c> and <c>email</c>. The
    /// standard <c>profile</c> asks for the name, so it is sent as <c>name</c> and the defaults work
    /// unchanged. Anything else is dropped rather than sent to be refused with invalid_scope; configuration
    /// binding appends to the default list, so a consumer's list never loses <c>profile</c>.
    /// </summary>
    internal static IEnumerable<string> Scopes(IEnumerable<string> configured) =>
        configured
            .Select(scope => scope == "profile" ? "name" : scope)
            .Where(scope => scope is "openid" or "name" or "email")
            .Distinct(StringComparer.Ordinal);

    /// <summary>Whether the text is a PEM key this can sign with. Never reports what was in it.</summary>
    internal static bool IsUsableKey(string pem)
    {
        try
        {
            using var key = ECDsa.Create();
            key.ImportFromPem(NormalizePem(pem));

            return key.KeySize == 256;
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException)
        {
            return false;
        }
    }

    private static string NormalizePem(string pem) => pem.Replace("\\n", "\n", StringComparison.Ordinal);

    // ToString is overridden because a record prints every member, and these are credentials.
    private sealed record Inputs(string TeamId, string KeyId, string ClientId, string PrivateKey)
    {
        public override string ToString() => nameof(Inputs);
    }

    private sealed record Cached(Inputs Inputs, string Secret, DateTimeOffset ExpiresAt)
    {
        public override string ToString() => nameof(Cached);
    }
}
