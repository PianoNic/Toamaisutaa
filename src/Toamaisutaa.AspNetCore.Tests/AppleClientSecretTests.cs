using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Toamaisutaa.Abstractions;

namespace Toamaisutaa.AspNetCore.Tests;

/// <summary>The client secret Sign in with Apple takes in place of a stored string.</summary>
public class AppleClientSecretTests
{
    private const string ProviderKey = "apple";
    private const string ServicesId = "ch.example.web";

    [Test]
    public async Task The_secret_carries_the_header_and_claims_apple_documents()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var time = new MutableTimeProvider(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero));

        var secret = await Generate(time, key);
        var token = new JsonWebToken(secret);

        await Assert.That(token.Alg).IsEqualTo("ES256");
        await Assert.That(token.Kid).IsEqualTo("KEY1234567");
        await Assert.That(token.Issuer).IsEqualTo("TEAM123456");
        await Assert.That(token.GetPayloadValue<string>("aud")).IsEqualTo("https://appleid.apple.com");
        await Assert.That(token.Subject).IsEqualTo(ServicesId);
        await Assert.That(new DateTimeOffset(token.IssuedAt).ToUnixTimeSeconds()).IsEqualTo(time.Now.ToUnixTimeSeconds());
        await Assert.That(new DateTimeOffset(token.ValidTo).ToUnixTimeSeconds()).IsEqualTo(time.Now.AddDays(30).ToUnixTimeSeconds());
    }

    [Test]
    public async Task The_signature_verifies_with_the_public_key()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var secret = await Generate(new MutableTimeProvider(DateTimeOffset.UtcNow), key);

        using var publicKey = ECDsa.Create();
        publicKey.ImportSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfo(), out _);

        var verified = await new JsonWebTokenHandler().ValidateTokenAsync(secret, new TokenValidationParameters
        {
            ValidIssuer = "TEAM123456",
            ValidAudience = "https://appleid.apple.com",
            IssuerSigningKey = new ECDsaSecurityKey(publicKey) { KeyId = "KEY1234567" },
        });

        await Assert.That(verified.IsValid).IsTrue();

        // Another key does not.
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var forged = await new JsonWebTokenHandler().ValidateTokenAsync(secret, new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            IssuerSigningKey = new ECDsaSecurityKey(other) { KeyId = "KEY1234567" },
        });

        await Assert.That(forged.IsValid).IsFalse();
    }

    [Test]
    public async Task The_secret_is_reused_until_a_week_remains_and_then_made_again()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var time = new MutableTimeProvider(DateTimeOffset.UtcNow);
        var options = Options(key);
        var generator = new AppleClientSecretProvider(time);

        var first = await generator.GetClientSecretAsync(ProviderKey, options, default);

        time.Advance(TimeSpan.FromDays(22));
        var stillCached = await generator.GetClientSecretAsync(ProviderKey, options, default);

        time.Advance(TimeSpan.FromDays(2));
        var renewed = await generator.GetClientSecretAsync(ProviderKey, options, default);

        await Assert.That(stillCached).IsEqualTo(first);
        await Assert.That(renewed).IsNotEqualTo(first);

        // The renewed one is a full lifetime again, not what was left of the old.
        await Assert.That(new DateTimeOffset(new JsonWebToken(renewed!).ValidTo).ToUnixTimeSeconds())
            .IsEqualTo(time.Now.AddDays(30).ToUnixTimeSeconds());
    }

    [Test]
    public async Task A_changed_key_is_used_at_once()
    {
        using var first = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var second = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var generator = new AppleClientSecretProvider(new MutableTimeProvider(DateTimeOffset.UtcNow));

        var before = await generator.GetClientSecretAsync(ProviderKey, Options(first), default);
        var after = await generator.GetClientSecretAsync(ProviderKey, Options(second), default);

        await Assert.That(after).IsNotEqualTo(before);
    }

    [Test]
    public async Task A_provider_without_apple_settings_is_left_to_its_static_secret()
    {
        var generator = new AppleClientSecretProvider(TimeProvider.System);

        var secret = await generator.GetClientSecretAsync(ProviderKey, new ToamaisutaaExternalProviderOptions { ClientSecret = "static" }, default);

        await Assert.That(secret).IsNull();
    }

    [Test]
    public async Task A_key_pasted_with_escaped_newlines_still_signs()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var options = Options(key);
        options.Apple!.PrivateKey = options.Apple.PrivateKey!.Replace("\n", "\\n", StringComparison.Ordinal);

        var secret = await new AppleClientSecretProvider(TimeProvider.System).GetClientSecretAsync(ProviderKey, options, default);

        await Assert.That(new JsonWebToken(secret!).Alg).IsEqualTo("ES256");
    }

    private static async Task<string> Generate(TimeProvider time, ECDsa key) =>
        (await new AppleClientSecretProvider(time).GetClientSecretAsync(ProviderKey, Options(key), default))!;

    private static ToamaisutaaExternalProviderOptions Options(ECDsa key) => new()
    {
        ClientId = ServicesId,
        Apple = new ToamaisutaaAppleOptions
        {
            TeamId = "TEAM123456",
            KeyId = "KEY1234567",
            PrivateKey = key.ExportPkcs8PrivateKeyPem(),
        },
    };
}
