namespace Toamaisutaa.Abstractions;

/// <summary>
/// Produces the client secret sent to a provider's token endpoint, for providers whose secret is computed
/// rather than stored. Register any number; for each sign-in the first to return a value is used, and
/// when none does the provider's <see cref="ToamaisutaaExternalProviderOptions.ClientSecret"/> is.
/// </summary>
/// <remarks>
/// Called on every code exchange, so cache what is expensive. The value is a credential: never log it.
/// Sign in with Apple is handled by a built-in implementation, driven by
/// <see cref="ToamaisutaaExternalProviderOptions.Apple"/>.
/// </remarks>
public interface IExternalClientSecretProvider
{
    /// <summary>The secret for this provider, or null when this implementation does not handle it.</summary>
    ValueTask<string?> GetClientSecretAsync(
        string providerKey,
        ToamaisutaaExternalProviderOptions provider,
        CancellationToken cancellationToken);
}
