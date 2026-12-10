using Toamaisutaa.Abstractions;

namespace Toamaisutaa.AspNetCore;

/// <summary>
/// Decides whether a first sign-in through an external provider may create a new account. Register one
/// with the container to use it; with none, every sign-up the provider's settings allow goes ahead.
/// </summary>
/// <remarks>
/// Asked once, immediately before the account is created and after the ID token, <c>AllowSignUp</c> and
/// <c>RequireVerifiedEmailForSignUp</c> have all passed. Never asked for a returning user, for a first
/// sign-in that joins an existing account through <c>LinkByVerifiedEmail</c>, or when a signed-in user
/// links a provider.
/// </remarks>
public interface IExternalSignUpGate
{
    /// <param name="context">The callback request, for what the host decides on, such as the caller's address.</param>
    /// <param name="providerKey">The key of the provider the user signed in with.</param>
    /// <param name="profile">What the validated ID token says: address, whether the provider verified it, and name.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    ValueTask<ExternalSignUpDecision> DecideAsync(
        Microsoft.AspNetCore.Http.HttpContext context,
        string providerKey,
        ExternalUserProfile profile,
        CancellationToken cancellationToken);
}

/// <summary>Allow, or refuse with a message a person can read.</summary>
public readonly record struct ExternalSignUpDecision
{
    /// <summary>The message for the person who was refused. Null when allowed.</summary>
    public string? Message { get; private init; }

    public bool Allowed => Message is null;

    public static ExternalSignUpDecision Allow() => default;

    /// <param name="message">
    /// Plain and user-facing. It reaches the client as <c>error_description</c> beside
    /// <c>error=sign_up_refused</c>, so keep it short and free of anything internal.
    /// </param>
    public static ExternalSignUpDecision Deny(string message)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(message);
        return new ExternalSignUpDecision { Message = message };
    }
}
