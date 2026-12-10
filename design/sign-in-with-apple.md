# Sign in with Apple

Issue #427.

## What differs from the other providers

1. The client secret is a JWT signed with the account's key, not a stored string.
2. `name` and `email` are only returned with `response_mode=form_post`, a cross-site POST.
3. Booleans in the ID token can be strings, and the name arrives outside the token, once.

## Decisions

**Secret generation is an extension point, with Apple built in.** `IExternalClientSecretProvider` is the
public contract; the first implementation to return a value wins, and the static `ClientSecret` is the
fallback. Apple is the only shipped implementation, driven by `Apple: { TeamId, KeyId, PrivateKey }`.
The secret lives 30 days and is renewed under 7, cached per provider key together with the inputs it
was built from, so a rotated key is used at once. Both the key and the secret stay out of logs, and
the private records holding them override `ToString`.

**form_post needed no cookie change.** Start and callback are correlated by the hash of `state` in the
request store, not by a cookie, so a cross-site POST loses nothing to `SameSite`. The CSRF argument is
the same as for GET: a state is single use and unguessable, and the code it ends in needs the
client's PKCE verifier. The POST route reads the form by hand because binding a form parameter would
require an antiforgery token that Apple's page cannot send. A provider is served by exactly one of
GET and POST, chosen by its `ResponseMode`, which keeps the other method off the surface.

**The posted name is a hint.** It is unsigned, so it only fills `DisplayName` when the token's own
claims gave nothing better than the address, is trimmed, stripped of control characters and capped.
Malformed input is ignored; the ID token already proved the sign-in.

**PKCE stays on.** Apple does not use `code_challenge`, which is harmless; the verifier is still
checked locally at `/exchange`.

**Booleans** were already read through `bool.TryParse`, which accepts the string and JSON forms. A test
now pins it.

**Scopes are filtered for Apple.** Configuration binding appends to a list's default instead of
replacing it, so a consumer's `Scopes` array always arrives with `profile` still in it. For a provider
with `Apple` set, `profile` is sent as `name` and anything but `openid`, `name` and `email` is dropped.

## Not verified here

Nothing was run against Apple itself. `openid` is requested alongside `name email` because the
library requires it; if Apple rejects that scope, drop it in `AppleClientSecretProvider.Scopes`.
