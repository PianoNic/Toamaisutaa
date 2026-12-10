# Sign in with Apple

Apple is an [external provider](/external-login) with three differences, all handled by
configuration: its client secret is a JWT generated from a private key, it answers by form POST, and
it only tells you the user's name once.

## Configuration

```json
{
  "ExternalLogin": {
    "Providers": {
      "apple": {
        "DisplayName": "Apple",
        "Authority": "https://appleid.apple.com",
        "ClientId": "ch.example.web",
        "ResponseMode": "FormPost",
        "AllowSignUp": true,
        "Apple": {
          "TeamId": "ABCDE12345",
          "KeyId": "FGHIJ67890",
          "PrivateKey": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"
        }
      }
    },
    "AllowedReturnUrls": [ "https://app.example.com/auth/callback" ]
  }
}
```

Keep `Apple:PrivateKey` in a secret store or environment variable, never in a committed file. The
whole text of the `.p8` file is the value; `\n` written as two characters is accepted for a line break.

| Value | Where it comes from |
|---|---|
| `ClientId` | The **Services ID** (not the App ID), created under Identifiers in the Apple Developer account |
| `Apple:TeamId` | Membership, the 10-character Team ID |
| `Apple:KeyId` | The key you created under Keys with Sign in with Apple enabled |
| `Apple:PrivateKey` | The `AuthKey_<KeyId>.p8` file, downloadable once |

In the Services ID's Sign in with Apple configuration, add your domain and this **Return URL**:

```
<CallbackBaseUrl><LocalLogin:EndpointPrefix>/external/apple/callback
```

for example `https://api.example.com/auth/external/apple/callback`. Apple requires https and does
not accept `localhost`, so test through a tunnel and set `ExternalLogin:CallbackBaseUrl` to it.

## The client secret

Apple's client secret is an ES256 JWT, valid for at most six months. Toamaisutaa signs one from the
key for 30 days, caches it, and makes a fresh one when fewer than 7 days remain, so nothing needs
renewing by hand and no secret ever goes in configuration. Changing the key or any of the three
values takes effect on the next sign-in. The key and the secret are never logged.

The same hook is open to any provider with a computed secret: register an
`IExternalClientSecretProvider`, and for each code exchange the first one that returns a value is
used. When none does, the provider's `ClientSecret` is.

## Startup checks

The host refuses to start, with a plain message, when `TeamId`, `KeyId` or `PrivateKey` is missing,
when the key is not a P-256 PEM key, when `ClientSecret` is set beside `Apple`, or when `ResponseMode` is not `FormPost`
while `name` or `email` is requested, which the default scopes do.

## Scopes

Leave `Scopes` alone. Apple supports `openid`, `name` and `email`, so the default `profile` is sent
as `name` and anything else is dropped rather than sent to be refused with `invalid_scope`.

## Form POST

Apple only returns the `name` and `email` scopes by posting a form to the callback from
`appleid.apple.com`, a cross-site request. With `ResponseMode: FormPost` the authorization request
carries `response_mode=form_post` and the callback accepts `POST` with `code`, `state`, `error` and
`user`, and answers with a `303` to your return URL. That provider's callback no longer answers `GET`,
and a provider left on `Query` does not answer `POST`.

No cookie is involved at any point: a sign-in is found by the hash of its single-use `state`, so there
is no `SameSite` setting for a cross-site POST to lose. A forged POST needs a `state` that only the
browser that began the sign-in holds, and the code it ends in is useless without the PKCE verifier the
client kept. Apple ignores `code_challenge` on its own side, which is harmless: the verifier is still
required here, at the exchange.

## What Apple's tokens look like

- `email_verified` and `is_private_email` can arrive as the strings `"true"` and `"false"`. Both
  forms are read.
- A hidden address (`...@privaterelay.appleid.com`) is a normal verified address. Mail to it reaches
  the user, so `RequireVerifiedEmailForSignUp` and `TrustEmailVerified` treat it like any other.
- The user's name is sent only in the first authorization, in the posted `user` field, and is not
  signed. It becomes the display name of a new account when the token carries none, and is never used
  for the address or any decision about it.
- Apple has no userinfo endpoint; the ID token is all that is read.
