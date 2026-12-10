# External sign-up gate

Issue #429.

A host needs to refuse a new account for a reason that depends on the request (SchulyServer: the caller
is not on a Swiss network). `AllowSignUp` is static per provider, and a host cannot tell a new user from
a returning one early enough, so the only workaround was turning sign-up off for everyone.

## Shape

`IExternalSignUpGate.DecideAsync(HttpContext, providerKey, ExternalUserProfile, ct)` returning
`ExternalSignUpDecision.Allow()` or `.Deny(message)`. Optional, resolved from the container, default
allow. It lives in AspNetCore because Abstractions has no framework reference and the decision needs the
`HttpContext`.

Deliberately nothing more: no per-provider variants, no reason codes, no events. The owner asked for an
allow or deny with a plain message.

## Where it runs

In `ExternalLoginService.SignInAsync`, in the branch that creates a user, after `AllowSignUp` and
`RequireVerifiedEmailForSignUp` and directly before `CreateAsync`. The branch that joins an existing
account by verified address, the returning-user path and the link flow never reach it.

## How a refusal reaches the client

External sign-in errors travel as `error` on the return URL, so a refusal does the same: `error=sign_up_refused`
plus the standard `error_description`, with the client's `state`. The message is capped at 200 characters
since it rides in a redirect URL.

## Apple relay addresses

`@privaterelay.appleid.com` addresses arrive with `email_verified` true and need no special handling:
they pass `RequireVerifiedEmailForSignUp` and reach the gate as ordinary verified addresses. A test pins it.
