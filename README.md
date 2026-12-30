# xmip-core-identity-jwt

Identity by JWT. A technology of
[xmip-core-identity](https://github.com/xmip-io/xmip-core-identity), each of
whose acts is a feature: `identify` and `authenticate`.

## Identify

Identify by jwt: reads a bearer token's subject, unverified, from the connection or from the content, with the token riding as proof for the second gate.

## Authenticate

Authenticate by JWT (JSON Web Token): verifies a token's signature (HS256, RS256, ES256), expiry, issuer and audience.

It is inward alone: Xmip mints no token, and one it holds is presented by
`bearer`. `xmip-service` links the `jwt` identifier, which reads the token,
and not this verifier (open problem 33).

The token and its keys are the estate's one JOSE, `xmip-core-library-jose`
(`jose::jwt`, `jose::jwk`) — a shared secret, an RSA or a P-256 public key,
chosen by the `kid` a token names or, where it names none, every key of its
algorithm — the ones `oidc` holds too. A token whose
`alg` is `none`, or another than the named key serves, is refused. A token
must carry an `exp`; it is refused without one, on or after it and before
its `nbf`, with the configured leeway; its `iss` must be the issuer and its
`aud` must name the audience. The issuer, audience and expiry checks are the
capability's `identity::authenticate::claims`, which `oidc`, `oauth2` and `saml` make
too.

Its settings are declared in `settings.rs` through `xcore::settings`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `issuer` | required | The issuer a token's `iss` must be, exactly. |
| `audience` | required | The audience a token's `aud` must name. |
| `leeway` | `60s` | How far a clock may be off before a token's `exp` and `nbf` bite. |

A configuration without the issuer or the audience, or with either empty, is
refused when it is read, naming the setting. The keys are the node's secrets
and public keys and are given apart from these.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
