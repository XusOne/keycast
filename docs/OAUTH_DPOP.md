# Tokens bound to the client's key

By default the access token from `POST /api/oauth/token` is a bearer token: who holds it can use
it. With `OAUTH_DPOP` a client can have its tokens bound to a key it holds (DPoP, RFC 9449), so that
each use needs a fresh proof signed with that key.

| `OAUTH_DPOP` | Token request with a proof | Token request without one | Unbound tokens from before |
|---|---|---|---|
| `off` (default) | the proof is ignored, bearer tokens | bearer tokens | work |
| `on` | tokens bound to the proof's key | bearer tokens | work |
| `required` | tokens bound to the proof's key | `400 invalid_dpop_proof` | refused: `401` at `/api/nostr` and the other routes that sign or act for a grant, `400 invalid_grant` for a refresh token |

## What a client does

1. Make an ES256 (P-256) key pair and keep it where scripts cannot export it, for example a
   non-extractable WebCrypto key.
2. Send a `DPoP` header with the code exchange: a JWT with `typ` `dpop+jwt`, the public key as `jwk`,
   and the claims `htm` (`POST`), `htu` (the token endpoint's URL), `iat` and a new `jti`. The answer
   has `"token_type": "DPoP"`.
3. Send a new proof with every request that carries the access token, its `htu` naming that request's
   URL. The token goes in `Authorization: DPoP <token>`; `Bearer <token>` is taken too. Either way a
   bound token without a valid proof is refused.
4. Send a proof from the same key with each refresh. A refresh token is bound for its whole chain, and
   stays bound if the setting is turned off later.

A proof is good for five minutes and for one use. Used proofs are remembered in Redis for all
instances; while Redis does not answer, requests with a proof are refused with a 5xx
(`DPOP_REPLAY_FAIL_OPEN`).

The binding is held on every route that accepts the access token — the token endpoint, the refresh
chain, `/api/nostr`, and the signing, profile, account, key and headless routes — not only at
`/api/nostr`, so a bound token is useless without its key wherever it is sent. A bound token is an
access token, not a session: presenting one in the `keycast_session` cookie is refused.

## Turning it on

- `htu` is compared with `X-Forwarded-Proto`, `Host` and the path. The front door must set
  `X-Forwarded-Proto` and pass `Host` on unchanged.
- Go from `off` to `on`, let every client send proofs, then set `required`. Tokens issued without a
  key stop working then, so people using them sign in again.
- The column `oauth_refresh_tokens.dpop_jkt` is added by a migration. Older versions ignore it, so
  after a rollback a bound refresh token works without its key.

Not covered: the device grant's tokens (they are not grants to sign), NIP-46 bunker URLs (their own
secret and key), and first-party sessions.
