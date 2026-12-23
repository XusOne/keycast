# Service grant revocation

A trusted service revokes every signing grant of one account, without deleting the account or
its key. For an identity provider's membership change: the person left the organization the
deployment serves, or was suspended there. The account can be granted again later.

## Request

```
POST /api/admin/grants/revoke
Host: <tenant domain>
Authorization: Bearer $KEYCAST_GRANT_REVOCATION_SERVICE_TOKEN
Content-Type: application/json

{"pubkey": "<64-character hex>", "reason": "member_removed"}
```

or, naming the account by a linked sign-in identity (`user_identities`):

```
{"provider": "<provider name>", "subject": "<provider subject>", "reason": "member_suspended"}
```

Exactly one of `pubkey`, or `provider` with `subject`. `reason` is optional, goes to the audit
row only and is cut at 64 characters. `org` is optional and narrows the call (below).

The same, naming the account in the path (body optional):

```
POST /api/admin/users/<64-character hex>/grants/revoke
{"org": "<the identity provider's organization id>", "reason": "member_removed"}
```

## One organization's grants

A grant records the organization its person was signed in to, when the deployment sets
`OIDC_ORG_CLAIM`. With `org`, the call revokes the account's grants made in that organization,
and its grants with no recorded organization (made before grants recorded one, or outside an
organization sign-in): they may belong to it, so they are never left working. Grants made in
other organizations stay. Without `org`, every active grant of the account in the tenant is
revoked. An empty or `null` `org`, or one over 255 bytes, is refused, never a wider revocation.

## Authentication

The `KEYCAST_GRANT_REVOCATION_SERVICE_TOKEN` bearer, compared in constant time. It is its own
credential and does not fall back to `KEYCAST_SERVICE_TOKEN`. Unset or empty: every request is
refused.

The same credential sets a person's channel lists ([INBOX_POLICY.md](INBOX_POLICY.md)), so where a
policy uses `member_channels` it can also widen what a grant signs.

## Effect

In one transaction, in the request's tenant:

- every active `oauth_authorizations` row the call covers gets `revoked_at`;
- their unconsumed refresh tokens are consumed.

Then each revoked bunker key is sent to the local signer as a `Remove`, which marks its cached
handler revoked. Other instances refuse the grant on their next request, which re-checks it in
the database; dropping their cached handler at once (and its decrypted key) needs the
revocation broadcast of the companion change "publish authorization revocation to every
instance". An `admin_audit_events`
row records the actor (`service:grant-revocation`), the account, the count and the reason.

## What it does not touch

- The person's sign-in session (`keycast_session`, a UCAN) is untouched, so a removed member
  can still approve a new grant until that session ends. For a person who left, pair this call
  with `PUT /api/admin/users/:pubkey/status` (suspend), or with a session deny-list where one
  exists.
- Team and group authorizations (the `authorizations` table) are out of scope; only OAuth
  authorizations are revoked.

## Response

`200 {"pubkey": "<hex>", "revoked": <n>, "scope": "org" | "tenant"}`. `scope` is `org` when the
call named one, so a caller can tell this server from one that ignores `org`. Calling again revokes nothing and answers
`revoked: 0`. An identity linked to no account answers `{"pubkey": null, "revoked": 0, "scope": …}`.
`400` for a malformed body, `401` for a missing or wrong bearer.
