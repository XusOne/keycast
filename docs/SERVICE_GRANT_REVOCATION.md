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

Exactly one of `pubkey`, or `provider` with `subject`. `reason` and `org` are optional, at
most 64 characters each, and go to the audit row only.

The same, naming the account in the path (body optional):

```
POST /api/admin/users/<64-character hex>/grants/revoke
{"org": "<the identity provider's organization id>", "reason": "member_removed"}
```

Grants do not record an organization, so `org` does not narrow what is revoked: every active
grant of the account in the request's tenant is revoked. A deployment whose tenant serves one
organization gets exactly that organization's grants.

## Authentication

The `KEYCAST_GRANT_REVOCATION_SERVICE_TOKEN` bearer, compared in constant time. It is its own
credential and does not fall back to `KEYCAST_SERVICE_TOKEN`. Unset or empty: every request is
refused.

## Effect

In one transaction, in the request's tenant:

- every active `oauth_authorizations` row of the account gets `revoked_at`;
- their unconsumed refresh tokens are consumed.

Then each revoked bunker key is sent to the local signer as a `Remove`, which marks its cached
handler revoked and publishes the invalidation to the other instances. An `admin_audit_events`
row records the actor (`service:grant-revocation`), the account, the count and the reason.

## Response

`200 {"pubkey": "<hex>", "revoked": <n>}`. Calling again revokes nothing and answers
`revoked: 0`. An identity linked to no account answers `{"pubkey": null, "revoked": 0}`.
`400` for a malformed body, `401` for a missing or wrong bearer.
