# The inbox policy

A policy for a chat client whose people's keys are held here: it can sign what a member does in
their own channels, and nothing else. Off until an operator creates it.

| The grant may sign | Condition |
|---|---|
| Relay sign-in (22242) | every `relay` tag is a relay of the grant's organization, or a value allowed everywhere |
| Chat message (9), thread (11), comment (1111), reaction (7), deletion (5) | at least one `h` tag, and every `h` is on the person's channel list in the grant's organization |
| Read state (30078) | exactly one `d` of `read-state:` and 32 lowercase hex digits, exactly one `t` of `read-state`; no `h` is needed, but any there must be on the list |

Every other kind is refused, and NIP-44 and NIP-04 work only with the person's own key. A
refusal over HTTP says `kind <n> not allowed` or `tag <name> value not allowed`.

## Set it up

1. People sign in through an OpenID Connect issuer that names their organization
   (`OIDC_ORG_CLAIM`), so each grant records one. A grant with no organization can sign for no
   channel and only for the relays allowed everywhere.
2. Create the policy with [`scripts/policies/inbox.sql`](../scripts/policies/inbox.sql), giving
   each organization's relays. Run it again to change them. A cached handler keeps the policy it
   loaded, so restart to apply a removed relay at once.
3. Set `KEYCAST_GRANT_REVOCATION_SERVICE_TOKEN`, and have the service that knows the channels
   send each person's list (below).
4. The client asks for `scope=policy:inbox`.

Set `SIGNATURE_AUDIT=on` to record each signature, and `REQUIRE_AUTHORIZATION_POLICY=on` so that
no grant is without a policy.

## Channel lists

```
PUT /api/admin/users/<64-character hex>/orgs/<organization id>/channels
Host: <tenant domain>
Authorization: Bearer $KEYCAST_GRANT_REVOCATION_SERVICE_TOKEN
Content-Type: application/json

{"revision": 7, "channels": ["<channel id>", "<channel id>"]}
```

- The list replaces the stored one: up to 5,000 channels of 1 to 512 bytes, compared exactly.
- `200 {"applied": true, "revision": 7}`. When the stored list has a higher revision it stays:
  `200 {"applied": false, "revision": <stored>}`. The same revision can be sent again.
- No list, or an empty one, means no channel.
- The account need not exist yet; the list waits for it.
- A signature reads the list from the database, so a change applies to the next one, on every
  instance, without a new grant.
- The bearer that revokes grants also sets these lists, so whoever holds it can widen the
  channels a grant signs for, within the policy. It cannot create a grant.
- `400` for a malformed pubkey, organization or body, `401` for a missing or wrong bearer. An
  applied change writes an `admin_audit_events` row with the count, not the channels.

Deleting the account deletes its lists. Revoking a grant does not touch them: when a person
leaves an organization, [revoke that organization's grants](SERVICE_GRANT_REVOCATION.md).

## The building blocks

The policy is five permissions, and all must allow a signature. They can serve other policies:

- `member_channels` `{"kinds": [9]}`: events of these kinds need an `h` tag, and every `h` on
  any event must be on the person's list.
- `read_state` `{}`: kind 30078 only as read state.
- `tag_constraints` rules take `allowed_by_org` `{"<org>": ["<value>"]}` besides `allowed`:
  more values, for that organization's grants only.

`POST /api/user/sign` applies them too, for a token that names its grant. A login session names
none, so it can sign for no channel.
