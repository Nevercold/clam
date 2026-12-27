# Server API v1

Draft 0, not reviewed.

The message types are defined in `core/protocol`, which client and server share. This document covers what the types do not say.

## 1. Transport

- `GET /api/info` returns version, supported API versions, capabilities, the registration mode and the address of the relay for notifications. `GET /healthz` checks the database.
- Every other call is a `POST` to `/api/v1/<path>` with a JSON body. Field names are the ones in `core/protocol`. Byte strings are unpadded base64url.
- Calls marked with S need `Authorization: Bearer <token>`. The token is derived from the login on both sides as described in [keys](keys.md) and never transmitted in a response. Only the reconcile call returns a random one.
- Bodies are limited to 32 MiB, blobs to 2 MiB. Calls without a session are limited to 4 MiB, `changes` and those with messages for pairing to 512 KiB, and those that only consist of a few ids, tokens or keys to 64 KiB.
- The server checks the session before it reads the body.
- Errors have a status other than 200 and the body `{"error": "<code>"}`.
- Each call runs in one database transaction.

| Code | Status | Meaning |
| --- | --- | --- |
| `malformed` | 400 | The body is not a valid message |
| `invalid` | 400 | A signature, hash or rule of the state model does not hold |
| `unauthorized` | 401 | Wrong credentials, or the session has ended |
| `fresh_login_required` | 403 | The session is older than 10 minutes |
| `reconcile_required` | 403 | The server was restored, see section 9 |
| `account_blocked` | 403 | The admin has to decide |
| `forbidden` | 403 | The role does not allow this |
| `registration_closed` | 403 | No registration without a valid code or invitation |
| `not_found` | 404 | Also returned for vaults the user is not a member of |
| `taken` | 409 | The email address or id is in use |
| `conflict` | 409 | The server's state is not an ancestor of the new one |
| `too_many_requests` | 429 | Rate limit |
| `login_required` | 403 | The organization wants a login at its identity provider |
| `unknown_provider` | 403 | The server does not allow this identity provider |
| `storage_full` | 507 | The owner of the vault has reached the limit in section 8 |
| `internal` | 500 | See the server's log |

## 2. Accounts

| Path | S | Purpose |
| --- | --- | --- |
| `register/start`, `register/finish` | | Both OPAQUE registrations, the first account state and the first vault |
| `login/start`, `login/finish` | | OPAQUE login with the password or the recovery key |
| `logout` | S | Ends the session |
| `account/get` | S | Wraps, encrypted private keys, key bundle, OPAQUE records and all account states |
| `account/delete` | S | Deletes the account |
| `account/states` | S | Appends signed account states |
| `account/credentials/start`, `account/credentials/finish` | S | Replaces credentials and rotates vault keys |
| `account/identity` | S | Replaces the identity key, all credentials and the user's own vaults |
| `reconcile/start`, `reconcile/finish` | | After a restore, see section 7 |
| `user/find` | S | Key bundle for an email address |

- The client chooses `user_id` and `device_id` at random.
- Email addresses are trimmed and converted to lower case.
- The server checks that the account states form a valid chain and that the newest one contains the hashes of the stored OPAQUE records.
- A new state MUST have a higher number than the newest stored one. Otherwise the call fails with `conflict`.
- An account state has at most 200 devices.
- Removing a device from the account state ends its sessions and needs a fresh login. The server checks with every call that the device of the session is in the newest state. A device cannot remove itself: calls that change the list fail with `forbidden` if the new one does not contain the device of the session.
- Sessions of blocked accounts are not accepted.
- `account/credentials/finish` needs a fresh login. It contains all vault pushes that belong to the rotation, so either everything changes or nothing. If the password wrap differs from the stored one, all other sessions end and all wraps under the old `account_key` are deleted.
- With the registration mode `organizations`, `register/finish` accepts the id of an invitation instead of a code, if the organization has an identity provider. An invitation for a single person works once.
- `account/identity` needs a fresh login, and new registrations from `account/credentials/start`. It contains a new chain of account states and a replacement for every vault the user owns, together with the manifest that was copied. If the user owns other vaults or one of them has changed, the call fails with `conflict`. The new vaults take over the blobs they refer to, which were uploaded to the old ones. All other sessions end.
- `account/delete` needs a fresh login. It fails with `forbidden` if the user is an owner of an organization. The server deletes the vaults the user owns for all members, everything else about the user, and emergency access in both directions. Lists of members that others have signed still contain the `user_id`. The server therefore keeps it and never accepts it for a new account. The email address is free again. Clients leave all organizations first, so that the keys get replaced. `statement` is the signed [statement](state-model.md#deleting-the-account) that the account was deleted. The server checks the signature and keeps it. `vault/members` returns those of everyone in the newest member list as `deleted`, if the list names the identity that has signed it, and `organization/get` does the same for admins. The capability `account-deletion-2` in `/api/info` says that the server knows this call and version 2 of the statement. Every answer but success leaves open whether the server has kept the statement, so clients tell the user that the deletion is not confirmed.
- For unknown email addresses `login/start` returns a stable fake `user_id` and the current level. The login then fails in the second step like one with a wrong password.
- `register/start` does not reveal whether a `user_id` is taken. The call then works with another id, so nobody can test the password of an account with it.
- `reconcile/start` answers `forbidden` for unknown ids, like for accounts that are not `pending`. For 7 days after a restore, it gives everyone a nonce, and `reconcile/finish` answers `forbidden`.
- `register/finish` does reveal whether an address is registered. Servers in the invite mode check the invite first.

Sessions last 30 days. In `login/finish` and `reconcile/finish`, a device proves that it is the one in the account state. `device_proof` is an ECDSA signature with its key, P-256 and SHA-256 as 64 bytes, over this CBOR array:

```
["vault/v1/device-login", user_id, device_id, session]
```

`session` is the SHA-256 of the token. In `reconcile/finish`, the signature is over another array, because the server chooses the nonce:

```
["vault/v1/device-reconcile", server_id, user_id, device_id, nonce]
```

A device MUST check that `user_id` is the one of its own account before it signs. A session without a valid proof ends after 10 minutes. It can only be used for `account/get`, `account/states`, `account/credentials/finish`, `vault/list`, `vault/pull` and `logout`. `vault/pull` then leaves out `item_list` and `grants`, so a new device can compare histories before it adds itself, but not read anything. The two calls that store states fail with `forbidden` unless they add the device to the account state. After that, it is like any other session. Someone who has the credentials can therefore not use the account without appearing in the list of devices.

The server stores the SHA-256 of the token.

## 3. Vaults

| Path | S | Purpose |
| --- | --- | --- |
| `vault/list` | S | Current manifest hash of every vault the user is a member of |
| `vault/create` | S | Genesis, member lists, headers and a first manifest |
| `vault/pull` | S | Everything that is new since `known` and `list_number` |
| `vault/push` | S | A new manifest with what belongs to it |
| `vault/delete` | S | Only for the owner, or in organizations for those with the role `manage` |
| `vault/members` | S | Key bundles of all members, without their addresses, and statements of those who have deleted their account |
| `vault/blobs/put`, `vault/blobs/get`, `vault/blobs/missing` | S | Upload, download, check |
| `vault/blobs/keep` | S | Names all blobs that a vault needs, for managers |
| `changes` | S | Waits until something differs from the client's state |

The member lists of a vault come in parts of about 4 MiB. If `more` is true, there are further ones, and nothing but `genesis` and `lists` is set. The client calls `vault/pull` again with the number of the last list as `list_number`, and only uses the answer when it has all of them. The same applies to the states in `organization/get` and `organization/preview` with `known`. A client stops with an error if a part with `more` is empty, or after 200 parts.

### Push

The server applies the rules from the [state model](state-model.md) with the same code as the clients:

| Its state is | Result |
| --- | --- |
| an ancestor of the new manifest | store it, if the signature and the member list are valid |
| the new manifest | store only the grants and, if the user may write, the blob references |
| anything else | `conflict` |

Any member may push. What counts is who signed the manifest. This way a member with read access can bring a restored server up to date.

- `item_list` MUST match the hash in the manifest.
- `blobs` names uploaded blobs that the new list refers to. All of them MUST exist.
- `released` names blobs that are no longer used. The server deletes them after 30 days. It ignores the field if the user does not have the role `manage` or `owner`, because someone who may only write could otherwise release what others need.
- Items can name any number of blocks that do not exist, so clients send at most 100,000 hashes in each field. They leave out further `released` ones, and send further `blobs` with the same manifest afterwards.
- A user may store grants for themselves. Grants for others need the role `manage`, and never replace one that a user has made for their own devices. Grants for users who are not members are dropped.
- Grants have at most 8 KiB. Those of older key epochs are deleted, and new ones for another epoch than the one of the manifest are dropped.

The server cannot read item lists, so it cannot check whether `blobs` and `released` are complete. Someone who may write can refer to blobs that nothing in the vault uses. Managers set this right with `vault/blobs/keep`, see below.

It refuses these changes with `forbidden` if neither the user nor the signer of the manifest has the role `manage` or `owner`:

- a higher `key_epoch`, see the [state model](state-model.md#5-manifest-manifest)
- an item list of more than 8 MiB and 1 KiB, so that there is always room for the change that removes the author. In a vault with a larger one, only managers can make changes.

### Blobs

Blobs are uploaded before the push that refers to them. Members who can only read may upload during the 7 days after a restore, to put back what the server has lost. Without such a push they are deleted after 30 days. A download contains at most 16 blobs.

`vault/blobs/keep` contains the hash of the newest manifest and up to 500,000 hashes. The server keeps these blobs, and deletes all others of the vault after 30 days. If there is a newer manifest, the answer is `conflict`. Clients of managers call it once a day for each vault that has had other members, and after they have replaced the key. This also deletes what writers no longer use. They leave it out as long as the vault has an item that they have loaded but cannot decrypt, because it may have attachments, and if there are more than 500,000 hashes.

Members who do not manage a vault can only fill three quarters of the storage of its owner, and nine tenths with uploads of at most 256 KiB. Their uploads and references also fail if everything in use, plus everything stored, would be more than twice the limit. This leaves room to remove them, which needs all items encrypted with a new key.

The right to write is still a matter of trust. Someone who has it can:

- fill their part of the storage, the list of a vault or the space for manifests, so that other writers cannot change anything in the vaults of this owner.
- make their own removal fail for lack of storage. The limits above only leave room for one new key, and only if the owner does not use it. A manager can also be made to keep useless blobs that an item names. In an organization, the limit gets lower with each member who leaves.
- add items that nobody can read. They stay in the list, and also keep unused blobs of the vault from being deleted.

If that happens, the owner copies the items to a new vault and deletes the old one. If only the storage is missing, whoever runs the server can also raise the limit until the person is removed.

### Changes

`changes` returns immediately if the vault list, the organizations or the number of the newest account state differ from the one sent, and otherwise after 25 seconds at most. The client then syncs and calls it again.

## 4. Setting up a device

| Path | S | Purpose |
| --- | --- | --- |
| `pairing/open` | S | Leaves the first message under a `pairing_id` that the device derived from its code |
| `pairing/send` | | Adds the message for the next step |
| `pairing/receive` | | Waits up to 25 seconds for the message of a step |

The messages are defined in [keys](keys.md#8-devices). The server only passes them on and cannot verify them. It keeps them in memory for five minutes. A user has one exchange at a time, and opening another one ends it. Every step can be written once, so the second device that uses a code gets `conflict`. Unknown and expired ids get `not_found`.

## 5. Emergency access

| Path | S | Purpose |
| --- | --- | --- |
| `emergency/list` | S | Access the user has given and received |
| `emergency/put` | S | Adds or replaces the access of a contact |
| `emergency/delete` | S | Ends the access of a contact |
| `emergency/request` | S | Called by the contact, starts the waiting period |
| `emergency/refuse` | S | Called by the owner, ends the waiting period |

The objects are defined in [keys](keys.md#10-emergency-access). The server checks the signature of the owner, that they own all the vaults, and that the period is at most 365 days. Replacing an object does not restart a waiting period. The address of a contact is empty in `given`, because anyone can enter the `user_id` of someone else there. Clients show the one that the user has verified.

After the period, the contact can call `vault/pull` and `vault/blobs/get` for the vaults in the object until the owner refuses or deletes the access.

`emergency/list` returns a `version` that changes with any of the entries. Clients pass it to `changes`, so that a request reaches the owner right away.

## 6. Organizations

The states, invitations and keys are described in [organizations](organizations.md).

| Call | Purpose |
| --- | --- |
| `organization/list` | Organizations of the user, each with a hash that changes with anything in `organization/get` |
| `organization/get` | New states and their approvals, and those of the proposal. Clients ask again for the newest state they know, and compare it. Admins also get the members and their own invitations, unless they have to log in first. The address of a member is empty until they have asked to join or used the organization, because admins can list anyone. People who are not members need the id of an invitation. |
| `organization/preview` | States of an organization, for people who have an invitation but no account yet. Without a key server, the answer is `not_found`. Needs no session. |
| `organization/create` | First state and owners vault. Owners also use it to put an organization back on a restored server. |
| `organization/update` | New states, together with changes of vaults |
| `organization/delete` | By owners after a fresh login, with all vaults |
| `organization/approve` | Approval of a new root key by an owner |
| `organization/vaults` | All vaults with their keys for the recovery key, for owners |
| `organization/invitations/create`, `organization/invitations/delete` | By admins |
| `organization/join` | Leaves `user_id` and code for the admin who created the invitation |
| `organization/login` | Takes a token of the identity provider |
| `organization/provisioning` | Creates or deletes the token for SCIM, for owners |

- Without a recent login, calls for the vaults of an organization with an identity provider fail with `login_required`.
- Another duration for logins keeps the logins there are, but shortens them if necessary. Another provider or client ends them.
- `organization/update` fails with `conflict` if the last state in the request is not the newest one afterwards.
- Approvals are only stored for states of the chain and for the current proposal, and only if they are from an owner in the state before.
- People who are not in the newest state have no access to vaults of the organization, even if they are still in a member list. Those who are no admins there have at most the role `write`. This also goes for the author of a change with a new `vault_key`, and of the object for the recovery that comes with it, no matter who sends it.
- Only managers can replace the object for the [recovery](organizations.md#6-recovery) of the current `vault_key`. If others send one, the server keeps the one it has.
- The server remembers the ids of deleted organizations and of their deleted vaults, and refuses to create them again with `forbidden`. Otherwise a device that was offline could bring something back that someone has deleted for all members. After a restore, it does not know what was deleted since the backup.
- `organization/preview` answers everyone who knows the `org_id`, which is a hash of 32 bytes that only members and people with an invitation know. It shows them the `user_id`, fingerprint and role of all members. It cannot ask for a valid invitation, because people use old links to set up further devices.
- Owners have access to the ciphertext of all vaults.
- The hash of the newest states is part of `changes`.

## 7. Notifications

A server can notify devices when a contact asks for emergency access, or when someone wants to join an organization and an admin has to confirm it. For this it uses a relay, because only the publisher of an app can send notifications to it.

| Path | On | Purpose |
| --- | --- | --- |
| `push/register` | Relay | Turns the address of a device into a handle |
| `push/set` | Server, S | Stores or deletes the handle of the device |
| `push/send` | Relay | Notifies the devices of up to 100 handles. Returns those that will never work again. |

The handle is the address, encrypted with a key that only the relay has. It has at most 512 characters of base64url. A user can have 100 of them, and another one fails with `too_many_requests`. All notifications are the same and say nothing about the reason. The server deletes the handle when the session of the device ends.

## 8. Limits

| Limit | Value |
| --- | --- |
| Logins per email address and network | 10 per minute |
| Logins per email address | 100 per minute. The last 10 networks from which someone has logged in to the account within 30 days do not count, as long as the server was not restarted |
| Calls without a session | 60 per minute for a client address, and 600 for its network |
| Open `changes` calls per user | 50 |
| Unknown tokens per network | 300 per minute. After that, the server looks up one token after the other for the network, so valid ones still work |
| Answers that are created at the same time | 4 |
| Memory for calls with a session and their answers | 1 GiB, and a quarter of it for one user |
| Memory for calls without a session | 512 MiB, and a quarter of it for one network. This includes the answers until they have been sent |
| Hashes in one list of blobs | 200,000 |
| Open connections, or open requests behind a proxy | 10,000. Without a session, 500 for a client address |
| Time for the headers of a request | 60 seconds |
| Time for a body | 30 seconds, and one more for each 16 KiB that have arrived, but at most one for each 64 KiB that the call allows |
| Time that a client can let the server wait while it takes an answer | 60 seconds, and one more for each 8 KiB it has taken |
| States, member lists, manifests, grants, approvals and emergency access per account | 128 MiB. Pushes by members who do not manage a vault can only fill three quarters |

IPv6 addresses count as the same client if their first 64 bits are the same, and as the same network if their first 48 bits are. An IPv4 address is a network of its own.

A new connection always gets a place. If an address already has 500 without a session, the new one takes the place of the oldest one. If all are in use, the server ends the oldest one of the network that has the most. A fifth of the places is only for connections without a session. If more than the rest have one, the user or the network with the most loses the oldest one, whichever has more. For a network, that is one of its user with the most.

When the memory is full, the server ends the largest call of the user or the network that uses the most, whichever uses more. For a network, that is the one of its user who uses the most. A call that would make its own user or network the one with the most fails with `too_many_requests`.

Names from SCIM and email addresses with control characters or characters that change the direction of text or are invisible are refused.

`vault/blobs/get` refuses a list that names the same blob twice.

The admin can also limit the storage of each account. The item lists and blobs of a vault count for its owner. The members of an organization share the sum of their limits for its vaults, as soon as they have called `organization/get` for it themselves. Each user only counts for the first 10 organizations. A user can also create 10 organizations, and another one fails with `storage_full`. Requests that add up to 256 KiB may exceed the limit by 10 percent, so that passwords can be saved when attachments have filled it. Blobs that are not referred to only count towards a second limit, which is twice as high and includes everything. A request that needs no additional space always succeeds.

The server takes the client address from `X-Forwarded-For` only if it is configured to run behind a proxy, and only from loopback and private addresses. It then uses the last entry, which is the one the proxy added. If the admin has listed the proxies, it only believes those, and uses the last entry that is none of them.

## 9. Restore

Restoring a backup sets all accounts to `pending` and deletes all sessions. Logins fail with `reconcile_required` until a device has shown the newest account state.

An account that was deleted after the backup comes back as `pending`. Nobody can use it unless one of its devices still has the account and shows its state.

A backup can bring back what someone has ended since. The server therefore also forgets requests for emergency access, and lets contacts wait for at least 7 days until the owner has set the access again. Nobody gets emergency access to an account that is `pending` or `blocked`, and `emergency/request` fails with `forbidden`. The owner may have deleted the account after the backup, and then nobody could refuse. It forgets tokens for SCIM, logins at identity providers, invitations and requests to join organizations, invite codes and queued notifications. For 7 days, `organization/delete` and `vault/delete` for vaults of organizations fail with `forbidden`, because someone who was removed since may have a role again until a client has sent the newest states.

The server signs its backups with a new key after a restore, because someone may have copied the old one from the old server.

If such a person changes a vault first, there are two histories. Clients that know about the removal do not accept the change and send nothing they would have to share with that person. They report the fork, and the vault no longer syncs. The owner then has to move the items to a new vault.

The server refuses to restore a database whose schema differs from its own, because triggers and views in it would run with every request. It verifies all signed states, lists and manifests, and takes the members of vaults and organizations from them. Accounts that cannot be verified are blocked. Vaults and organizations that cannot be verified are left out, and clients create them again.

The device signs this object with the type `server-challenge`:

```cddl
server_challenge = {
  1: 1,
  2: id,                              ; server ID
  3: bytes .size 32,                  ; nonce, valid once and for one minute
  4: id,                              ; user_id
  5: id,                              ; device_id, must be in the account state
}
```

The call also needs the `device_proof` from section 2.

| The device's chain | Result |
| --- | --- |
| equals or continues the server's | stored, new session |
| is shorter than the server's | `conflict`, another device has to do it |
| differs | the account is blocked |

If another device has already done this, the account is active. For 7 days after the restore, a device can still present a longer chain. That happens if the first one had an older state, for example because it was removed after the backup. The server ends the sessions of all devices that are not in the new state. If the chain is not longer, the answer is `forbidden`. If it differs, the account is blocked. For 7 days after a device has presented a longer chain, `account/delete` and the replacement of the identity fail with `account_blocked`, unless the admin has released the account. `account/get` says so in `unsettled`. Clients MUST check this before they leave organizations or sign the statement for a deletion.

If the stored OPAQUE records do not match the newest state, the response has `credentials_outdated`. The device then uploads the current ones with `account/credentials/finish`. Until that is done, nobody can log in.

A client whose login fails because of wrong credentials, although the password unlocks the local data, tries to reconcile as well. The server may have been restored to a time before a password change.
