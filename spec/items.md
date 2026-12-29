# Items v1

Draft 0, not reviewed.

## 1. Clocks

Every write to a field carries a hybrid logical clock:

```cddl
clock = (millis: u, counter: u, device_id: id)
```

Clocks are compared in this order. `millis` is limited to 2^48 - 1 and `counter` to 2^32 - 1. Larger values are rejected.

A device writes with a clock that is higher than all it has seen. It ignores clocks that are more than 24 hours ahead of its own time. Otherwise a member of a shared vault could make the clocks of all others run out. When it changes a field that has such a write, it first gives the write a clock of its own.

For a new write, a device takes the larger of its own time and the largest `millis` it has seen. If that equals the largest one seen, it uses the largest `counter` seen for it plus one, otherwise zero. An edit made after seeing another edit therefore always wins, even if the device's own time is behind.

## 2. Item

An item is a set of named fields. Each field keeps its writes.

```cddl
item  = { 1: 1, 2: [* field] }                       ; sorted by name, no duplicates
field = { 1: tstr, 2: [+ write] }                    ; ascending clocks, no duplicates
write = { 1: u, 2: u, 3: id, 4: value }              ; millis, counter, device_id, value
```

- The write with the highest clock is the current value. `null` means the field was removed.
- Older writes are the history. Clients keep the 20 newest writes per field besides the current one.
- Values are any CBOR value allowed by the state model. Names are sorted by their UTF-8 bytes.
- Clients keep fields they do not know.

### Merge

The merge of two versions is the union of their writes, cut to the 21 newest per field. For [passkeys](#passkeys), other writes are kept. If two writes have the same clock and different values, the one with the larger encoding in byte order is kept. The merge is commutative, associative and idempotent, so all devices reach the same result in any order.

### Field names

Names with `<id>` can occur several times. The id is 32 hex digits and random unless stated otherwise.

| Name | Value |
| --- | --- |
| `type` | `login`, `passkey`, `totp`, `note`, `card`, `address`, `identity`, `bank_account` or `ssh_key` |
| `title`, `notes` | text |
| `username`, `password` | text |
| `totp` | `otpauth` URI |
| `url.<id>` | map with 1: URL or pattern, 2: rule (0 exact host, 1 whole domain, 2 regular expression) |
| `tag.<name>` | empty text |
| `icon` | text, the name of a symbol, optionally followed by a space and a color, such as `cart blue` |
| `passkey.<credential id in hex>` | map, see below |
| `attachment.<id>` | map, see below |
| `custom.<id>` | map with 1: label, 2: value, 3: hidden (0 or 1) |
| `cc-name`, `cc-number`, `given-name`, ... | text, named after the HTML `autocomplete` token |

Clients show tags as folders. A slash in the name separates a folder from one inside of it, as in `tag.Private/Shops`.

The names of icons are those of SF Symbols, and the colors are `blue`, `teal`, `green`, `yellow`, `orange`, `red`, `pink`, `purple`, `brown` and `gray`. Clients show their usual icon for names they do not know, and never load anything because of this field.

### Passkeys

```cddl
passkey = {
  1: tstr,                            ; RP ID
  2: tstr,                            ; user name
  3: tstr,                            ; display name, may be empty
  4: bytes,                           ; user handle
  5: bytes,                           ; private key, PKCS #8
  6: u,                               ; time of creation in milliseconds, 0 if unknown
}
```

A `passkey` field is written once and can then only be removed. If there are more writes, only the first value and the first `null` count, and the value only if it is older than the `null`. Clients drop all others when they read or merge an item. Someone who may write to the vault can still remove a passkey or the whole item.

If several vaults have a passkey with the same credential id and RP ID, a client uses the one in the home vault, then one in a vault without other members. New credential ids are 32 random bytes. The key is ECDSA with P-256 and SHA-256 (ES256). Clients refuse to create a passkey if the website does not accept that.

- The signature counter is always 0, because several devices use the same passkey.
- The flags are user present, user verified, backup eligible and backed up. Clients unlock the account for every request, so the user is verified.
- The attestation has the format `none`, and the AAGUID is zero.
- A client only signs for the RP ID in the field. The browser or the operating system has checked that the website may use it.

The entries correspond to `passkey` credentials in the Credential Exchange Format (CXF), which also contain a PKCS #8 key.

### Attachments

```cddl
attachment = {
  1: tstr,                            ; file name
  2: u,                               ; size in bytes
  3: bytes .size 32,                  ; key
  4: [+ hash],                        ; encrypted blocks in order
}
```

The file is cut into blocks of 2^20 - 4 bytes. The last one may be shorter, and an empty file has one empty block. Each block is padded like an item and encrypted with XChaCha20-Poly1305 and a random nonce. The associated data is `["vault/v1/attachment", vault_id, item_id, attachment_id, number, last]`, where `number` starts at 0 and `last` is 1 for the last block and otherwise 0. The result is stored as a [blob](#4-blobs).

- Clients reject a field whose number of blocks does not match the size, and a block of another length than expected.
- A new `vault_key` protects the field with the attachment key, but the blocks stay as they are. Someone who has lost access may know the attachment key, as they may have kept the file. They can no longer download the blocks.
- Blocks are downloaded when the file is opened. After a new login, a client offers the blocks it has to the server again, in case a restored server has lost them.
- File names may come from other people. Clients remove any path from them before saving.
- Clients limit files to 100 MiB.
- To copy an item, the files are encrypted again with new keys.

### Items used by clients

Every vault has an item with the id zero and the type `vault`. Its `title` is the name of the vault.

If a client that owns the vault finds that this item has more than 64 KiB, it replaces it by a new one with the same title. Otherwise someone who may write could fill it, so that nothing fits in anymore. If the merge of two versions of any item is too large, only the current values are merged, and if that is not enough either, the version from the server counts.

The fields `emergency.<hash>`, `key.revoked.<id>` and `key.replaced` of this item belong to [emergency access](keys.md#10-emergency-access).

The first vault of an account is its home vault. In the item with the id zero it has the field `home` with an empty text. A client only treats a vault as home if its member list is the first one and only has the user. Someone who was a member before could otherwise have added this field, and contacts of their choice. Clients never share the home vault. It contains two more kinds of data:

- Pinned contacts, as items of the type `contact` with the fields `email` (text), `user_id` and `fingerprint` (bytes). All devices of a user therefore trust the same contacts, and the server cannot change them. If a contact has [emergency access](keys.md#10-emergency-access), the item also has the fields `emergency.days` (unsigned integer), `emergency.vaults` (array of `vault_id`s) and `emergency.grant` (bytes).
- `deleted.<vault_id in hex>` with an empty text, in the item with the id zero, for each vault the user has deleted. If a vault is missing on the server without this field, clients keep their copy.

## 3. Padding

```
padded = length (4 bytes, big endian) || item || zero bytes
```

The total length is the smallest power of two that fits, at least 512 bytes and at most 1 MiB. Decoders reject any other length and nonzero padding.

## 4. Blobs

An encrypted item revision is stored as one blob:

```cddl
blob = { 1: bytes, 2: bytes }         ; wrapped item_key, item ciphertext
```

The blocks of attachments are stored as blobs too, without this structure. A push refers to the blobs of all items and to the blocks in the current values of their `attachment` fields.

A blob is identified by its SHA-256. The server does not learn which item a blob belongs to.

## 5. Item list

```cddl
item_list = { 1: 1, 2: [* entry] }    ; sorted by item_id, no duplicates
entry = {
  1: id,                              ; item_id
  2: u,                               ; revision, starts at 1
  3: hash,                            ; blob
  4: u / null,                        ; time of deletion in milliseconds
}
```

The list is padded like an item, with a maximum of 64 MiB, and encrypted with the `vault_key`. The associated data is `["vault/v1/item-list", vault_id, seq]`. `items_root` in the manifest is the SHA-256 of this ciphertext.

- A deleted item keeps its entry and blob for 30 days, so it can be restored. After that, a client replaces the blob by 32 zero bytes and increases the `revision`. The entry stays for good. Without it, nobody could tell later that an old copy of the item is not a new one.
- Restoring an item writes one of its fields again with the same value, so that this is newer than the deletion.
- Every change to an item increases its `revision` and creates a new blob. An item that has the highest possible revision keeps it.
- If a newer state has a list that nobody can read although it is the one from the manifest, someone who may write has published it. The next manager who syncs goes on with the last list they know, with a new `vault_key`. Otherwise nobody could be removed from the vault anymore. This only concerns the state that follows the last known one directly. In other cases, someone who may write needs the help of the server, which can stop a vault on its own. Changes that others have published since the last known state are lost then.
- A list with another version cannot be read either. A new version therefore needs a new version of the manifest first, which older clients refuse without such a consequence.
- A client goes on without items whose blobs the server does not have, tells the user and tries again with every sync. Someone who may write can publish invented hashes. If the `vault_key` is replaced meanwhile, the entry keeps its old blob, which clients then try to open with the keys they have kept. This does not apply to a vault that never had other members, such as the home vault, because its records decide whom a client trusts. A missing blob never makes an older version count, see below.

- Clients never leave out entries, not even those that nobody can read. The device that did it might only miss a key or a blob that others have.

### Merging lists

`base` is the last common state, if the client still has it. For each item:

| Ours and theirs | Result |
| --- | --- |
| equal | keep |
| only one side changed since `base` | that side, including a deletion or a removed entry |
| missing on one side, no `base` or changed on the other | keep the one that exists |
| both changed, one deleted | merge the items. The result is deleted, unless a field has a later write than the time of the deletion. |
| both changed, both active | merge the items |
| both deleted | the higher revision, then the larger hash |
| both changed, and the server does not have the blob of theirs | their entry stays. Ours becomes another item without its attachments, unless one of them was deleted. The item with the id zero keeps our version, with one more `key.revoked.<id>`. |

A time of deletion more than 24 hours ahead of the local time does not count for this, and is replaced by the local time with the next change. Whoever restores an item writes one of its fields again with a clock after the deletion.

A server that holds back blobs could otherwise undo changes for all members, because the merge is signed by someone they trust. The item with the id zero is different, since someone who may write could otherwise keep the owner from ending access with an invented hash. The hidden version may have ended emergency access, so the new field ends all of it.

Without `base`, everything counts as changed. A server that shows an old list to a device can therefore not bring deleted items back. A merged item gets the higher revision plus one. Revisions do not tell which side is newer, because a new `vault_key` increases them too.

## 6. Open questions

- I3: Vaults with many thousand items transfer the whole list on every change. Measure before changing this.
