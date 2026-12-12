# Contacts and Invites

How two people come to write to each other, what they exchange, and what the
server keeps of it.

## 15.1 Ways to meet

| Way | What is needed | What the server learns |
|---|---|---|
| **Invite** — a QR code or a link | The other person shows or sends it | Whose invite was accepted, and by whom |
| **Username search** | The other person opted in to being found, and the exact username | That you looked for this name |

There is no upload of an address book, no search by phone number or email,
and no directory to browse. Being found by username is off until the person
turns it on (`SetDiscoverable`), and the answer is the same for "no such
name" and "does not want to be found". Usernames are stored as keyed hashes.

A person found by username gets a **contact request** (`SendContactRequest`)
and accepts, declines and blocks, or reports it. The request is kept with
both accounts as keyed hashes, and with the sender's id, username and
display name encrypted under the server's key, so that the recipient can be
told who is asking. The operator could read it; a stolen database could not.

## 15.2 Invites

An invite is a one-time permission to open a conversation, signed by the
inviter's device. It is built and checked by the core
(`construct-core/src/invite.rs`), version 5.

```text
signed string = v|jti|uuid|device_id|server|ts|un|ttl|hex(addr)

"CIv1" ‖ flags(1) ‖ v(1) ‖ jti(16) ‖ uuid(16) ‖ device_id(16) ‖ BE64(ts) ‖ sig(64)
       ‖ server_len(1) ‖ server ‖ [ un_len(1) ‖ un ]  ‖ BE32(ttl) ‖ addr(32)
                                    when flags & 1
```

| Field | Meaning |
|---|---|
| `jti` | Random; makes the invite one-time |
| `uuid`, `device_id` | The inviter's account and device |
| `server` | Their home server |
| `ts`, `ttl` | When it was made, and for how long, in seconds |
| `un` | Their username, if they chose to include it |
| `addr` | Their account address (§15.4) |
| `sig` | Ed25519 by the device named |

A QR code lives 5 minutes, a link 12 hours. No invite lives longer than 12
hours, whatever its `ttl` says; a clock may be 5 minutes ahead.

A client that accepts an invite fetches the inviter's keys and MUST check
that the device id derives from the identity key and that the signature
verifies. It refuses with one of `NewerVersion`, `Malformed`, `Expired`,
`DeviceMismatch`, `BadSignature`. The server checks the signature too, and
that the `jti` has not been used (`AcceptInvite`). Accepting records the two
accounts as contacts (§15.6).

Because the invite came from the person and not from the server, the device
it names is a trusted starting point for the keys of that account
([Chapter 14 §14.3](./14-own-devices.md#143-device-certificates)).

## 15.3 What contacts tell each other

These are ordinary encrypted messages. The server cannot tell them from a
text.

| Message | Content type | Carries |
|---|---|---|
| **Contact card** | 27 | The key that makes your messages to them free to send (the intake key, [Chapter 9](./09-privacy-pass.md)), its generation, and your account address. With several keys, the higher generation wins |
| **Profile** | 29 | Display name and avatar, sent whole with the time of the edit; the latest edit wins |

A name and an avatar therefore reach your contacts and never the server. The
name shown for a person is chosen in one order on every client: the name you
gave them, the name they share, their username, and else a name generated
from their account id, such as "silent dolphin"
(`construct-core/rules/src/names.rs`).

## 15.4 Account address

An account's address is the Ed25519 public key of its recovery phrase
([Chapter 11](./11-account-recovery.md)). The server finds the account by
`route_id = SHA-256(0x0001 ‖ key)`, so a message can name its recipient by a
key the recipient chose instead of an id a server assigned.

- A client MUST derive its own address from the phrase on the device. An
  address the server supplied could name another account, and everyone
  invited would write there.
- A peer's address comes from their signed invite or their contact card.

`construct-core/rules/src/account_address.rs`.

## 15.5 Safety numbers

Two people can check that no one stands between them. The client shows a
60-digit number, the same on both sides, made from the two device ids —
each itself a hash of a device's identity key:

```text
x      = the two device ids as bytes, the lesser first
h      = SHA-512(x), then 1023 times  h = SHA-512(h ‖ x)
number = the first 24 bytes of h as twelve BE16 values, five digits each
```

If it matches when read out loud or compared side by side, the server has not
substituted a key. An id that cannot be read gives no number at all and not
a wrong one (`compute_safety_number`,
`construct-core/src/crypto/recovery.rs`). The number is for a pair of
devices; with several devices there are several.

## 15.6 What the server keeps

| Record | How | Why |
|---|---|---|
| Who is a contact of whom | `HMAC-SHA256(server key, account id)` on both sides | Only mutual contacts can call each other |
| Contact requests | Keyed hashes, and an encrypted sender | To deliver them |
| Whom you blocked | In the clear | To refuse a call, and to tell your other devices |
| Usernames | Keyed hashes | To find you, if you opted in |

The operator holds the keys, so hashes protect against a stolen database and
not against the operator. The block list is the weakest of these.

## 15.7 Blocking

A block works in two places. On the device, what arrives from a blocked
person is dropped: the server does not know who sent a sealed message and
cannot drop it. On the server, the block refuses their calls and reaches your
other devices. The wish is kept on the device and sent until the server
answers (`construct-core/rules/src/block_sync.rs`): a lost unblock would
leave someone unable to call you, with nothing to show why.

A blocked person is not told. To make them pay for every message again, a
client can rotate its intake key, which its remaining contacts learn from a
new contact card.

## 15.8 References

- Core: `src/invite.rs`, `src/contact_card.rs`, `src/crypto/recovery.rs`,
  `rules/src/account_address.rs`, `rules/src/block_sync.rs`,
  `rules/src/names.rs`.
- Server: `construct-server/crates/construct-db/src/contact_links.rs`,
  `construct-server/crates/construct-db/src/contact_requests.rs`.
- Vectors: `knst_invite.json`, `knst_contact_card.json`,
  `knst_profile_share.json`, `knst_safety_number.json` in
  `construct-protos` `conformance/`.
