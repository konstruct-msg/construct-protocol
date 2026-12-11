# Metadata Privacy & Sealed Sender

End-to-end encryption hides *what* is said. This chapter specifies how
Konstruct also hides *who said it* from the server that delivers it, and
lists what the server still sees. It builds on the
[Threat Model](./01-threat-model.md) (server adversary) and the
[Message Encryption](./05-message-encryption.md) chapter.

## 8.1 Goal and non-goals

**Goal.** For all ordinary user traffic, remove the sender's identity from
what any server stores or must read to route a message. A server should be
able to deliver a message to its recipient without learning who sent it.

**Non-goals.** This is metadata *minimisation*, not network-layer
*unlinkability*. Konstruct does **not** run a mixnet and does not claim to
defeat an adversary who can watch both legs of a connection and correlate
by timing and volume. See [Architecture Overview](./architecture-overview.md)
for that boundary. What a server still sees is listed in §8.7.

## 8.2 The sealed envelope

A sealed message is sent with `MessagingService.SendSealedMessage`. The
call carries no account: no access token, no sender, no conversation id. Its
request holds one `SealedSenderEnvelope` and an optional attempt id. A
server MUST refuse a sealed envelope on the authenticated calls
(`SendMessage`, `MessageStream`): they would name the sender beside it.

The structures are defined in `construct-protos` `core/envelope.proto`:

```
SealedSenderEnvelope {          // read by the server the sender is connected to
  recipient_server : string     // the recipient's home server; empty = this one
  sealed_inner     : bytes      // a federation hop MUST NOT parse it
  forwarding_token : bytes      // HMAC-SHA256(server_secret, sealed_inner || timestamp)
  timestamp        : int64      // rejected if more than 5 minutes old
}

SealedInner {                   // read by the recipient's home server
  recipient_user_id      : string   // who to deliver to
  recipient_device       : string   // field 19: which of their devices; empty = all
  delivery_tag           : bytes    // random 32 B; a repeat within 24 h is dropped

  -- exactly one of the three routes (below)
  first_flight           : bytes    // field 22: a session's first messages
  session_envelope       : bytes    // field 21: every message after that
  sender_cert_ciphertext : bytes    // field 3, with encrypted_payload (field 4): the
  encrypted_payload      : bytes    //   certificate route, see "What is left of it"

  -- what pays for the send (Chapter 9)
  intake_tag_sealed      : bytes    // field 20
  token_nonce, token_bytes, token_spend_id : bytes   // fields 16-18

  content_type           : ContentType   // field 5: 28 on one route, otherwise absent
  priority, ttl                          // fields 6-7: deprecated, never written or read
}
```

`recipient_device` names one device because a message is encrypted for one
device. It tells the server nothing new: it already holds the account's
device list and sees which device reads which mailbox. There is no
counterpart for the sender's device, and there MUST NOT be.

**What is left of the certificate route.** A DECRYPTION_ERROR about a first
message cannot use either envelope, so it goes as a certificate box plus an
X25519 box, with `content_type = 28`. Everything else leaves `content_type`
absent. The real type of a message is byte 5 of the encrypted KNST frame
([Chapter 5 §5.8.4](./05-message-encryption.md#584-the-plaintext-frame-knst-and-what-a-decrypted-message-is)),
and a receiver classifies by that byte, never by the envelope.

### Session envelope

Once two devices hold a session, a sealed message carries neither a
certificate nor a readable wire payload. It carries `session_envelope`
(`construct-core/src/crypto/sealed_sender/envelope.rs`):

```text
keys(s→r) = HKDF-SHA256(salt = ∅, ikm = SK,
                        info = "construct-envelope-v1" ‖ 0x00 ‖ s ‖ 0x00 ‖ r, 64)
          = k_env ‖ k_tag                     s, r: sender and recipient device ids
envelope  = nonce(12) ‖ tag(16) ‖ ChaCha20-Poly1305(k_env, nonce, kind ‖ body, ad = tag)
tag       = HMAC-SHA256(k_tag, nonce)[..16]
kind      = 0x01 wire payload | 0x02 DECRYPTION_ERROR
```

`SK` is the session's PQXDH v2 root, which includes an ML-KEM-1024 secret.
The recipient computes the tag under each key pair it holds — kept in an
*envelope book* beside the sessions, because sessions are restored lazily
(`sealed_sender/book.rs`) — and the pair that matches names the writer.
The tag is a PRF output on a random nonce, so it links nothing; there is
no counter to keep in step. When `session_envelope` is set,
`sender_cert_ciphertext` and `encrypted_payload` are empty, and the outer
type is generic even for a DECRYPTION_ERROR.

A pair outlives its ratchet state: a local reset or a deleted chat sends
nothing, and the writer goes on writing. The pair is retired for 7 days
(the queue window), still names the writer, and the DECRYPTION_ERROR goes
back along it.

### First flight

Until the peer answers, the recipient has no session to find a tag in, and
every message the initiator writes carries the PQXDH v2 header: the prekey
ids, the ML-KEM-1024 ciphertext and the initiator's ML-KEM identity key.
That key is the same on every first flight a device writes, so in the clear
it would name the sender. Such a message carries
`first_flight` (`construct-core/src/crypto/sealed_sender/first_flight.rs`):

```text
first_flight = BE32(kyber_prekey_id) ‖ kem_ciphertext ‖ eph(32) ‖ nonce(12)
               ‖ ChaCha20-Poly1305(k_first, nonce, body, ad = everything before nonce)
body         = BE16(len certificate) ‖ certificate ‖ wire payload without kem_ciphertext
ff_key       = HKDF-SHA256(salt = ∅, ikm = SS_mlkem, info = "construct-first-flight-v1")
k_first      = HKDF-SHA256(salt = "ConstructSEALED-first-v1",
                           ikm  = X25519(eph, IK_recipient) ‖ ff_key,
                           info = eph ‖ SHA-256(kem_ciphertext))
```

Outside stay only the recipient's Kyber prekey id and the ciphertext to it,
which the recipient needs to derive the key and which name only the
recipient. The handshake's encapsulation keys both the box and the session
root, under different labels. The box costs six bytes over the certificate
and payload it carries. `ff_key` is kept beside the session's envelope pair:
the initiator seals with it until answered, and the responder opens the
later first flights with it (their one-time Kyber prekey was burned by the
first) until the initiator proves itself. When `first_flight` is set,
`sender_cert_ciphertext`, `encrypted_payload` and `session_envelope` are
empty.

A first flight to a Kyber prekey the recipient no longer holds could not be
opened, its writer would not be known, and no DECRYPTION_ERROR would answer
it. The timing rules out that case: a signed prekey is kept 14 days after
rotation, the queue holds a message 7, and an initiator does not write on a
handshake left unanswered for 7 days — it opens a new one
([Chapter 3 §3.5](./03-identity-key-hierarchy.md)).

**What stays classical.** A DECRYPTION_ERROR about a first message the
recipient could not read goes in an X25519 box to the writer's identity key,
and device metadata goes to siblings the same way. Tracked as `PQC-1`
([Chapter 7 §7.3](./07-implementation-status.md#73-open-security-issues)).

What each party sees:

- **Home / entry server**: `recipient_server` plus an opaque `sealed_inner`
  blob and its `forwarding_token`. It routes by destination domain and
  forwards the blob without parsing it.
- **Destination server**: parses `SealedInner`. It learns the **recipient**
  and their device, the `delivery_tag`, whether the send was paid for by an
  intake tag or a token, and the size of the opaque envelope. It does not
  learn the **sender** or, except for the one `content_type` above, the kind
  of message.

With one server, as today, the home and destination roles are the same
process; it sees the fields above and still not the sender.

Reference: server `messaging-service/src/envelope.rs`
(`dispatch_sealed_sender`); core `src/crypto/sealed_sender/`; iOS
`Security/StealthSenderService.swift`; Android `stealth/SealedSend.kt`.

## 8.3 Sender certificate and recipient verification

Inside a session the session envelope names the writer. On first contact the
recipient learns and verifies the sender from the `SenderCertificate`
(`core/envelope.proto`) inside the first-flight box:

```
SenderCertificate {
  sender_user_id      : string
  sender_domain       : string   // home server, for public-key lookup
  sender_identity_key : bytes    // X25519 (32 B) — must match the session
  sender_device_id    : string
  issued_at           : int64
  expires_at          : int64    // typically issued_at + 24h
  server_signature    : bytes    // Ed25519 by the sender's home server
  server_kid          : bytes    // field 8: id of a delegated hybrid key; empty if none
  server_signature_hybrid : bytes // field 9: Ed25519 ‖ ML-DSA-65 (3373 B) by that key
}
```

The certificate is issued and signed by the sender's home server
(identity-service). The Ed25519 `server_signature` is made with the key
published at the server's `/.well-known` document and covers the direct
big-endian concatenation `sender_user_id || sender_domain ||
sender_identity_key || sender_device_id || issued_at || expires_at`, with no
label and no length prefixes (`build_cert_sign_payload`,
`construct-core/src/crypto/sealed_sender/mod.rs`). The hybrid signature,
when present, is made by a key delegated from an offline root and covers
`"konstruct/v1/sender-cert" ‖ kid ‖ body` with every field length-prefixed,
and a certificate it signs may claim at most a day of lifetime (Chapter 3
§3.11).

**The core judges the certificate** (`SenderCertificate::identity_for_opening` and `::verdict`,
`sealed_sender/mod.rs`; UDL `certificate_verdict`). With a root
pinned and the hybrid signature present, the hybrid signature decides
alone; otherwise the Ed25519 signature decides against the keys the
platform handed to the core. **No root is pinned yet** (`PINNED_ROOTS` is
empty, `server_trust.rs`), so today every certificate is judged by
Ed25519 against the server's published key and the keys pinned in the
app. The verdict is `Vouched`, `NoKey` (no key to check with yet —
transient), `BadSignature` (also: the key does not derive to the named
device) or `Expired` (signed and naming its device, but expired longer ago
than a message may wait at the relay); see
[Appendix A §A.14](./appendix-a-errors.md#a14-sender-certificate-verdict--certificateverdict)
for each verdict's cause and the client's part.

The recipient attests the sender through one of three levers
(`SenderVouchBasis` in `construct-apple` `Security/StealthSenderService.swift`):

1. **Session lever** (`.session`): the message came in a session envelope,
   and the session pair whose tag matched names the writer. Post-quantum;
   no server key involved.
2. **KT lever** (`.kt`): the certificate's `sender_identity_key` matches the
   recipient's locally stored, key-transparency-verified `knownIdentityKey`
   for that contact. No dependency on any fetched server key.
3. **Signature lever** (`.signature`): the core's verdict on the
   certificate is `Vouched`. Used on first contact, before a local KT key
   exists.

**Delivery on an existing session is not gated on attestation.** A message
that opens a session is: it opens only from a certificate that passes
`identity_for_opening` (Chapter 4 §4.4.2), and with no key to check it
yet it waits rather than opens. On a session already held, if no lever
vouches (missing or stale server key, expired cert), the message is still
delivered and logged as `UNVOUCHED` with a reason — the Double Ratchet is the real
authenticator, and an unvouched attestation triggers a bundle-key refresh
so the next message re-vouches. This is a deliberate availability-over-strictness choice:
a key rotation must not silently drop mail.

## 8.4 Always-on scope, and the fail-closed invariant

Sealed sending is always on in release builds; there is no switch
(`construct-apple` `Services/StealthPolicy.swift`). DEBUG builds keep a
developer override.

**Invariant (fail-closed): everything addressed to another person is sealed
or queued. It is never sent identified.** When sealing is impossible for the
moment (the recipient's identity key or a fresh sender certificate is
missing), the client MUST hold the message and retry. A server that could
force identified sends by making sealed ones fail could find out who writes
to whom on demand.

Sealed: messages of every kind, edits, reactions, delivery receipts, call
signalling, contact cards and profiles, heartbeats, DECRYPTION_ERROR.

**Not sealed: copies to one's own devices** (`SENDER_SYNC`, `READ_SYNC`),
sent with the authenticated `SendMessage`. Sender and recipient are the same
account, which the server knows from the connection. The envelope carries no
conversation id, so the other person is not named; what it shows is that the
account has more than one device.

On Apple clients the rule is a type: every send names its sealing
(`Services/SendSealing.swift`), and the only two reasons to send unsealed
are own devices and the DEBUG override.

## 8.5 Anti-abuse

With no sender, the server cannot limit one. Two credentials replace that:

- an **intake tag**, which says "the recipient vouched for whoever sent
  this" and is the same for every contact of that recipient;
- a **Privacy Pass token**, an anonymous single-use credential, for
  everyone else.

Both travel sealed to the server's X25519 key. [Chapter 9](./09-privacy-pass.md)
specifies them. In production the policy is `warn`: a missing or bad
credential is counted and the message is delivered.

The sealed call is also limited per connection address (§8.6).

## 8.6 Connection-layer metadata: IP minimisation

A connection shows its source address to whoever accepts it. What the server
does with it:

| Where | What is kept | For how long |
|---|---|---|
| Application logs | No address. The edge proxy's log drops headers and addresses; services do not log them. | — |
| Rate limits on calls without an account (sealed send, bundle fetch) | The plain address (IPv6 cut to /64) as the name of a counter in memory | The limit's window, about two minutes |
| Databases | None | — |
| Call relay (TURN) | Its own log | Up to 7 days |

No table maps addresses to accounts. During the two minutes the counter
exists, whoever can read the server's memory sees which addresses made sealed
calls, though not for which account.

To keep the address off the path entirely, use VEIL
([Transport](./06-transport.md)), a VPN or Tor. The endpoint that accepts the
connection still sees an address, then not the user's.

Reference: `construct-server` `messaging-service/src/sealed_ip.rs`,
`key-service/src/main.rs`, `crates/construct-rate-limit`.

## 8.7 Residual metadata — what a server still sees

| Metadata | Visible? | Note |
|---|---|---|
| Message **content** | No | End-to-end encrypted; the keys are not on the server. |
| **Sender** of a message | No | Named only inside the session envelope or the first-flight box. The fetch of a prekey bundle before first contact carries no account either. |
| **Recipient**, their device, time of arrival | **Yes** | Needed to deliver. |
| Message **kind** | No, with one exception | A DECRYPTION_ERROR about a first message (§8.2). |
| **Size after padding**, number of messages | **Yes** | Padding rounds the size; it does not hide it. |
| Whether a **post-quantum exchange is in flight** | **Yes**, from the frame size | While one is pending every frame carries a 1184-byte key or a 1088-byte ciphertext outside the padding. The server cannot read it, but a run of longer frames marks it. Tracked as `PQR-3`. |
| Attachment **size** | A Padmé bucket | At most 12 % over the file and never under 4 096 bytes ([Chapter 2 §2.2.3](./02-cryptographic-primitives.md#223-chacha20-poly1305-aead)). |
| **Copies to one's own devices** | **Yes** | That they exist, their size and time; not whom the original was for (§8.4). |
| **Contacts** | Only as keyed hashes | Contact links are stored as `HMAC-SHA256(server key, user id)` on both sides ([Chapter 15](./15-contacts-and-invites.md)). The operator holds the key, so this protects a stolen database, not against the operator. |
| **Blocked accounts** | **Yes** | The block list is stored in the clear. |
| **Calls** | That two accounts call, when, voice or video | Signalling content is sealed; the service that connects the two ends and the wake-up push are not blind to them ([Chapter 10](./10-calls.md)). |
| Connection **address** (live) | **Yes** | See §8.6. |
| Who writes to whom, by **timing** | May be inferable | Out of scope, §8.1. |

## 8.8 References

- Wire structures: `construct-protos` `core/envelope.proto`
  (`SealedSenderEnvelope`, `SealedInner`, `SenderCertificate`).
- Core: `construct-core/src/crypto/sealed_sender/`.
- Server: `messaging-service/src/envelope.rs`, `messaging-service/src/grpc.rs`.
- Apple: `Services/StealthPolicy.swift`, `Services/SendSealing.swift`,
  `Security/StealthSenderService.swift`.
- Android: `stealth/SealedSend.kt`, `stealth/StealthPolicy.kt`.
