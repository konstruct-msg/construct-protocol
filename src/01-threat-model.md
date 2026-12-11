# Threat Model

This chapter defines who Konstruct claims to protect against, who it
explicitly does not, and the assumptions on which every later chapter
rests. **Read it before reading the rest** — a security property only
means something against a specific adversary class, and most
disagreements about "is X secure" reduce to disagreements about which
adversary the discussion has in mind.

## Adversary classes (in scope)

### Network adversary

Capabilities: full passive recording of traffic between any two
endpoints; full active control of the network path (drop, inject,
modify, reorder, replay); deep-packet inspection and traffic
classification; observation across multiple vantage points (e.g.
recording at both ISP and at a transit AS).

What Konstruct guarantees against this adversary:

- Plaintext confidentiality — recovered traffic decrypts to nothing
  more than ciphertext blobs and routing-shaped metadata.
- Tamper detection — any in-flight modification of a Double Ratchet
  ciphertext is rejected by AEAD.
- Forward secrecy — recording today does not enable decryption later
  if a long-term key is later compromised.
- Quantum-recording resistance — recording today does not enable
  decryption later by a quantum-equipped attacker, **for the content of
  one-to-one messages and of the attachments they carry**. Every
  session is opened with PQXDH v2 (ML-KEM-1024), mandatory since
  construct-core 0.18.0; there is no classical-only session to fall back
  to. Who sent a message (the sealed envelope, and the first message of a
  session sealed whole) and the media of calls (DTLS 1.3 with
  X25519MLKEM768) are covered too. **This does not cover every layer:**
  groups, several server-signed objects and some sealed boxes are still
  classical — see [Post-quantum coverage](#post-quantum-coverage) below.

What Konstruct does **not** guarantee:

- That a sufficiently sophisticated network adversary cannot infer
  *that* communication is happening. The [transport
  layer](./06-transport.md) reduces this surface (VEIL, padding) but
  does not eliminate it. There is no cover traffic: it was retired in
  construct-core 0.55.0, before any client sent it.

### Server adversary

Three sub-classes, treated together because the design is the same:
honest-but-curious, malicious, fully compromised. Konstruct's
server is *blind to message content by construction* — the same key
material the client uses to decrypt simply is not on the server.

**Sealed sender is on for everything a client sends**: messages, delivery
receipts, call signalling, decryption errors. A send uses the
`SendSealedMessage` RPC, which carries the sealed bytes and no
authentication; the client opens it on a channel without its access token.
Inside, who wrote the message is readable only by the recipient. A
compromised server therefore cannot read the sender of a message, and
cannot read the `sender → recipient` edge off it
([Chapter 8](./08-metadata-privacy.md)).

- Client policy: `construct-apple` `Services/StealthPolicy.swift`
  (`isEnabled`, always true in a release build).
- Sealing and the choice between the three forms of a sealed message:
  `construct-core/src/crypto/sealed_sender/mod.rs`.
- Server: `construct-server` `messaging-service/src/grpc.rs`
  (`send_sealed_message`) and `messaging-service/src/envelope.rs`
  (`dispatch_sealed_sender`).

What the server can still see:

- The **recipient**, the token fields, the padded size and the time of
  each sealed message.
- Which **account a key bundle is fetched for**. Clients fetch bundles
  without their access token, so the request names the peer and not the
  one who asks — but it comes from their network address.
- **Contact edges as keyed hashes**: an accepted contact is stored as
  `HMAC(secret, account) , HMAC(secret, peer)`, so that a call is taken
  only from a contact. This keeps the graph out of a leaked database, not
  out of reach of the operator, who holds the secret. **Blocks** are
  stored in the clear: who blocked whom.
- **Connection metadata**: the source address, transport characteristics,
  session durations. The address is not written to the database or the
  logs. To limit sealed sends and anonymous bundle fetches the server
  holds it in an in-memory counter for a minute or two (the /64 for
  IPv6); the bundle counter's key names the account whose bundle was
  asked for (`construct-server` `key-service/src/main.rs`, `bucket_for`).
- What Apple sees through **push notifications**
  ([Chapter 16](./16-push.md)): for an incoming call today, the caller's
  account id.

Anti-abuse tokens (Privacy Pass) accompany sealed sends. Server-side token
**enforcement** (`MSG_STEALTH_TOKEN_POLICY`) runs in `warn` mode: a message
without a token is counted and delivered.

### Historical device adversary

Capability: after a session has been used for some period of time,
obtain a snapshot of a participating device's state (key material at
rest, session state, message history).

Konstruct guarantees:

- Past message confidentiality up to the moment of compromise
  (forward secrecy via the Double Ratchet's per-message key derivation
  and key eviction).
- Self-healing of future messages after at most one round-trip via the
  DH ratchet step — provided the attacker is no longer active in the
  network path. Against an adversary who also has a quantum computer
  the classical step does not heal; post-quantum healing waits for the
  next completed epoch, at most 7 days, and up to about twice that if
  the stolen state is the initiator's with a proposal pending
  ([Appendix B §B.6](./appendix-b-pq-comparison.md#b6-granularity-of-the-post-quantum-guarantee)).

Forward secrecy holds up to the retention window, not to the moment of
compromise. A stolen snapshot contains, besides the current state: up to
3 previous states per peer device, kept for 7 days
(`MAX_PREVIOUS_STATES`, `PREVIOUS_STATE_TTL_SECONDS`,
`construct-core/src/orchestration/session_lifecycle.rs`); the
previous epoch's post-quantum chain (`PQ_CHAIN_RETENTION = 2`,
`construct-core/src/crypto/messaging/double_ratchet/mod.rs`); and up to 1000 skipped message keys for
7 days (`MAX_SKIPPED_MESSAGES`, `MAX_SKIPPED_MESSAGE_AGE_SECONDS`,
`construct-core/src/limits.rs`). Attachments of delivered messages, and
the messages themselves, are on the device for as long as the person
keeps them. Messages those keys open are readable from the snapshot
([Chapter 5 §5.9](./05-message-encryption.md#59-previous-states)).

### Spam / Sybil adversary

Capability: automated mass registration; commodity GPU farms;
disposable IP pools.

Konstruct deters this with a memory-hard proof of work at registration
(Argon2id, see [Cryptographic Primitives](./02-cryptographic-primitives.md))
and server-side rate limits. Full prevention of nation-state-resourced
Sybil attacks is **not** a Konstruct goal — that would require
identity verification, which is incompatible with privacy goals
elsewhere in the design.

## Out of scope (explicit non-goals)

Konstruct does **not** defend against:

- A live compromise of an *unlocked* device at the moment of decrypt.
  If the attacker has the running process, no end-to-end protocol can
  help.
- OS-, kernel-, or secure-enclave-level compromise of the host
  platform. Keys are stored using platform key stores (on iOS, the
  Keychain; crypto and Double-Ratchet session state that must survive a
  background/locked push-decrypt is gated
  `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` —
  `construct-apple` `Security/KeychainManager.swift` `cryptoKeyAccessible`);
  if those primitives are broken, so is everything that relies on them.
- Hardware-level side channels (Spectre, power analysis, EM
  emanations). Software-level constant-time primitives (`subtle`
  crate, audited AEAD implementations) are used where they apply; this
  does not extend to physics.
- Coercion of the user. A protocol cannot stop a person from being
  forced to unlock their phone.

## Post-quantum coverage

"Post-quantum" in this specification means: an adversary who records
traffic today and obtains a cryptographically relevant quantum computer
later learns nothing protected by that layer. The table lists every
layer that uses public-key cryptography, and whether it meets that bar
today. Symmetric primitives (ChaCha20-Poly1305, AES-256-GCM,
HKDF-SHA256) are not listed: at 256-bit keys they are not the weak point.

| Layer | Post-quantum? | Mechanism | Source |
|---|---|---|---|
| 1:1 session handshake | **Yes** | PQXDH v2: an ML-KEM-1024 (Kyber-1024) secret in the root key beside X25519 ([04](./04-session-handshake.md)) | `construct-core/src/crypto/pq_x3dh.rs` |
| 1:1 messages after the handshake | **Yes** | Suite 4: sparse continuous ML-KEM-768 (Kyber-768) ratchet, one post-quantum key per message, a new epoch at least every 7 days ([02 §2.4](./02-cryptographic-primitives.md)) | `construct-core/src/crypto/messaging/double_ratchet/internals.rs` |
| Attachments | **Yes**, through the message | AES-256-GCM, key carried inside the 1:1 message; blob padded to a Padmé bucket since construct-core 0.33.0 ([02 §2.2.3](./02-cryptographic-primitives.md#223-chacha20-poly1305-aead)) | `construct-core/src/media.rs` |
| Prekey bundle authentication | **Yes** | Ed25519 + ML-DSA-65 (Dilithium-3) hybrid signatures, required before PQXDH | `construct-core/src/orchestration/pq_prekey_plan.rs` |
| History transfer between own devices | **Yes** | Channel key from X25519 **and** ML-KEM | `construct-core/src/history/channel.rs` |
| Sealed sender: who sent a message, **after first contact** | **Yes** (construct-core 0.26) | Session envelope: keyed from the session's PQXDH v2 root, writer found by a tag ([08](./08-metadata-privacy.md)) | `construct-core/src/crypto/sealed_sender/envelope.rs`, `construct-core/src/crypto/sealed_sender/book.rs` |
| Sealed sender: who sent a session's **first** message | **Yes** (construct-core 0.27) | First-flight box: X25519 plus the handshake's ML-KEM-1024 secret; the certificate and the whole handshake header are inside ([08](./08-metadata-privacy.md)) | `construct-core/src/crypto/sealed_sender/first_flight.rs` |
| **Other sealed boxes** | **Partly** | A DECRYPTION_ERROR about an enveloped message goes back along the session envelope (post-quantum). One about a failed first message, and device metadata sealed to sibling devices, are still the X25519 box | `src/crypto/sealed_sender/mod.rs` (`seal_to_x25519_public`), `src/crypto/decryption_error.rs`, `src/uniffi_bindings.rs` (`seal_to_device_key`) |
| **Server-signed objects** | **No** (authentication) | Sender certificates and Key Transparency tree heads are judged by Ed25519. Hybrid Ed25519 + ML-DSA-65 server keys delegated by an offline root are implemented in the core (0.32.0, [03 §3.11](./03-identity-key-hierarchy.md#311-server-signing-keys-rooted-offline)) but decide nothing until a root is pinned, and none is. A future quantum attacker could forge an Ed25519 signature; it cannot use that to read recorded traffic. After first contact a peer is held by its pinned KEM identity key, not the certificate ([04](./04-session-handshake.md)) | `src/crypto/sealed_sender/mod.rs` (`verify_sender_cert`, `check_signature`), `src/crypto/key_transparency.rs` (`verify_proof`), `src/crypto/server_trust.rs` (`PINNED_ROOTS`, empty) |
| Devices of one account vouching for each other | **Yes** | Device certificates signed with Ed25519 + ML-DSA-65 ([14](./14-own-devices.md)) | `src/crypto/device_certificate.rs` |
| Account recovery | **Yes** | The recovery key is hybrid, Ed25519 + ML-DSA-65, and the server accepts no other since 2026-11-01 ([11](./11-account-recovery.md)) | `src/crypto/recovery.rs`, `construct-server` `identity-service/src/recovery.rs` |
| **Device sign-in to the server** | **No** (authentication) | An Ed25519 device signature opens a session. A forgery would act on the account at the server; it does not decrypt messages | `src/crypto/handshake/signing.rs` |
| **Calls** | **Yes** (since 2026-10-01) | DTLS 1.3 with X25519MLKEM768 for the SRTP keys ([10](./10-calls.md)). Chosen by the two endpoints: a peer whose build does not offer the group gets X25519 alone, and the app cannot see which was agreed | libwebrtc field trial `WebRTC-EnableDtlsPqc`, construct-apple `WebRTCSession.swift` |
| **Group messaging (MLS)** | **No** | `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` ([12](./12-group-messaging.md)); no shipping product surface | `src/group/mls_store.rs` |
| **Privacy Pass tokens** | **No** (anti-abuse only) | VOPRF over Ristretto255 ([09](./09-privacy-pass.md)). A quantum attacker could mint tokens; blinding still keeps a redeemed token unlinkable to its issuance | `src/crypto/privacy_pass/mod.rs` |
| **Transport TLS** | **Partly** | VEIL: the client's TLS profiles use rustls on `aws-lc-rs` and offer X25519MLKEM768 first, then X25519, P-256, P-384; whether it is agreed depends on the front, whose relay crate is built for it. QUIC: rustls with the `ring` provider, which offers no hybrid group. The iOS direct gRPC path uses the system TLS stack, whose hybrid support has not been verified against the server ([06](./06-transport.md)). TLS is not what keeps message content confidential either way | `construct-veil/src/tls_fingerprint.rs`, `construct-transport/Cargo.toml` |

The rows marked **No** or **Partly** are tracked as `PQC-1`…`PQC-6` in
[Chapter 7 §7.3](./07-implementation-status.md#73-open-security-issues).

## Security goals — formal statement

| Goal | Mechanism (chapter) | Guaranteed against |
|---|---|---|
| Confidentiality | X3DH/PQXDH + Double Ratchet AEAD ([04](./04-session-handshake.md), [05](./05-message-encryption.md)) | Network, server (honest-but-curious or malicious) |
| Integrity & authentication | ChaCha20-Poly1305 AEAD with bound AD ([05](./05-message-encryption.md)) | Network, server |
| Forward secrecy | Per-message key derivation + chain key eviction ([05](./05-message-encryption.md)) | Historical device compromise |
| Post-compromise security | DH ratchet step after one round-trip ([05](./05-message-encryption.md)) | Network compromise of a single session |
| Replay resistance | A message key is used once; the orchestrator also refuses a message id it has handled ([05](./05-message-encryption.md)) | Network |
| Post-quantum confidentiality of 1:1 content | PQXDH v2 (ML-KEM-1024) and the Suite 4 ratchet (ML-KEM-768) ([04](./04-session-handshake.md), [02](./02-cryptographic-primitives.md)) — not every layer, see [Post-quantum coverage](#post-quantum-coverage) | A future quantum-equipped attacker replaying recorded traffic |
| Identity unforgeability | Ed25519 + ML-DSA-65 hybrid signatures over prekey bundles ([03](./03-identity-key-hierarchy.md)) | Network, server |

## Trust assumptions

- **Trusted today** (would compromise security if breached): the local
  device's OS and key store; the bundled `construct-core` binary; the
  audited Rust cryptography crates listed in
  [Cryptographic Primitives](./02-cryptographic-primitives.md); the
  user's choice not to expose their device to an active attacker.
- **Untrusted**: the network path; the server, for message content and
  for who wrote a message; other people, until they are added as contacts.
- **Trusted with a warning**: a device the server says belongs to a peer and
  that no device already known vouches for. It receives messages, and the
  person is told ([Chapter 14 §14.3](./14-own-devices.md#143-device-certificates)).
- **Trusted once, at first contact**: a peer's keys come from the server
  the first time, or from a signed invite. Key Transparency and the
  safety number are what can show that the server lied
  ([Chapter 13](./13-key-transparency.md)).

The remainder of this specification proceeds from this threat model.
A property described later as "secure" means "secure against the
adversary classes above and no others".
