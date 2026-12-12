# Identity & Key Hierarchy

This chapter specifies, for an interoperable Konstruct implementation,
**what keys exist, how long they live, where they are stored, and what
each one is used for**. The structure mirrors the Signal Protocol's
X3DH / Double Ratchet decomposition into long-term, medium-term, and
ephemeral key material, extended with a parallel set of post-quantum
keys.

The keywords MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY in this
chapter are to be interpreted as described in
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

## 3.1 Identity model

An **account** has two names. The server's is a 36-character UUID issued
at registration; it MUST be treated as opaque. Its **address** is the
Ed25519 recovery public key its recovery phrase derives
([Chapter 11](./11-account-recovery.md)), which does not depend on a
server; an invite and a contact card carry it
([Chapter 15](./15-contacts-and-invites.md)). All cryptographic
operations are bound to device keys, not to either name.

An account has one or more active **devices**. All E2EE key
material is device-scoped: the server stores public keys only, never
private keys, and the key-service protobuf explicitly treats all keys
as device-specific (`construct-server/shared/proto/services/key_service.proto`).
A device is uniquely identified by a 32-character hex string derived
deterministically from its identity public key (see §3.4).

Implementations MUST NOT mix the two identifier spaces — using a
device-id where a user-id is expected (or vice versa) breaks the
Associated Data (AD) check in the Double Ratchet AEAD and causes
permanent decryption failure. The reference implementation enforces
this through distinct types (`ServerUserId`, `CryptoDeviceId`) in the core
and in each client.

## 3.2 Key inventory

A registered identity holds, at minimum, the following key material.
All keys MUST be generated with cryptographically secure randomness;
the reference uses `rand::rngs::OsRng`.

| Key | Algorithm | Lifetime | Size (pub / priv) | Role |
|---|---|---|---|---|
| Identity key (IK) | X25519 | Permanent | 32 B / 32 B | Long-term key agreement seed |
| Signing key (SK) | Ed25519 | Permanent | 32 B / 32 B | Signs prekeys; signs the device in at the server |
| Signed prekey (SPK) | X25519 | Rotate weekly; clean peer acceptance ≤ 30 days | 32 B / 32 B | Medium-term, rotated periodically |
| One-time prekeys (OPK) | X25519 | Single use | 32 B / 32 B | Consumed on first message |
| ML-KEM-1024 signed prekey (KEM-SPK; proto name `kyber_pre_key`) | ML-KEM-1024 | Rotate periodically; refused by peers when its signed `created_at` is > 30 days old | 1568 B / 64 B seed | Post-quantum part of every handshake |
| ML-KEM-1024 one-time prekeys (KEM-OPK; proto name `kyber_one_time_pre_key`) | ML-KEM-1024 | Single use | 1568 B / 64 B seed | Post-quantum, consumed on use |
| Hybrid signature identity key | Ed25519 + ML-DSA-65 | Permanent; required to be opened to | 1984 B / 2016 B | Signs prekeys; vouches for the account's other devices ([14](./14-own-devices.md)) |

The X25519 and Ed25519 sizes are fixed by the underlying curves
(Curve25519, Edwards25519). The ML-KEM-1024 sizes are fixed by NIST
FIPS 203 (public key 1568 bytes, ciphertext 1568 bytes); the core keeps
the secret as the 64-byte seed it was generated from. ML-KEM-768 appears
only in the Suite 4 ratchet, never as a published prekey. The
hybrid signature sizes come from the implemented Ed25519 + ML-DSA-65
format in `construct-core/src/crypto/suites/hybrid.rs`.

## 3.3 Long-term keys

### Identity key (IK)

The X25519 long-term key. It MUST be generated once at registration
and never rotated for the lifetime of the identity. Rotating it
constitutes destroying the identity.

The private half MUST be stored in the platform's secure key store
under an "after-first-unlock" access class equivalent (iOS:
`kSecAttrAccessibleAfterFirstUnlock`; Android: hardware-backed
Keystore with equivalent flag). The public half is published in the
registration bundle (§3.6) and is what other parties run X25519
against.

### Signing key (SK)

A separate Ed25519 keypair. It signs prekeys (§3.5), the binding of the
hybrid identity key (§2.3.3), and the request that signs the device in
at the server. Every signed message begins with its own label, so a
signature made for one use does not verify as another. Like the IK, it
is permanent and stored in the platform key store. The split between IK (key
agreement) and SK (signatures) follows the Signal convention and lets
each algorithm be replaced independently.

A Konstruct signature, where it appears in this specification, is the
64-byte EdDSA signature over the canonical encoding of the signed
artefact, verified with `ed25519_dalek::VerifyingKey::verify`.

## 3.4 Device identifier

`device_id` is the stable device key identifier used for device
inventory, safety-number UX, Key Transparency leaves, and the
`contact_id` every session is keyed by. It is derived from the device identity public key as:

```
device_id = LOWER_HEX(SHA-256(IK_pub))[0..32]
```

i.e. the lower-case hexadecimal SHA-256 of the 32-byte X25519 identity
public key, truncated to 32 characters (`construct-core/src/device_id.rs`).
An interoperable implementation MUST produce the same value from the
same `IK_pub`.

`device_id` **is** the Double Ratchet AEAD sender/receiver identifier:
a session is a ratchet between two devices, and AD version 3 binds the
two device ids plus the session id (§5.4). The core checks that a peer's
identity key derives to the `contact_id` a session is addressed by before
it seals a first flight to it (`construct-core/src/orchestration/orchestrator/session_opening.rs`).
The server's account UUID never enters the session layer.

## 3.5 Medium-term keys: signed prekeys

### X25519 signed prekey (SPK)

The SPK is an X25519 keypair generated at registration. The shipping
client rotates its own SPK every 7 days and force-rotates around day 8
(`construct-apple` `Services/Crypto/PreKeyRotationService.swift`).
The Rust core's clean peer-freshness boundary is
`SPK_MAX_AGE_SECS = 30 * 24 * 3600`
(`construct-core/src/limits.rs`). A bundle older
than this boundary is stale for the clean session-init path; the
reference also exposes an explicit degraded
`init_session_allowing_stale` path that skips only the freshness check
while still verifying signatures (`construct-core/src/uniffi_bindings.rs`).
A client that comes upon a stale bundle first waits and asks again: for
how long, and whether it asks at all, is the core's decision
(`construct-core/src/orchestration/stale_spk_plan.rs`), because a peer
that was merely off will rotate as soon as it wakes.

The SPK carries a `spk_rotation_epoch: u32`. Each rotation increments
this counter monotonically. The current prekey signature does not
include the epoch; clients use the epoch and timestamp as freshness
signals beside the signed key.

When the application rotates the SPK, it MUST upload the new
(public-key, signature, epoch) tuple to the server and SHOULD retain
the previous SPK private half briefly so in-flight first messages that
referenced the old bundle can still decrypt.

The Ed25519 signature over the X25519 SPK is computed over:

```
b"KonstruktX3DH-v1" || [0x00, 0x01] || SPK_pub
```

### ML-KEM-1024 signed prekey (KEM-SPK)

An ML-KEM-1024 encapsulation key, the post-quantum counterpart of the SPK
(Chapter 4 §4.3). Every Kyber prekey — signed and one-time — is signed
over its creation time:

```
b"KonstruktX3DH-v1" || [0x00, 0x11] || created_at (u64 BE, unix seconds) || KEM_pub
```

twice: with the Ed25519 signing key and with the hybrid identity key
(`construct-core/src/crypto/kyber_prekey_auth.rs`). `created_at`
is under both signatures because the bundle's upload time
(`kyber_spk_uploaded_at`) is the server's own, unsigned claim. An initiator
refuses a KEM-SPK whose signed `created_at` is more than 30 days old, and
unlike the classical SPK there is no stale-tolerant override: for a Kyber
key, skipping the check is the replay attack itself.

The v1 sign-message (suite byte `0x10`, a 768-bit key, no time) is retired;
a v1 signature MUST NOT verify as v2. The protobuf field names still say
`kyber_*`.

The old secrets of a rotated SPK and KEM-SPK are kept for 14 days
(`SPK_RETENTION_AFTER_ROTATION_SECS`, `construct-core/src/limits.rs`): the relay
queue holds a message for 7 days (`QUEUE_TTL_SECS`, the server's
`MESSAGE_TTL_DAYS`), and a handshake to the old key must still open.
An initiator does not write on a handshake its
peer has not answered within 7 days (`MAX_UNANSWERED_HANDSHAKE_AGE_SECS`):
it retires the state and opens a new one from a fresh bundle. The three
numbers are one inequality, checked when the core compiles —
handshake age + queue ≤ retention — because a first flight is sealed under
its handshake's secret (Chapter 8, "First flight"), and one that outlives
its prekey names no writer and gets no answer.

## 3.6 Ephemeral / one-time prekeys

### X25519 one-time prekeys (OPK)

A pool of single-use X25519 keypairs uploaded with the registration
bundle. Each OPK has a `u32` identifier; the X3DH initiator (Alice)
selects one and the server marks it consumed.

If the OPK pool drops below an implementation-defined threshold (the
reference uses 20), the client MUST upload fresh OPKs. Running out of
OPKs falls back to a 3-DH handshake without the OPK component, which
has reduced forward secrecy (the protocol's `BS-3` open issue — see
[Implementation Status](./07-implementation-status.md)).

### ML-KEM-1024 one-time prekeys (KEM-OPK)

A pool of single-use ML-KEM-1024 encapsulation keys, each signed like the
KEM-SPK (with its own `created_at`). The initiator prefers a KEM-OPK;
without one, or if the offered one fails its checks, it encapsulates to
the KEM-SPK and sets `kyber_otpk_id = 0`. Without a KEM-SPK that passes
its checks, no session is created: there is no classical fallback.

## 3.7 Per-session keys (Double Ratchet)

Once X3DH completes (Chapter 4), the session state machine maintains:

| Symbol | Role |
|---|---|
| RK | 32-byte root key, mixed into each DH ratchet step |
| CK_s, CK_r | Sending and receiving chain keys (32 B each) |
| MK_n | Per-message keys (32 B), derived from a chain key, used once, then deleted |
| DHs, DHr | Local sending DH keypair and remote DH public |
| Ns, Nr, PN | Sending counter, receiving counter, previous-chain length |
| `current_pq_epoch`, PQ epoch chains, PQ skipped keys, pending PQ exchange/ciphertext | Suite 4 sparse continuous PQ ratchet state (per-message chains, §2.4), absent or inert in Suite 1/2 |

The Double Ratchet operations on these are specified in
[Chapter 5](./05-message-encryption.md). Suite 4 state is persisted
inside the CFE session-state payload as `CfePqRatchetStateV2` (CFE field
`pqr2`; `construct-core/src/cfe/types.rs`). The earlier `pqr` key
(`CfePqRatchetStateV1`, one stored epoch secret) is retired with
Suite 3 and ignored on an old blob rather than migrated — a suite-3
session is not restored at all (§2.4). Per-message keys MUST
be zeroed immediately after AEAD decrypt; the reference uses
`zeroize::Zeroizing`.

## 3.8 Key storage at rest

The reference implementation stores keys with the following access
classes; an interoperable implementation SHOULD provide an equivalent
guarantee on its platform:

| Key | Access class |
|---|---|
| IK_priv, SK_priv | After-first-unlock, device-only, non-syncable |
| Session state, CFE records (incl. `dh_ratchet_private`, RK, chain keys) | After-first-unlock, device-only — a push decrypt runs while the device is locked (`construct-apple` `Security/KeychainManager.swift`) |
| Access token (24 h; there is no refresh token) | After-first-unlock |
| `device_id` (derived value) | After-first-unlock |

The session record holds `dh_ratchet_private` in the clear inside the
platform key store's own protection. A further layer of encryption is
open work, `SEC-009`. Messages and contacts are kept apart from keys, in
an encrypted database ([Chapter 17](./17-storage-on-device.md)).

## 3.9 Public key bundle (wire format)

The directory bundle is a protobuf `PreKeyBundle`, not a packed binary
struct. Protobuf owns scalar encoding on the service boundary; the
canonical byte strings that are signed are specified separately in
§3.5 and §2.3.3. The fields a responder publishes are:

```
PreKeyBundle ::=
    registration_id                  : u32
    identity_key                     : bytes      -- X25519 IK public
    signed_pre_key                   : bytes      -- X25519 SPK public
    signed_pre_key_id                : u32
    signed_pre_key_signature         : bytes      -- Ed25519 over SPK sign-message
    one_time_pre_key                 : optional bytes
    one_time_pre_key_id              : optional u32
    crypto_suite                     : CryptoSuite
    generated_at                     : int64
    spk_uploaded_at                  : int64
    spk_rotation_epoch               : u32

    -- PQXDH v2 (mandatory for opening); proto names say `kyber_*`.
    kyber_pre_key                    : optional bytes  -- ML-KEM-1024 KEM-SPK, 1568 B
    kyber_pre_key_id                 : optional u32
    kyber_pre_key_signature          : optional bytes  -- Ed25519 over the 0x11 sign-message
    kyber_one_time_pre_key           : optional bytes  -- ML-KEM-1024 KEM-OPK, 1568 B
    kyber_one_time_pre_key_id        : optional u32
    kyber_spk_uploaded_at            : optional int64
    kyber_spk_rotation_epoch         : optional u32

    -- Server / transparency / PQ signature extensions.
    bundle_signature                 : bytes
    hybrid_identity_key              : optional bytes  -- 1984 B
    hybrid_identity_signature        : optional bytes  -- 64 B Ed25519 cross-signature
    signed_pre_key_hybrid_signature  : optional bytes  -- 3373 B
    kyber_pre_key_hybrid_signature   : optional bytes  -- 3373 B
    supports_pq_ratchet              : bool            -- deprecated since PQXDH v2 (2026-09-25); ignored, field 24 kept only so the number is never reused
    kyber_pre_key_created_at                : optional u64    -- signed, field 25
    kyber_one_time_pre_key_signature        : optional bytes  -- field 26
    kyber_one_time_pre_key_created_at       : optional u64    -- signed, field 27
    kyber_one_time_pre_key_hybrid_signature : optional bytes  -- field 28
```

The hybrid fields are optional in the schema but required by a client
opening a session (Chapter 4 §4.3). `bundle_signature` (the server's
signature over the bundle) is not a basis of trust: the device signatures
are what make the bundle independent of the server, and the server's
signature does not protect against the server.

A client that opens a session asks for the bundle **without its access
token**, so the request names the peer and not the one who asks
([Chapter 8](./08-metadata-privacy.md)).

The current schema is message `PreKeyBundle` in
`construct-server/shared/proto/services/key_service.proto`.
`supports_pq_ratchet` (field 24) was, before PQXDH v2, a capability flag that let a session
negotiate the PQ ratchet. The PQ ratchet is mandatory now (§2.4) and nothing reads this field: a
conforming server and client alike MUST ignore it. It is not removed
from the schema, only deprecated — reusing field 24 for something else would let an old bundle's
stale byte be misread by a new client.

A bundle consumer MUST verify the SPK signature against the published
Ed25519 verifying key before performing any DH against the SPK. A
bundle that fails signature verification MUST be rejected; the
handshake MUST NOT proceed.

## 3.10 Key rotation summary

| Key | Rotation trigger | Cadence |
|---|---|---|
| IK, SK | None (rotating destroys the identity) | Never |
| SPK, KEM-SPK | Periodic + on app launch if stale | Old secrets kept 14 days after rotation; peers refuse a KEM-SPK whose signed age exceeds 30 days |
| OPK, KEM-OPK | Consumed on each handshake | Re-uploaded when pool < threshold |
| RK, CK_s, CK_r | Every Double Ratchet step | Per message / per round-trip |
| MK | Every message | Used once, then deleted |
| Session state as a whole | Any message carrying the handshake header opens a new state; the replaced one is kept as a previous state (Ch. 5 §5.9). A DECRYPTION_ERROR naming the current state retires it (§5.10). | On demand; also a manual, local reset |

These rotation invariants are what give the protocol its forward
secrecy and post-compromise security properties (Chapters 1 and 5).

## 3.11 Server signing keys, rooted offline

The server signs three kinds of object a client checks: sender
certificates (Chapter 8 §8.3), Key Transparency tree heads (Chapter 13)
and sticker manifests. The design below roots all three in a key that
never touches a server. **It is implemented and not yet in force, because
no root is pinned** (see "Status today").

**The chain.** Both steps are hybrid Ed25519 + ML-DSA-65 signatures
(§2.3; both halves must verify):

```text
root (offline; its public key pinned in the client build)
  └─ delegation: "this key, for this purpose, from not_before to not_after" — signed by a root
       └─ server signature: label(purpose) ‖ kid ‖ body                    — signed by that key

delegation = 0x01 ‖ purpose(1) ‖ BE64(not_before) ‖ BE64(not_after)
             ‖ public_key(1984) ‖ root_signature(3373)                     — 5 375 bytes
root signs   "konstruct/v1/delegation" ‖ 0x01 ‖ purpose ‖ BE64 ‖ BE64 ‖ public_key
kid        = SHA-256("konstruct/v1/kid" ‖ public_key)[0..16]
label      = "konstruct/v1/sender-cert" (purpose 1) | "konstruct/v1/kt-head" (2)
           | "konstruct/v1/sticker-manifest" (3)
```

Every variable-length field of a signed body is length-prefixed
(`BE16` for certificate fields). The Ed25519 certificate signature that
preceded it had neither a label nor length prefixes, so `"ab" ‖ "c"` and
`"a" ‖ "bc"` signed the same bytes. The kid is derived from the key, so
the id a signature names and the key that checks it cannot disagree.
The format is one crate, `construct-core/server-trust/src/lib.rs`, used
by the core, the server and the offline root tool alike; its bytes are
pinned by conformance vectors (`construct-protos/conformance/knst_server_trust.json`).

**What a client accepts** (`ServerKeyRing`,
`construct-core/src/crypto/server_trust.rs`):

1. A delegation is admitted only if a pinned root signed it
   (`verify_rooted`). The platform hands delegations to the core
   (`OrchestratorCore::admit_server_delegations`); a server that serves a
   delegation cannot have made it.
2. A server signature is accepted only from an admitted key, only for the
   purpose its delegation names, only if its signing time falls inside the
   delegation's window, and only if the verifier's clock is no later than
   the window's end plus the purpose's grace: a sender certificate's grace
   is its one-day maximum lifetime plus the relay's 7-day queue; a tree head
   has none (it is checked when fetched); a sticker manifest is not bounded
   (`Purpose::grace_secs`, `server-trust/src/lib.rs`). The grace,
   measured on the verifier's clock, is what ends a leaked key, since its
   holder can write any signing time it likes.
3. With roots pinned, an object that carries the hybrid signature is judged
   by it **alone** — a good Ed25519 signature beside a failing hybrid one
   does not rescue it. An object without the hybrid signature is still
   judged by Ed25519 until `HYBRID_REQUIRED` is set (`server_trust.rs`,
   currently `false`, while servers that do not sign hybrid are still
   answering). A delegation not yet admitted is transient: the open waits
   rather than refuses.

**Status today.** `PINNED_ROOTS` is empty
(`construct-core/src/crypto/server_trust.rs`): no delegation can be
admitted and the hybrid signature decides nothing. Until a root is
pinned, a client judges certificates and
tree heads by Ed25519 against the keys the
platform hands to the core (`set_trusted_server_keys`: the server's
`/.well-known` key and any keys pinned in the app). The server can
therefore still choose the key a client trusts, and server signatures are
not post-quantum (`PQC-2`, [Chapter 7 §7.3](./07-implementation-status.md#73-open-security-issues)).
The decision is made in the core
(`SenderCertificate::verdict`, `key_transparency::verify_proof`), not by
each client, so it changes for every client at once when a root is pinned.
The refusal reasons behind those verdicts (`TrustError`) are listed in
[Appendix A §A.13](./appendix-a-errors.md#a13-server-signature-trust--trusterror).

The root's private half is two 32-byte seeds (Ed25519, ML-DSA-65), each
written as a 24-word BIP-39 phrase — 48 words
(`server_trust::root_words`); it never touches a server.
