# Implementation Status

What is built, what is not, and what is known to be wrong. The other chapters
say how the protocol works; this one says how much of it you can rely on today.

Checked on 2026-12-11 against `construct-core` 0.96.0, the server's `main`
branch, the Apple client's `develop` and the Android client's `main`.

## 7.1 Component matrix

**In use** means every current client and the server run it. **Built** means the
code exists and is tested, but something named in the row keeps it out of use.

### Cryptography

| Component | Status | Where it lives |
|---|---|---|
| PQXDH v2 handshake (X25519 + ML-KEM-1024) | In use, mandatory. There is no classical path. [Ch. 4](./04-session-handshake.md) | `src/crypto/handshake/x3dh.rs`, `src/orchestration/pq_prekey_plan.rs` |
| Kyber prekeys signed with Ed25519 and ML-DSA-65 | In use; a missing or invalid signature refuses the session | `src/crypto/kyber_prekey_auth.rs` |
| The initiator proves its KEM identity key | In use, mandatory; pinned on first use | `src/orchestration/orchestrator/session_opening.rs` |
| Double Ratchet, associated data v4 | In use. [Ch. 5](./05-message-encryption.md) | `src/crypto/messaging/double_ratchet/` |
| Suite 4: a post-quantum key for each message (ML-KEM-768) | In use, mandatory. [Ch. 2 §2.4](./02-cryptographic-primitives.md#24-suite-4--sparse-continuous-pq-ratchet-per-message-chains) | `src/crypto/messaging/double_ratchet/internals.rs` |
| Previous session states, DECRYPTION_ERROR | In use. A session renews by sending. [Ch. 5 §5.9](./05-message-encryption.md) | `src/orchestration/session_lifecycle.rs`, `src/crypto/decryption_error.rs` |
| Opening from the sender certificate, with no bundle fetch | In use. [Ch. 4 §4.4](./04-session-handshake.md) | `src/orchestration/orchestrator/session_opening.rs` |
| Sealed sender, session envelope, first-flight box | In use for every message, with no switch. [Ch. 8](./08-metadata-privacy.md) | `src/crypto/sealed_sender/` |
| Media sealed and padded by the core | In use | `src/media.rs` |
| Privacy Pass tokens | In use. The server counts missing and bad tokens and delivers anyway (`warn`). [Ch. 9](./09-privacy-pass.md) | `src/crypto/privacy_pass/`, `construct-server/messaging-service/src/token_redeem.rs` |
| Intake tags | In use | `src/intake.rs`, `rules/src/intake.rs`, `construct-server/messaging-service/src/intake.rs` |
| Key transparency | Inclusion proofs in use. A split view is not detected. [Ch. 13](./13-key-transparency.md) | `src/crypto/key_transparency.rs`, `construct-server/key-service/src/kt.rs` |
| Server keys rooted offline | Built, not in force: no root is pinned (`PINNED_ROOTS` is empty). [Ch. 3 §3.11](./03-identity-key-hierarchy.md#311-server-signing-keys-rooted-offline) | `src/crypto/server_trust.rs`, `server-trust/src/lib.rs` |
| Groups (MLS) | Built in the core and the server; no client shows groups. [Ch. 12](./12-group-messaging.md) | `src/group/mls_store.rs`, `construct-server/group-service/src/main.rs` |

### Account and devices

| Component | Status | Where it lives |
|---|---|---|
| Registration: keys and proof of work, no phone or email | In use | `src/pow.rs` |
| Recovery phrase, hybrid recovery key | In use. [Ch. 11](./11-account-recovery.md) | `src/crypto/recovery.rs` |
| Recovery by shares | On Apple devices only | `src/crypto/social_recovery.rs` |
| Several devices, device certificates | In use, early beta. [Ch. 14](./14-own-devices.md) | `src/crypto/device_certificate.rs` |
| History transfer to a new device | In use, between Apple devices | `src/history/` |
| Invites, contact cards, account addresses | In use. [Ch. 15](./15-contacts-and-invites.md) | `src/invite.rs`, `src/contact_card.rs`, `rules/src/account_address.rs` |

### Network

| Component | Status | Where it lives |
|---|---|---|
| gRPC over HTTP/2, and over QUIC | In use. [Ch. 6](./06-transport.md) | `construct-transport/src/client.rs` |
| VEIL (`veil-front`) | In use on Apple devices, Android, Linux and Windows | `construct-veil/src/veil/coordinator.rs` |
| Push notifications | In use. [Ch. 16](./16-push.md) | `construct-server/crates/construct-apns/src/types.rs` |
| Audio and video calls, 1:1 | In use on Apple devices and Android. [Ch. 10](./10-calls.md) | `rules/src/call_machine.rs` |
| Federation between servers | Built; never run between two operators | `construct-server/messaging-service/src/federation.rs` |
| Delivery between devices without a server | Not built | |

### Assurance

| Component | Status |
|---|---|
| External audit | Not performed |
| Machine-checked proofs | Small parts only, with Kani: padding, the wire header, suite ids, device ids, the arithmetic of recovery shares (`src/proofs/`, `src/crypto/social_recovery.rs`). Nothing about the handshake or the ratchet |
| Fuzzing | Four targets, for the two binary formats that read bytes from outside: CFE and the wire payload (`fuzz/fuzz_targets/`) |

## 7.2 Platform matrix

| Platform | Status |
|---|---|
| iOS | Beta through TestFlight. Not in the App Store |
| macOS | Beta: notarised disk images |
| Android | Beta: signed packages in the repository's releases. Not in a store. Does not need Google Play Services |
| Linux, Windows | Early builds of `construct-desktop`: packages for Linux, unsigned installers for Windows. No call media |
| Terminal | `construct-tui`, not developed at the moment |
| Web | Not planned: a web page cannot keep keys safe from the server that sends it its code |

[Components and Repositories](./components.md) says what each is built from.

## 7.3 Open security issues

What can go wrong today and is not fixed. Things Konstruct does not try to
prevent are in [Chapter 1](./01-threat-model.md#out-of-scope-explicit-non-goals).

| Tag | Severity | What is wrong | What would fix it |
|---|---|---|---|
| `KT-1` | High | A server that shows one person a false key, and shows it consistently, is not caught. Inclusion proofs are checked, but nobody compares tree heads. | A witness, or gossip of tree heads between clients ([Ch. 13](./13-key-transparency.md)). |
| `BS-3` | High | When a peer has run out of one-time prekeys, the session opens without one and the user is not told. The first messages are then protected, until the signed prekey is deleted, only by keys that live for weeks. ML-KEM-1024 still takes part. | Tell the application. |
| `PUSH-1` | Medium | A call push tells Apple who is calling: the caller's account id, the call id, audio or video, and the time. Message pushes carry nothing. | Let the notification extension announce the call from the encrypted message, so the push is empty ([Ch. 16](./16-push.md)). |
| `VEIL-1` | Medium | The capability a client shows a VEIL relay is the same on each connection, so a relay can link the connections of one installation. It does not learn the account. | One-time tokens. The relay accepts them (`veil-auth-v4`); the server does not issue them yet. |
| `PQR-3` | Medium | Suite 4 carries its 1184- or 1088-byte object whole, outside the padding, on each message until the peer answers. The server sees when an exchange is in flight. | Erasure-coded chunks inside the padding. |
| `PQR-5` | Medium | After a device state is stolen, post-quantum secrecy comes back within 16 changes of direction or 7 days, and up to twice that for the side that generates the keys. Signal's SPQR needs a few messages. [Appendix B](./appendix-b-pq-comparison.md#b6-granularity-of-the-post-quantum-guarantee) | Continuous epochs, alternating roles; together with `PQR-3`. |
| `PQR-4` | Low | Chains of only two post-quantum epochs are kept. A message that arrives later than two full exchanges is lost, with an error. | Counters (`src/orchestration/reorder_stats.rs`) will show whether this happens in real use. |
| `PQC-1` | Low | Two sealed boxes are X25519 only: a DECRYPTION_ERROR about a first message, and the metadata one's own devices share. | A hybrid box. |
| `PQC-2` | Low | Sender certificates and tree heads are judged by Ed25519. | Create the offline root and pin it. |
| `PQC-3` | Low | A device signs in to the server with Ed25519. A forgery acts on the account; it reads no message. | A hybrid signature. |
| `PQC-5` | Low | The MLS ciphersuite is classical. | Choose a hybrid one before groups ship. |
| `PQC-6` | Low | QUIC's TLS is classical (`ring`). VEIL offers X25519MLKEM768 first. What iOS and the server agree on the direct path has not been measured. Message content depends on none of them. | Another TLS provider for QUIC; a measurement. |
| `SEC-009` | Low | Session state lies in the platform's key store as the core exports it, with no second layer of encryption. | Wrap it with a key of its own at export. |

## 7.4 What the tests cover

Unit and integration tests run on each change in every repository. In the core
they cover the handshake and the ratchet end to end between two simulated
devices, every reason to refuse a session, and the life of previous states.

What two clients must agree on byte for byte is pinned by **test vectors** in
[construct-protos/conformance](https://github.com/konstruct-msg/construct-protos/tree/main/conformance).
Each client runs them against its own code:

| Vectors | What they fix |
|---|---|
| `knst_frame.json`, `knst_content_types.json` | the plaintext frame and the table of message types |
| `knst_invite.json`, `knst_contact_card.json`, `knst_profile_share.json` | invites and contacts |
| `knst_device_certificate.json`, `knst_device_copy_tag.json`, `knst_safety_number.json` | devices and the number two people compare |
| `knst_history_snapshot.json`, `knst_read_markers.json` | what one's own devices exchange |
| `knst_server_trust.json`, `knst_token_seal.json` | server signatures, sealed tokens |
| `knst_sticker_pack.json`, `knst_sticker_ref.json` | stickers |
| `transport_route.json` | which path the next call takes |

Not covered: two servers talking to each other, an attack by an outside team, a
formal proof of the protocol.

## 7.5 Building it yourself

The core's `main` publishes a build of the libraries for each change that alters
them. A client names one build and its SHA-256 in `construct-core.lock`, and will
not build against another:

```bash
git clone https://github.com/konstruct-msg/construct-apple
cd construct-apple
scripts/check_core_pin.py libs     # fetches the locked core; needs no Rust
```

To build the core from source, with Rust 1.100:

```bash
git clone https://github.com/konstruct-msg/construct-core
cd construct-core
cargo test --features mac
```

Plain `cargo test` leaves out groups and what the clients link. We
do not claim that two builds come out identical byte for byte.

## 7.6 Versions

This document follows [Semantic Versioning](https://semver.org/): the major
number changes when the wire does incompatibly, the minor when something is
added, the patch for editing. While it is 0.x, an incompatible change moves the
minor number. The libraries and clients have versions of their own.
