# Components and Repositories

> **Orientation chapter.** Where the code is, what each part decides, and
> where to start reading. Descriptive.

Konstruct is a Rust core, one server, and clients that are shells around the
core. The rule that divides the work: **the core decides; the client
executes.** A decision that two clients must make identically for a message
to be readable — cryptography, session state, the lifecycle of a message —
is in the core. A client does the network, the screen and the platform's key
store.

## The repositories

All are under [github.com/konstruct-msg](https://github.com/konstruct-msg).

| Repository | What it is | Language | Licence |
|---|---|---|---|
| `construct-core` | Cryptography, sessions, the message codec, calls, history transfer, the local database, the shared client rules | Rust | Apache-2.0 |
| `construct-protos` | The wire schema (protobuf) and the conformance vectors every client runs | protobuf, JSON | Apache-2.0 |
| `construct-transport` | gRPC over QUIC: the fast direct path | Rust | Apache-2.0 |
| `construct-veil` | VEIL, the censorship-resistant path, and the relay that serves it | Rust | MPL-2.0 |
| `construct-server` | The server: a workspace of seven services | Rust | AGPL-3.0 |
| `construct-apple` | iOS and macOS applications | Swift | MPL-2.0 |
| `construct-android` | Android application | Kotlin | MPL-2.0 |
| `construct-client` | A whole client without a user interface, for the desktop and the terminal | Rust | MPL-2.0 |
| `construct-desktop` | Linux and Windows application, on `construct-client` | Rust, TypeScript (Tauri) | MPL-2.0 |
| `construct-protocol` | This specification | Markdown | CC BY 4.0 |

## How they fit together

```text
   ┌────────────────┐ ┌────────────────┐ ┌──────────────────────────┐
   │ construct-apple│ │construct-android│ │ construct-desktop        │
   │ SwiftUI        │ │ Compose         │ │ Tauri                    │
   └───────┬────────┘ └───────┬─────────┘ └────────────┬─────────────┘
           │ UniFFI           │ UniFFI                 │ Rust
           │                  │                 ┌──────┴──────────┐
           │                  │                 │ construct-client│
           │                  │                 └──────┬──────────┘
   ┌───────┴──────────────────┴────────────────────────┴─────────────┐
   │ construct-core   sessions · codec · calls · history · rules     │
   │   store (SQLCipher)   server-trust   rules                      │
   └───────────────────────────────┬─────────────────────────────────┘
                                   │ bytes
   ┌───────────────────────────────┴─────────────────────────────────┐
   │ gRPC over:  construct-transport (QUIC) · HTTP/2 · construct-veil│
   └───────────────────────────────┬─────────────────────────────────┘
                                   │
   ┌───────────────────────────────┴─────────────────────────────────┐
   │ construct-server   identity · key · messaging · media · group · │
   │                    signaling · veil      PostgreSQL · Redis     │
   └─────────────────────────────────────────────────────────────────┘
```

Apple and Android call the core through UniFFI bindings generated from
`construct-core/src/construct_core.udl`. The desktop links it as a crate.

## Inside the core

| Directory | Holds | Chapter |
|---|---|---|
| `src/crypto/handshake`, `src/crypto/messaging` | X3DH + PQXDH, the Double Ratchet | [4](./04-session-handshake.md), [5](./05-message-encryption.md) |
| `src/crypto/sealed_sender` | Session envelope, first flight, the sender's certificate | [8](./08-metadata-privacy.md) |
| `src/crypto/privacy_pass` | Anonymous tokens, the intake tag | [9](./09-privacy-pass.md) |
| `src/crypto/key_transparency.rs`, `server-trust/` | What the server signs, and how it is checked | [13](./13-key-transparency.md), [3](./03-identity-key-hierarchy.md) |
| `src/orchestration` | The session machine: what to open, what to send, what to keep | [5](./05-message-encryption.md) |
| `src/group` | Groups over MLS | [12](./12-group-messaging.md) |
| `src/history` | Moving the transcript to another device | [14](./14-own-devices.md) |
| `src/cfe` | The format persisted state is written in | [6](./06-transport.md#63-cfe--construct-frame-encoding) |
| `src/traffic_protection` | Padding and the send delay | [8](./08-metadata-privacy.md) |
| `store/` | The local database | [17](./17-storage-on-device.md) |
| `rules/` | Decisions that are not cryptography, but that every client must make alike | below |

`construct-core` touches no network, file or clock of its own. A client hands
it bytes and the time; it answers with bytes and a list of actions. `store/`
is the one part that does input and output.

### The shared rules

`rules/` (crate `construct-rules`) exists because three clients with three
copies of a small decision drifted apart, and nobody saw it until a message
failed to appear. Each module is a pure function or state machine.

| Modules | Decide |
|---|---|
| `stream_cursor`, `mailbox_gap`, `send_failure`, `fanout_retry` | Which messages are done with, what was lost, what is sent again |
| `transport_route`, `veil_fronts` | Direct or through VEIL; which relay |
| `access_renewal`, `device_refusal` | When to sign in again; when a refusal means this device was removed |
| `device_join`, `device_set`, `read_sync` | Linking a device; the peer's devices; read marks between own devices |
| `call_machine`, `calls` | The state of a call |
| `account_address`, `intake`, `privacy_pass` | Addresses, contact tags, the token wallet |
| `block_sync`, `reactions`, `names`, `media_id` | Blocks, reactions, which name is shown, media identifiers |

## Inside the server

Seven services behind one edge proxy. Schemas are in `construct-protos`
`services/`.

| Service | gRPC services | Does |
|---|---|---|
| `identity-service` | Auth, Device, DeviceLink, User, Invite, ServerTrust | Registration, sign-in, devices, contact requests, sender certificates, recovery, the keys the server signs with |
| `key-service` | Key | Prekey bundles; the key transparency log |
| `messaging-service` | Messaging, Notification, Sentinel | Delivery, push, abuse limits; federation over HTTP |
| `media-service` | Media, Sticker | Encrypted blobs, kept 7 days |
| `group-service` | Mls, Channel | Group messages and channels |
| `signaling-service` | Signaling | Call set-up and relay credentials |
| `veil-service` | Veil | The signed list of VEIL relays |

A message waiting for a device is in a Redis stream, for 7 days at most.
Accounts, devices and public keys are in PostgreSQL. What each store reveals
is in [Chapter 8](./08-metadata-privacy.md).

## Where to start reading

| To understand | Start at |
|---|---|
| How a message is encrypted | `construct-core/src/crypto/messaging/double_ratchet`, [Chapter 5](./05-message-encryption.md) |
| How a session opens | `construct-core/src/crypto/handshake`, [Chapter 4](./04-session-handshake.md) |
| What the server can see | `construct-server/messaging-service/src/envelope.rs`, [Chapter 8](./08-metadata-privacy.md) |
| How to write a client | `construct-client/crates/construct-client`: a complete one, in Rust, without a screen |
| What every client must agree on | `construct-protos/conformance`: vectors with their checkers |
