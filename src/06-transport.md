# Transport Layer

How Konstruct messages travel between a client and the server: the calls, the
frame a message is packed into, the paths a connection can take, and VEIL, the
path used where the direct one is blocked.

Keywords MUST, MUST NOT, SHOULD, MAY are per
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

## 6.1 Layering overview

```
Plaintext (a KNST frame, Ch. 5 §5.8.4)
   │  padding, Double Ratchet, AEAD                     construct-core
   ▼
WirePayload (§6.2)
   │  session envelope or first-flight box (Ch. 8)      construct-core
   ▼
SealedInner inside SealedSenderEnvelope (protobuf)      the client
   │  gRPC (§6.4)
   ▼
one of three paths
   direct     HTTP/2 over TLS 1.3 on TCP                the platform's gRPC library
   direct     HTTP/3 over QUIC                          construct-transport (iOS stream only)
   VEIL       TLS 1.3 to a front, then HTTP/2 (§6.5)    construct-veil
```

TLS, HTTP/2, TCP and QUIC are standard and out of scope here.

**QUIC.** The iOS client opens its message stream over HTTP/3 when the direct
path is in use, with a fast fallback to HTTP/2. The gateway certificate is
pinned. Some networks throttle or drop QUIC by destination, and nothing done to
the packets changes that, so HTTP/2 stays mandatory. Other clients use HTTP/2.

## 6.2 Wire format (WirePayload)

Every encrypted Konstruct message crosses the wire as a
**WirePayload** — a packed binary frame with the layout defined in
[§5.3](./05-message-encryption.md#53-wire-format-wirepayload-header).
Restated for completeness:

| Field | Type | Size | Description |
|---|---|---|---|
| message_number | u32 LE | 4 B | Double Ratchet sending counter `Ns` |
| dh_public_key | bytes | 32 B | Current sending DH public (`DHs.pub`) |
| otpk_id | u32 LE | 4 B | OPK id consumed by the X3DH initiator; `0` if N/A |
| kyber_otpk_id | u32 LE | 4 B | ML-KEM-1024 one-time prekey id consumed; `0` = the KEM-SPK was used |
| kem_len | u16 LE | 2 B | Length of the KEM ciphertext that follows; `0` when absent |
| prev_chain_length | u32 LE | 4 B | Previous-chain length `PN` |
| suite_id | u16 LE | 2 B | `0x0004` (Suite 4) on every current frame; `0x0003` is refused (§2.4). Flag bits: `0x0100` the PQXDH v2 header is present, `0x0200` the initiator's KEM identity key, `0x0400` the responder's answer to it, `0x0800` the AEAD covers AD version 4 (Ch. 5 §5.4) |
| kem_ct | bytes | `kem_len` B | ML-KEM-1024 ciphertext, 1568 B, on every message of the initiator's first flight (the handshake header) |
| kem_identity | u16 LE len + bytes | 2 + 1568 B | With bit `0x0200`: the initiator's ML-KEM-1024 identity key (Ch. 4 §4.4.4) |
| identity_answer | u16 LE len + bytes | 2 + 1568 B | With bit `0x0400`: the responder's ML-KEM-1024 answer to it |
| pq_ratchet_section | bytes | variable | Present only when `suite_id = 0x0004`; see §5.3 |
| aead_frame | bytes | variable | `nonce(12) || ct(N) || tag(16)` |

Total fixed header size: **52 bytes**
(`construct-core/src/wire_payload.rs`). All numeric fields
in the fixed WirePayload header are little-endian, including the PQ-ratchet section's
`pq_message_epoch`; its `pq_key_index` is minimal unsigned LEB128, not a fixed-width integer
(`construct-core/src/wire_payload.rs`, §5.3).

A WirePayload is the unit of work the Double Ratchet produces and
consumes. It MUST NOT carry plaintext routing fields outside of
`suite_id` and the lengths needed to parse the envelope; metadata such
as sender, recipient, timestamps, and conversation ids belongs in the
sealed envelope, not in the WirePayload itself. The whole WirePayload travels inside the session
envelope or the first-flight box, so the server sees none of its fields.

## 6.3 CFE — Construct Frame Encoding

CFE is the format of everything the core writes for a client to keep: private
keys, session records, queues, wallets. The client stores the bytes in the
platform's key store or in a file and hands them back unread. It is not a wire
format; nothing sends it.

### 6.3.1 Envelope layout

```
CFE envelope (16-byte header + payload) ::=
    magic        : [u8; 2]  = [0x43, 0x46]    -- "CF"
    version      : u8       = 0x01
    msg_type     : u8                          -- §6.3.3
    flags        : u8                          -- reserved, MUST be 0
    reserved     : [u8; 3]  = [0x00; 3]
    payload_len  : u32 LE                      -- length of the MessagePack body
    crc32        : u32 LE                      -- CRC-32 over the payload only
    payload      : [u8; payload_len]           -- MessagePack, named fields
```

Reference: `construct-core/src/cfe/envelope.rs`.

### 6.3.2 Required validations

A reader MUST, in this order, before it parses the payload:

1. Check the magic, the version and that `msg_type` is known.
2. Check that `flags` and the reserved bytes are zero.
3. Reject a `payload_len` above the type's cap, and one that does not match the
   bytes present.
4. Check the CRC.

The cap is 256 KiB for small state and 64 MiB for state that grows with use
(session records, the orchestrator state, key stores, the MLS store). The writer
applies the same cap: a record the reader would refuse is an error when it is
written, not at the next launch.

### 6.3.3 Message types

One registry for every persisted format of every client
(`construct-core/src/cfe/types.rs`). A value is never reused.

| Type | Name | Holds |
|---|---|---|
| `0x01` | PrivateKeys | the device's private keys |
| `0x02` | SessionState | one session record |
| `0x03` | OtpkBundle | one-time prekeys |
| `0x04` | RegistrationBundle | what registration publishes |
| `0x05` | OrchestratorState | queues, the envelope book, processed ids |
| `0x20` | KyberPrivateKeys | ML-KEM-1024 prekeys |
| `0x44` | MlsStore | OpenMLS storage |
| `0x60` | MailboxGapNotice | the "messages may be missing" notice |
| `0x61` | FanoutRetryQueue | devices still owed a copy |
| `0x62` | ReadSyncState | read positions |
| `0x63` | IntakePublished | what was last published of the intake tags |
| `0x64` | PrivacyPassWallet | anonymous tokens |
| `0x68`–`0x6C` | Client… | state one client keeps and no other reads |
| `0x7F` | Generic | |

## 6.4 gRPC service surface

The protobuf definitions are in `konstruct-msg/construct-protos`. The server
splits them over several processes behind one address; see
[Components](./components.md).

| Service | Calls | Access token |
|---|---|---|
| AuthService | `GetPowChallenge`, `RegisterDevice`, `AuthenticateDevice`, `RecoverAccount` | no — they are how one is got |
| AuthService | `GetSenderCertificate`, `IssueTokens`, recovery setup | yes |
| DeviceService | device list, removal, push tokens, device certificates | yes |
| DeviceLinkService | linking a second device | on the linked device's side only |
| UserService | profile, blocking, search by name, contact requests | yes, except `CheckUsernameAvailability` |
| KeyService | `GetPreKeyBundle`, `GetPreKeyBundles` | **no**, deliberately (below) |
| KeyService | upload and rotation of prekeys | yes |
| MessagingService | `SendSealedMessage` | **no**, deliberately (below) |
| MessagingService | `MessageStream`, `GetPendingMessages`, `SendMessage` (own devices), intake tags | yes |
| SignalingService | calls | yes |
| MediaService, StickerService | upload | yes |
| NotificationService, VeilService, MlsService, ChannelService | push settings, VEIL access, groups, channels | yes |

**The access token** is PASETO v4.public, signed by the server, valid 24 hours,
and names the account and the device. There is no refresh token: a device gets a
new one from `AuthenticateDevice` by signing with its own key
([Chapter 3](./03-identity-key-hierarchy.md)). Calls that need it carry
`authorization: Bearer <token>`.

**Two calls carry no token on purpose.** `SendSealedMessage` would otherwise
name the sender ([Chapter 8](./08-metadata-privacy.md)). A fetch of someone's
prekey bundles just before a first message would name the pair. Both MUST go over
a connection that carries no token on any call; a client keeps a separate one.

**`MessageStream`** is the one long-lived call: the server pushes deliveries and
the client sends acknowledgements. Acknowledging moves the device's read position
in its mailbox; it does not tell the sender anything. See
[The Life of a Message](./life-of-a-message.md).

**Bundle fetches** MUST set `consume_one_time_prekey` explicitly: true only when a
session is about to be opened, so that looking at someone's keys does not use up
their one-time prekeys.

## 6.5 VEIL — the path for blocked networks

Where the direct path is blocked, throttled or recognised, the client reaches the
server through **VEIL**. There is one method, **veil-front**: an ordinary TLS 1.3
connection to a *front*, a web server with a real site. The front serves the site
to everyone; a client that proves its access inside TLS gets a tunnel to the
server instead.

```
app's gRPC → 127.0.0.1:port → veil-front client ~~ TLS 1.3 ~~ front ─┬─ valid AUTH → the server
                                                                   └─ anything else → the site
```

| Component | Where |
|---|---|
| Client, coordinator, C interface | `construct-veil/src/` |
| Frames, capabilities, AUTH | `construct-veil/crates/construct-veil-protocol/` |
| The front | `construct-veil/crates/construct-veil-relay/` |
| When to use VEIL, which front to leave | `construct-core/rules/src/transport_route.rs`, `veil_fronts.rs` |

The front sees the client's address and the size and timing of the traffic. It
does not see messages, accounts or even the gRPC calls: the tunnel carries the
same TLS-independent end-to-end encryption, and the calls inside it are visible
only to the server.

### 6.5.1 Frames and AUTH

Inside TLS, veil-front speaks its own frames:

```
Frame = [version 0x03][type][payload_len varint][pad_len varint][payload][pad]
type  = AUTH (0x00), DATA (0x01), CHAFF (0x02), and later AUTH forms
```

DATA frames are padded up to one of 16 fixed lengths, so the sizes of TLS records
say little about what is inside.

The client's first frame is AUTH. The current form (v3):

```
capability = ticket_id[16] ‖ veil_pk[32] ‖ role ‖ not_before ‖ not_after ‖ suite ‖ scope
             ‖ Ed25519 signature by the server's issuer key
AUTH v3    = capability ‖ Ed25519(veil_sk, "veil-auth-v1" ‖ TLS exporter ‖ ticket_id ‖ not_after)
```

The TLS exporter differs for every connection, so a recorded AUTH is useless on
another one. The front checks the signature with the issuer's public key and
stores no list of clients: a seized front gives up no secret that works elsewhere.

v3 shows the front the same `ticket_id` and `veil_pk` on every connection, so a
front can tell that two connections come from one installation. **AUTH v4** removes
that with one-time blind-signed tokens (RFC 9474 / RFC 9578). The front already
accepts it; the server does not issue the tokens yet.

### 6.5.2 The gate

A front MUST behave identically for a failed AUTH and for a visitor of the site:

- no separate way of closing, no timeout or delay of its own: the site's own
  behaviour is the only one seen;
- no fixed number of bytes read before deciding;
- an authenticated tunnel is the only other outcome.

If a front broke this rule, anyone could find it by connecting to it.

### 6.5.3 How a client learns fronts

No front is named in the source code, in the app or in a public list: a list
anyone can read is a list to block. Coordinates (address, certificate key pin,
server name, capability) come signed by the server's config key, from a server the
client already reaches, or in a link another person sends
(`konstruct://veil-config`). A front is pinned to its certificate's key. A signed
offer MAY change that pin only after a dial to the front met a different key.

### 6.5.4 When it is used

The mode is the user's: **off**, **auto** (the default) or **on**. The decision is
one state machine in the core's rules crate, the same on every client:

| Mode | Behaviour |
|---|---|
| off | Never VEIL. |
| auto | Direct first, always. VEIL after the direct path has failed twice in a row, or once when an open stream died. A direct call that succeeds while VEIL is up goes back to direct. Location is never a reason to start VEIL. |
| on | Only VEIL. With no working front the client is offline and says so; it opens no connection around the tunnel. |

A front is left for the next one after three dials in a row that do not come up,
or three failed calls in a row through it. After a front fails to start, the
client waits 30 seconds.

### 6.5.5 What it does not do

| Network | Outcome |
|---|---|
| Open | Direct. |
| Blocks by name, address or protocol | VEIL works, through a front that is not blocked yet. |
| Allows only listed addresses | VEIL does not work unless the front stands on a listed address. |
| No connection | Nothing works. |

VEIL does not hide who talks to whom: that is sealed sender
([Chapter 8](./08-metadata-privacy.md)) and padding. An observer of the network
still sees a connection, its volume and its timing.

## 6.6 Transport guarantees and non-guarantees

### What the transport layer guarantees

| Property | Mechanism |
|---|---|
| The server cannot read messages or name their sender | Not the transport: Chapters 5 and 8 |
| A stored record that was cut or altered is refused | CFE length, types and CRC (the CRC catches damage, not an attacker) |
| A network observer cannot read sizes exactly | Padding (§5.7); VEIL length buckets |
| A blocked network can be crossed | VEIL (§6.5), within its limits |

### What it does **not** guarantee

| Exposure | Note |
|---|---|
| The server sees the connection's address | [Ch. 8 §8.6](./08-metadata-privacy.md#86-connection-layer-metadata-ip-minimisation) says what is kept. A front sees it instead when VEIL is used. |
| The server sees when a device is connected | Inherent to a client–server design. |
| An allowlist cannot be crossed | §6.5.5 |
| Transport TLS is not everywhere post-quantum | `PQC-6`, [Ch. 7 §7.3](./07-implementation-status.md#73-open-security-issues). Message content does not depend on it. |

## 6.7 Constants

| Constant | Value | Source |
|---|---|---|
| CFE header | 16 bytes, magic `CF`, version 1 | `construct-core/src/cfe/envelope.rs` |
| CFE payload cap | 256 KiB or 64 MiB by type | `construct-core/src/cfe/envelope.rs` |
| WirePayload fixed header | 52 bytes | `construct-core/src/wire_payload.rs` |
| Padding block | 255 bytes | `construct-core/src/traffic_protection/padding.rs` |
| Largest message on the wire | 64 KiB | `messaging-service/src/send_checks.rs` |
| Direct failures before VEIL | 2 | `construct-core/rules/src/transport_route.rs` |
| Dials or calls before a front is left | 3 | `construct-core/rules/src/transport_route.rs` |
| Pause after VEIL fails to start | 30 s | `construct-core/rules/src/transport_route.rs` |

## 6.8 References

- WirePayload: `construct-core/src/wire_payload.rs`
- CFE: `construct-core/src/cfe/envelope.rs`, `construct-core/src/cfe/types.rs`
- Service definitions: `konstruct-msg/construct-protos`
- VEIL: `konstruct-msg/construct-veil`
- Transport rules and their test vectors: `construct-core/rules/src/transport_route.rs`,
  `construct-protos/conformance/transport_route.json`
- QUIC: `konstruct-msg/construct-transport`
