# Message Encryption (Double Ratchet)

Once a session is established by the handshake of
[Chapter 4](./04-session-handshake.md), every subsequent message is
encrypted under the **Double Ratchet** algorithm of Perrin and Marlinspike.
This chapter specifies Konstruct's variant: state variables, the symmetric
and DH ratchet steps, the AEAD framing and Associated Data, and the
DoS guards that an interoperable implementation MUST enforce.

Keywords MUST, MUST NOT, SHOULD, MAY are per
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

## 5.1 Session state

Each party maintains the following state per session. All values are
zeroised on session destruction; `MK` and intermediate chain-key
material MUST be zeroised immediately after use.

| Symbol | Type | Initialised by | Meaning |
|---|---|---|---|
| RK | `[u8; 32]` | X3DH (Ch. 4 §4.3 Step 4) | Root key, advanced by DH ratchet |
| DHs | X25519 keypair | Ratchet step | Sending DH keypair (rotated each step) |
| DHr | `[u8; 32]` | Remote `dh_pub` from peer header | Last seen remote DH public |
| CKs | `[u8; 32]` | DH ratchet | Sending chain key |
| CKr | `[u8; 32]` | DH ratchet | Receiving chain key |
| Ns | `u32` | 0 | Messages sent in the current sending chain |
| Nr | `u32` | 0 | Messages received in the current receiving chain |
| PN | `u32` | 0 | Number of messages in the previous sending chain |
| MKSKIPPED | `Map<(DHr, n), [u8;32]>` | `{}` | Per-message keys for out-of-order delivery |
| `current_pq_epoch` | `u32` | 0 | Suite 4 (PQ ratchet) only: highest completed PQ epoch — the one outgoing messages key on |
| `pq_chains` | bounded list | `{}` | Suite 4 only: the current and previous epoch's send/receive chain keys (§2.4), capped at `PQ_CHAIN_RETENTION = 2`. Not the ML-KEM shared secret itself — that is spent into these chains once and discarded |
| `pq_skipped_keys` | `Map<(epoch, index), [u8;32]>` | `{}` | Suite 4 only: PQ chain keys passed over on the way to a later index — the PQ counterpart of `MKSKIPPED`, bounded the same way |
| pending PQ exchange / ciphertext | optional | none | Suite 4 only: an encapsulation key proposed or a ciphertext owed, repeated until the peer answers (§2.4) |
| handshake header | optional | Ch. 4 §4.3 Step 5 | INITIATOR only: `EK_A`, `opk_id`, `kem_ct`, `kyber_otpk_id`, `KIK_A`, repeated on every outgoing message until the peer's first reply |
| left receiving chains | up to 5 | `{}` | For each receiving chain the ratchet has moved past: its DH key and how far it was read. Tells a duplicate from a forked state (§5.8) |
| `peer_ad_version` | `u8` | 3 | The highest AD version the peer has sent (§5.4) |

Reference: `DoubleRatchetSession`
(`construct-core/src/crypto/messaging/double_ratchet/mod.rs`).

A device holds, per peer device, **one current state and up to three previous states**
(§5.9). What this chapter calls "the session" is the current state unless stated otherwise.

## 5.2 KDF helpers

Two distinct HKDF-SHA-256 instances are used:

```
KDF_RK(rk, dh_out) -> (rk', ck')
    = HKDF-SHA-256(salt = rk, IKM = dh_out,
                   info = b"Double-Ratchet-Root-Key-Expansion", L = 64)
    -> (output[0..32], output[32..64])

KDF_CK(ck) -> (mk, ck')
    = HKDF-SHA-256(salt = ck, IKM = empty,
                   info = b"Double-Ratchet-Chain-Key-Expansion", L = 64)
    -> (output[0..32], output[32..64])
```

`KDF_RK` mixes a new DH output into the root key and emits a fresh
chain key. `KDF_CK` advances a chain key one step and emits a single
message key. The initial X3DH root key is first normalised for the
Double Ratchet with `HKDF(salt = [0xFE; 32], IKM = x3dh_root,
info = b"InitialRootKey", L = 32)`.

## 5.3 Wire format (WirePayload header)

Every encrypted message on the wire is preceded by a fixed-layout
binary header followed by AEAD-protected ciphertext.

```
WirePayload (header, 52 bytes fixed + variable extension fields) ::=
    message_number      : u32  little-endian         (4 B)
    dh_public_key       : [u8; 32]                   (32 B)
    otpk_id             : u32  little-endian         (4 B)  -- 0 if N/A
    kyber_otpk_id       : u32  little-endian         (4 B)  -- 0 if N/A
    kem_len             : u16  little-endian         (2 B)
    prev_chain_length   : u32  little-endian         (4 B)
    suite_id            : u16  little-endian         (2 B)  -- bits 0x0100 / 0x0200 / 0x0400 / 0x0800, below
    -- followed by kem_ct (kem_len bytes; absent when kem_len = 0)
    -- followed by u16 LE len + KIK_A (1568 B) when bit 0x0200 is set (first flight only)
    -- followed by u16 LE len + kik_ct (1568 B) when bit 0x0400 is set (responder, until proved)
    -- followed by PQ-ratchet section when suite_id = 0x0004 (below); suite_id = 0x0003 is the
       retired epoch-granular ratchet and is refused outright, before this section is read
    -- followed by AEAD framing (nonce || ciphertext || tag)
```

`HEADER_SIZE = 52` bytes is fixed by the reference (sum of the field
sizes above, `construct-core/src/wire_payload.rs`). The
variable KEM ciphertext follows the header when `kem_len > 0`: it is the
PQXDH v2 handshake header (Ch. 4 §4.3 Step 5), 1568 bytes of ML-KEM-1024
ciphertext, present on every message of the initiator's first flight and
absent afterwards. A frame that carries it sets bit `0x0100` of `suite_id`
(`PQXDH_V2_FLAG`, `wire_payload.rs`); `unpack` strips the bit, so the
suite the AEAD authenticates is the low byte. Bit `0x0200` marks the
initiator's KEM identity key after the ciphertext, and is valid only with
`0x0100`; bit `0x0400` marks the responder's answer to it (Ch. 4 §4.4.4).
Both objects are exactly 1568 bytes; any other length is refused at
unpack. Bit `0x0800` says the AEAD was sealed over AD version 4 (§5.4).
A platform MUST hand the whole payload to the core: a message
rebuilt from parsed fields loses the answer, and the initiator cannot
read the reply. A KEM ciphertext on a frame
is exactly what makes it able to open a session (§4.4.1). The
pack/unpack routines are `wire_payload::pack` /
`wire_payload::unpack`; deviating from the ordering or endianness
produces non-interoperable frames.

Suite 4 (the PQ ratchet, per-message chains — §2.4) adds a PQ section between `kem_ct` and the
AEAD frame:

```
PqRatchetSection ::=
    pq_message_epoch : u32 little-endian
    pq_key_index     : unsigned LEB128, minimal encoding, 1-5 bytes
    field_type       : u8     -- 0 none, 1 EK proposal, 2 CT completion

field_type = 1:
    field_epoch      : u32 little-endian
    ek_len           : u16 little-endian
    ek               : bytes  -- ML-KEM-768 public key, normally 1184 B

field_type = 2:
    field_epoch      : u32 little-endian
    ek_hash          : [u8; 8]
    ct_len           : u16 little-endian
    ct               : bytes  -- ML-KEM-768 ciphertext, normally 1088 B
```

`pq_message_epoch` and `pq_key_index` are always present for Suite 4, even when `field_type = 0`.
They are `0` (no PQ epoch has completed yet) on the first messages of a session, and no PQ section
is encoded at all for Suite 1 and Suite 2 frames.

`pq_key_index` MUST be encoded as **minimal** unsigned LEB128: seven bits per byte low-group
first, the high bit set on every byte but the last, at most five bytes, no bits set past bit 31,
and no encoding with a redundant (non-minimal) leading byte — e.g. `0x80 0x00` for the value `0`
MUST be rejected. A receiver that accepts a non-minimal encoding would let the wire carry two
distinct byte sequences for the same numeric value; the AD (§5.4) binds the *value*, not its
bytes, so a relay could then flip the encoding of an in-flight frame without the AEAD noticing.
`NonCanonicalKeyIndex` is the error for any of these violations, and `PqKeyIndexWithoutEpoch` is
the error for a non-zero `pq_key_index` on a frame whose `pq_message_epoch` is `0` (Appendix A
§A.4). A frame whose `suite_id` (after stripping the flag bits) is `0x0003` is rejected as
`RetiredSuite(3)` before any of this is parsed — the retired suite had no `pq_key_index` field at
all, so reading its bytes under the suite-4 layout would silently misparse them.

Reference: `wire_payload::pack` / `wire_payload::unpack`, and the LEB128 codec
(`read_leb128` / `write_leb128`) — `construct-core/src/wire_payload.rs`.

The AEAD output `(nonce || ciphertext || tag)` uses:

| Component | Size |
|---|---|
| Nonce | 12 bytes (ChaCha20-Poly1305) |
| Ciphertext | `padded_plaintext.len()` bytes (1:1 with plaintext after padding) |
| Tag | 16 bytes (Poly1305) |

## 5.4 Associated Data construction (AD)

The AEAD MUST be called with an Associated Data buffer that binds the
ciphertext to its session, parties, ratchet position and protocol
version. Two versions exist. **AD version 4** covers the whole header;
**AD version 3** covers part of it and is being retired (§5.4.1).

```
AD_v3 ::=
    ad_version          : u8 = 3                     (1 B)
    sender_device_id    : utf-8 bytes (32 hex chars) (32 B; §3.4)
    receiver_device_id  : utf-8 bytes (32 hex chars) (32 B; §3.4)
    session_id          : [u8; 16]                   (16 B; decoded from 32 lowercase hex chars)
    dh_public_key       : [u8; 32]                   (32 B)
    message_number      : u32 big-endian             (4 B)
    pq_message_epoch    : u32 big-endian             (4 B; Suite 4 only)
    pq_key_index        : u32 big-endian             (4 B; Suite 4 only)

AD_v4 ::=
    AD_v3 with ad_version = 4
    prev_chain_length   : u32 big-endian             (4 B)
    suite_id            : u16 big-endian             (2 B; flag bits stripped)
    pq_field            : see below
    identity_proof      : u16 big-endian length || bytes   (length 0 when absent)

pq_field ::=
    0x00                                                          -- no field
  | 0x01 || epoch u32 BE || len u16 BE || ek                      -- EK proposal
  | 0x02 || epoch u32 BE || ek_hash [u8; 8] || len u16 BE || ct   -- CT completion
```

With 32-character device ids the version 3 buffer is **125 bytes** on
Suite 4, which every session uses. The session id is
`HKDF(salt = x3dh_root, IKM = b"construct-session-id",
info = b"Construct-SessionID-v2\x00" || min_id || 0x00 || max_id,
L = 16)` over the same two device ids, stored as hex.

Version 4 exists because version 3 leaves four header fields outside the
AEAD: the previous chain length, the suite, the PQ exchange field and the
responder's identity proof. Anyone who could alter a frame in flight could
change those and the message still opened. The sealed envelope
([Chapter 8](./08-metadata-privacy.md)) already stops the relay from
reaching them; version 4 makes the ratchet safe on its own.

Order is normative. The sender's device id always comes first, whichever
side computes the buffer:

```
Alice → Bob, both sides:   AD = version || alice_device_id || bob_device_id || session_id || ...
```

A mismatch — one side passing a 36-character account UUID where the other
passes the 32-character device id — gives a different AD and an AEAD
failure on every message, with no other symptom.

Reference: `construct-core/src/crypto/messaging/double_ratchet/mod.rs`
(`AD_VERSION_LEGACY`, `AD_VERSION_HEADER`, `AD_SEND_DEFAULT`),
`messaging.rs`, `internals.rs`.

### 5.4.1 Which version is used

| Rule | |
|---|---|
| Reading | Bit `0x0800` of the wire `suite_id` says the frame is version 4; without it the frame is version 3. No other version opens, and a failed AEAD is never retried under another version. |
| Writing | Version 4 once the peer has sent version 4 in this session; version 3 until then (`AD_SEND_DEFAULT = 3`). The highest version seen is part of the saved session state. |
| Downgrade | A version 3 frame from a peer that has sent version 4 MUST be refused. |

The rollout has three phases: every client reads version 4 (now), clients
send version 4 from the first message, version 3 is removed.

## 5.5 Encryption (RatchetEncrypt)

```
RatchetEncrypt(state, plaintext, peer_id):
    1. padded = pkcs7_pad(plaintext, 255)                  -- §5.7
    2. propose a new PQ epoch if the current one is 7 days old   -- §2.4
    3. (pq_epoch, pq_index, pq_key) = pq_send_key(state)   -- §2.4; (0, 0, None) until
                                                            -- the first epoch has completed
    4. (mk_dr, CKs') = KDF_CK(state.CKs)
    5. mk = mix_pq_message_key(mk_dr, pq_key)
    6. message_number = state.Ns
    7. state.Ns += 1;  state.CKs = CKs'
    8. header = {
           message_number    = message_number,
           dh_public_key     = state.DHs.pub,
           prev_chain_length = state.PN,
           suite_id          = state.suite_id,
           handshake header  = while the peer has not replied (§4.3 Step 5),
       }
    9. ad = build_ad(version per §5.4.1, local_device_id, peer_device_id,
                     state.session_id, header, pq_epoch, pq_index, pq field)
   10. (nonce, ct, tag) = AEAD-Encrypt(key = mk, plaintext = padded,
                                       associated_data = ad)
   11. zeroise(mk_dr, mk, pq_key)
   12. return wire_payload::pack(header, nonce || ct || tag, pq section)
```

The AEAD is ChaCha20-Poly1305. The `nonce` is a
fresh 12-byte random per message; it is part of the AEAD output and
MUST be transmitted alongside the ciphertext.

Step 3, `pq_send_key`, advances the current epoch's send chain (§2.4) *before* the AEAD runs — a
message that is then never sent (dropped locally, app killed) leaves a gap in the chain that the
receiver treats exactly like a skipped classical message, not as a state divergence.

`mix_pq_message_key` (step 5) returns the Double Ratchet message key unchanged when `pq_key` is
absent — no epoch has completed yet (`pq_epoch = pq_index = 0`). Otherwise it derives `HKDF(salt = pq_key, IKM = mk_dr, info = b"construct-pqr-msg-v2",
L = 32)`, where `pq_key` is the next key of the current epoch's send chain (§2.4). Reference: `mix_pq_message_key`, `pq_send_key`
(`construct-core/src/crypto/messaging/double_ratchet/internals.rs`).

## 5.6 DH ratchet step

A DH ratchet step occurs when an incoming message carries a `dh_public_key`
the receiver has not seen before (i.e. the peer rotated their sending
keypair). The step is:

```
DHRatchetStep(state, peer_dh_pub):
    1. state.PN = state.Ns
    2. state.Ns = 0
    3. state.Nr = 0
    4. state.DHr = peer_dh_pub
    5. dh_out = DH(state.DHs.priv, state.DHr)
    6. (state.RK, state.CKr) = KDF_RK(state.RK, dh_out)
    7. state.DHs = X25519::generate()
    8. dh_out = DH(state.DHs.priv, state.DHr)
    9. (state.RK, state.CKs) = KDF_RK(state.RK, dh_out)
   10. zeroise(dh_out)
```

This performs two `KDF_RK` invocations: one to derive the receiving
chain key (matching the peer's just-completed sending chain) and one
to derive the new sending chain key (after rotating the local DH
keypair). The order is normative; reversing it produces incompatible
chain alignment.

## 5.7 PKCS#7 padding (length-hiding)

Plaintext MUST be padded to a multiple of 255 bytes using PKCS#7
before AEAD-encryption; a plaintext above 65 536 bytes is refused. The padding length byte is itself part of the
plaintext (verified during unpad). This hides the exact application
plaintext length from a network observer, leaving only the bucket
size (multiple of 255).

The reference implements unpad in
`construct-core/src/traffic_protection/padding.rs` using XOR-based
constant-time validation: `diff |= byte ^ expected` aggregated across
the padding region, then checked against zero. A non-constant-time
unpad would leak padding length through timing.

## 5.8 Decryption (RatchetDecrypt)

```
RatchetDecrypt(state, wire_bytes, peer_id):
    1. header, frame = wire_payload::unpack(wire_bytes)
    2. every 100th message: drop expired skipped keys      -- §5.8.2
    3. snapshot = copy of everything below that can change

    -- a message from a position already passed over
    4. If MKSKIPPED holds (header.dh_public_key, header.message_number):
           remove that key, AEAD-decrypt with it, commit the PQ field, return

    -- a second copy from a chain the ratchet has left
    5. If header.dh_public_key is one of the left receiving chains
       and header.message_number is below where that chain was read to:
           error MESSAGE_KEY_CONSUMED                      -- a duplicate; nothing changed

    6. guards                                              -- §5.8.1

    7. If header.dh_public_key != state.DHr:
           skip the old chain to header.prev_chain_length, keeping the keys
           DHRatchetStep(state, header.dh_public_key)
       Else if header.message_number < state.Nr:
           error MESSAGE_KEY_CONSUMED                      -- a duplicate on the current chain

    8. skip the current chain to header.message_number, keeping the keys
    9. (mk_dr, CKr') = KDF_CK(state.CKr);  state.CKr = CKr';  state.Nr += 1
   10. pq_key = pq_receive_key(state, header.pq_message_epoch, header.pq_key_index)
   11. mk = mix_pq_message_key(mk_dr, pq_key)
   12. ad = build_ad(version per §5.4.1, peer_device_id, local_device_id, ...)
   13. padded = AEAD-Decrypt(key = mk, frame, associated_data = ad)
           -- failure: restore the snapshot, return the error
   14. commit the PQ exchange field; drop our own handshake header (the peer has replied)
   15. zeroise(mk_dr, mk, pq_key)
   16. return pkcs7_unpad(padded)                          -- a KNST frame, §5.8.4
```

Step 4 comes before the DH ratchet check on purpose. A late message from an
earlier chain names that chain's DH key, so it also looks like a new key. An
implementation that stepped the ratchet first would overwrite the live state
with keys the peer never derived, and the stored key would then open the
message, so the damage would be kept.

A failed decryption changes nothing: every mutation is undone from the
snapshot, so a forged frame consumes no key.

**`pq_receive_key(state, epoch, index)`** (step 10, for `epoch != 0`) is the PQ counterpart of
the classical chain-skip in step 8:

1. If `(epoch, index)` is a kept PQ skipped key, remove and return it.
2. Otherwise locate `epoch`'s chain: the current epoch, the previous one
   (`PQ_CHAIN_RETENTION = 2`, §5.8.3), or — responder only, before promotion — the provisional
   chain of an epoch not yet activated. An `epoch` matching none of these is a **hard decrypt
   error**: silently skipping the mix would be a downgrade, and it is exactly the case a
   compromised, evicted chain could otherwise be substituted for.
3. If `index` is behind the chain's current position, the key was already spent: reject as a
   duplicate (error prefixed `MESSAGE_KEY_CONSUMED`).
4. If `index` is more than `MAX_MESSAGE_JUMP` ahead of the chain's position, reject as a DoS
   attempt (§5.8.1).
5. Step the chain forward to `index` (`pq_chain_step`, §2.4), keeping every passed-over key as a
   PQ skipped key (`pq_skipped_keys`, keyed by `(epoch, index)`), bounded by the same
   `MAX_SKIPPED_MESSAGES` count and `MAX_SKIPPED_MESSAGE_AGE_SECONDS` age as `MKSKIPPED`. Return
   the key at `index`.

For `epoch = 0` (no PQ epoch completed yet), `pq_receive_key` returns no key, and a non-zero
`index` is itself an error — a frame cannot name a key index without naming its epoch. Every
mutation this makes (the chain's position, any newly kept skipped keys) is covered by the same
decrypt-snapshot rollback as the classical chain, so a forged or tampered `pq_key_index`
consumes nothing. Reference: `pq_receive_key`, `pq_chain_step`
(`construct-core/src/crypto/messaging/double_ratchet/internals.rs`).

For Suite 4, a carried EK/CT field is processed only after the carrier
message has authenticated and decrypted successfully (step 14). A well-formed but
cryptographically unusable EK/CT field is ignored for PQ state and MUST
NOT roll back already delivered classical plaintext; an invalid wire
encoding is rejected by `wire_payload::unpack` (Appendix A §A.4).

### 5.8.1 Mandatory DoS guards

| Constant | Value |
|---|---|
| `MAX_MESSAGE_JUMP` | 2000 |
| `MAX_SKIPPED_MESSAGES` | 1000 |
| `MAX_SKIPPED_MESSAGE_AGE_SECONDS` | 604800 (7 days) |

Source: `construct-core/src/limits.rs`. They are constants, not settings.

Before deriving any key, a receiver MUST refuse:

- on the current chain, a `message_number` above `Nr + MAX_MESSAGE_JUMP`;
- on a new DH key, a `message_number` above `MAX_MESSAGE_JUMP` (the new chain
  starts at 0) or a `prev_chain_length` above `Nr + MAX_MESSAGE_JUMP` (the old
  chain is walked to there).

`prev_chain_length` is checked only when the DH key is new. It stays the same for
the sender's whole chain, so checking it on every message would refuse everything
that follows a long chain.

Without the guards a header with a giant number makes the receiver derive that many
keys.

### 5.8.2 Skipped message keys

Keys passed over are kept for messages that arrive late. The store never refuses a
message because it is full; it drops its oldest keys to make room, so at most
`MAX_SKIPPED_MESSAGES` are held. On every 100th received message, keys older than
`MAX_SKIPPED_MESSAGE_AGE_SECONDS` are dropped. The PQ chain keys (`pq_skipped_keys`)
are held under the same bounds.

### 5.8.3 PQ ratchet retention

`PQ_CHAIN_RETENTION = 2`: the current epoch and the one before it
(`construct-core/src/crypto/messaging/double_ratchet/mod.rs`).

Only the current epoch keeps a **send** chain: when a newer epoch starts sending, the older
epoch's send chain is erased. Its **receive** chain is kept one epoch longer, so a message sent
just before the peer switched still decrypts. Beyond `PQ_CHAIN_RETENTION` the whole epoch is
dropped. A message naming an epoch outside this window is a hard decrypt error, unless its key
was kept as a skipped one.

### 5.8.4 The plaintext frame (KNST) and what a decrypted message is

What the ratchet encrypts (before padding, §5.7) is a **KNST frame**: a
30-byte header and a body (`construct-core/src/knst.rs`).

```text
[0..4]   magic "KNST"
[4]      version 0x01
[5]      content_type     — inside the ciphertext, so the server cannot read it
[6..22]  message id, the UUID's 16 raw bytes
[22..24] chunk_index      u16 BE
[24..26] total_chunks     u16 BE
[26..30] plaintext_length u32 BE — the whole body's length, in every frame
[30..]   body
```

A body is split into frames of at most 3 770 bytes (`CHUNK_PAYLOAD_SIZE`),
at most 256 frames (`MAX_CHUNKS`); a body that needs more is refused, not
truncated, and an empty body is one frame. A control payload is always one
frame. The core writes and parses the frame for every client (UDL
`knst_encode_chunks`, `knst_frame_whole`, `knst_parse`); the byte layout is
pinned by `construct-protos/conformance/knst_frame.json`. Reassembling a
chunked body is the client's.

**Byte 5 is the authority for what a sealed message is.** A sealed
envelope's outer type is generic (Chapter 8 §8.2), so a receiver MUST
classify a decrypted message by the frame's byte 5, not by the envelope.
The core does, in this order (`decrypted_kind`,
`construct-core/src/orchestration/orchestrator/mod.rs`):

1. A single-frame control frame (`total_chunks = 1`, length within the
   payload) whose byte 5 is 12 is a **call signal**: action
   `CallSignalDecrypted` with the frame's body.
2. A single-frame control frame whose byte 5 is in the **silent control
   set** is action `ControlFrameDecrypted { content_type, body }`: never a
   chat message, no notification, nothing for the transcript.
3. An identified envelope of type 12 with an unframed body is a call signal.
4. Anything else is a message, announced unless its type is 13 or 14.

A frame that claims a control type but is one chunk of several is not
taken for a control frame. The silent control set
(`SILENT_CONTROL_TYPES`, `knst.rs`) is pinned by a test to the
cross-client table `construct-protos/conformance/knst_content_types.json`:

| Byte 5 | Name | Note |
|---|---|---|
| 12 | `CALL_SIGNAL` | its own action, `CallSignalDecrypted` |
| 13 | `HEARTBEAT` | |
| 14 | `DELIVERY_RECEIPT` | |
| 25, 26 | `SESSION_PING`, `SESSION_READY` | retired, nothing sends them; still classified silent, so a frame of either never becomes a chat message |
| 27 | `CONTACT_CARD` | [Chapter 15](./15-contacts-and-invites.md) |
| 29 | `PROFILE` | [Chapter 15](./15-contacts-and-invites.md) |
| 30 | `READ_SYNC` | **own devices only**, [Chapter 14](./14-own-devices.md) |

**READ_SYNC (30)** carries how far the reader has read each chat, from one
of a user's devices to its others. A client MUST NOT address it to a
contact, and a receiver MUST drop one that did not come from its own
account (`own_devices_only` in the table). The core classifies the frame
as silent; the own-account check is the client's.

**Decrypted text the core no longer needs is wiped.** When only a control
frame's body leaves the core, the whole decrypted frame is zeroised rather
than merely freed (`take_frame_body`), and the notification peek below
zeroises what it decrypted as soon as it has classified it
(`peek_verdict`). Text
handed to the platform (`MessageDecrypted`, the notification preview)
leaves through the FFI; its buffers are the binding's and the client's.

**A view that acts on nothing** (`NotificationPeek`,
`construct-core/src/construct_core.udl`). A notification
extension runs before an alert is shown and may ask the core what a sealed
delivery is, without changing anything: it is built from the key record and
the saved orchestrator state, fetches session states by device through a
callback, and answers one of `AlreadyHandled` (the message key is already
spent), `Visible` (a message the app would announce), `Control` (a silent
control frame, a call signal or a DECRYPTION_ERROR) or `Unreadable` (not
read here, for any reason — the alert shows). It classifies with the same
`decrypted_kind` as the receive path, so "is this announced" has one
answer. It saves, sends and marks nothing, and no session state leaves it.
Only the session-envelope route is read; a first flight or a certificate
route answers `Unreadable`.

## 5.9 Previous states

A session renews by sending: any message carrying the handshake header opens a new state (§4.4.1),
and a device may open one at any time. So that nothing in flight on the old state is lost, the
replaced state is **kept**, not dropped
(`construct-core/src/orchestration/session_lifecycle.rs`).

| Constant | Value | Source |
|---|---|---|
| `MAX_PREVIOUS_STATES` | 3 per peer device, oldest dropped first | `session_lifecycle.rs` |
| `PREVIOUS_STATE_TTL_SECONDS` | 604800 (7 days) from the moment it was replaced | `session_lifecycle.rs` |

Receiving:

```
Decrypt(record, msg):
    1. try the current state
    2. on failure, try each previous state, newest first
         -- a "message key already used" error from any state is a duplicate: stop, report it
    3. a previous state that decrypts is PROMOTED: it becomes current, and the current one
       becomes the newest previous state — unless it is held back (below)
    4. nothing decrypts:
         carries the handshake header → open a new state from it (§4.4)
         carries none                 → DECRYPTION_ERROR to the writer (§5.10)
```

Every replacement — a receiving open, our own reopen, a promotion — makes the replaced state the
newest previous one. A state leaves the record only by the count or age bound. The bounds are a
compromise: a kept state is chain keys kept, and until it is dropped a compromise of the device
also exposes what is still in flight on it. Signal keeps forty states with no age bound.

A state is **held back** when it was retired because the peer said it cannot read it (§5.10). A
held-back state still decrypts what arrives on it but is never promoted: our next message on it
would fail the same way, so the next send opens a new state instead.

Two devices that open at the same time (§4.5) each end up with both states; the first message
either side reads promotes one, and the other ages out.

## 5.10 DECRYPTION_ERROR

When nothing held decrypts a message and it carries no handshake header, the receiver tells the
writer. There is no END_SESSION, heal or session-reset message: the error names the **state** the
unread message was written on, so the writer can act on exactly that state and a stale error
does nothing.

### 5.10.1 Payload

Content type 28 (`CONTENT_TYPE_DECRYPTION_ERROR`). Plaintext, fixed length 131 bytes
(`construct-core/src/crypto/decryption_error.rs`):

```
version      : u8 = 1
hint         : u8           -- 0 none, 1 PrekeyUnavailable; unknown values read as none
ratchet_key  : [u8; 32]     -- the DH ratchet key in the unread message's header
id_len       : u8           -- ≤ 96
message_id   : [u8; id_len] -- the unread message, as the receiver saw it
zero padding to 131 bytes
```

The plaintext is sealed to the writer's X25519 identity key — the key its sender certificate
named — with the sealed-box construction of [Chapter 8](./08-metadata-privacy.md), under the domain salt
`b"ConstructDECRYPTERR-v1"`, distinct from the sender-certificate box so that neither box can be
passed off as the other. The sealed box is 191 bytes whatever the id length. It cannot be
ratchet-encrypted: the ratchet is what failed. It travels as a sealed envelope whose inner
content type is 28. An error about a message that came in a session envelope goes back in a
session envelope instead, and is then indistinguishable from a message to the server.

An unsealed message carries no certificate, so no error can be addressed for it; none is sent.

### 5.10.2 Writer

On receiving an error, the writer opens it with its identity secret and compares `ratchet_key`
with its own sending keys for that peer device:

| `ratchet_key` is the sending key of… | Writer does |
|---|---|
| the **current** state | retire it (it becomes a held-back previous state, §5.9); the next message opens a new state. With hint `PrekeyUnavailable`, that open uses no one-time prekey. Then resend `message_id` once. |
| a **previous** state | resend `message_id` once; the state was already replaced |
| **none** held | nothing — the error is stale (redelivered, reordered, or about a state long gone) |

A message is resent at most once per error it is named in. The resend is an ordinary message on
the new state, so it carries the handshake header and the receiver opens from it.

Why a forged error does nothing. An error about a message inside a session envelope arrives by
that envelope's key pair, and is filed under the pair it came by, not under any state it quotes.
An error about a first message is a sealed box anyone holding the writer's public identity key
can make, and the device it is filed under comes from a sender certificate the platforms do not
refuse — so neither its sealer nor its claimed device is authenticated. What protects the writer
is the lookup above: only a `ratchet_key` that is the sending key of the writer's **own** state
with **that** device acts. That key travels only in the header of the unread message, inside an
envelope the relay cannot open, so the relay, a stranger, or a peer naming another device cannot
produce a matching one; a made-up key, a right key filed under another device, a replay of an
error already answered, and a burst of copies each draw at most the one retire and one resend of
the table above (tests in construct-core `orchestration/orchestrator/pqxdh_v2_tests/`: `a_made_up_ratchet_key_retires_nothing_and_opens_nothing`,
`a_boxed_error_with_the_right_key_filed_under_another_device_does_nothing`,
`a_replayed_error_retires_nothing_more_and_resends_nothing_more`,
`a_burst_of_one_error_draws_one_retire_and_one_resend`,
`an_enveloped_error_names_the_pair_it_came_by_not_the_state_it_quotes`).

### 5.10.3 Receiver

The receiver sends one error per unread message and marks the message processed only once the
error was built, so a redelivery is a duplicate and produces no second error.

An error is sealed only to a writer the server vouches for: the unread message's sender
certificate MUST pass `identity_for_opening` against the server keys held, and its key MUST
derive to the device the message was filed under (`vouched_writer`,
`construct-core/src/orchestration/orchestrator/events.rs`). Otherwise no error is sent and the message is not recorded, so the same
message arriving with an honest certificate is still answered. Anyone who knows the recipient's
public identity key can seal an envelope to it; without this check an unsigned certificate
would make the recipient answer a stranger's claim, to a device the stranger named.

When a receiving open fails because the named OPK or Kyber prekey is gone (§4.4.3), the
error carries `PrekeyUnavailable`.

The error leaves by `SendSealedMessage`, the same call without an account that carries messages
([Chapter 8](./08-metadata-privacy.md)). An error in a session envelope looks like any other
message to the server. An error about a first message the recipient could not read is the boxed
form: the server sees a sealed delivery of inner type 28, and not from whom.

## 5.11 Security properties (informal)

The Double Ratchet, applied as above, provides:

- **Forward secrecy**: compromise of any state component at time `t`
  does not enable decryption of messages from time `t − 1` or earlier,
  because the chain keys and message keys used then have been zeroised
  and the root key has been re-derived through irreversible KDF and
  DH operations.
- **Post-compromise security**: compromise of all secret state at time
  `t`, followed by *no further active attack*, leaves the attacker
  unable to decrypt messages from time `t + Δ` once a single DH ratchet
  step has completed (typically one round-trip).
- **Replay resistance**: a replayed ciphertext finds its message key
  already spent and is reported as a duplicate, and is also caught by
  message-id deduplication.

There is no formal proof of the ratchet. What is checked by machine: Kani proofs of the padding,
the suite identifiers, the wire-payload parser, the device identifiers
(`construct-core/src/proofs/`) and the recovery shares, and fuzz targets for the decoders
(`construct-core/fuzz/`).

## 5.12 References

- Specification: this chapter.
- Reference implementation:
  - `construct-core/src/crypto/messaging/double_ratchet/`
  - `construct-core/src/wire_payload.rs`
  - `construct-core/src/knst.rs` (plaintext frame)
  - `construct-core/src/orchestration/session_lifecycle.rs` (previous states)
  - `construct-core/src/crypto/decryption_error.rs`
  - `construct-core/src/limits.rs`
  - `construct-core/src/traffic_protection/padding.rs`
- Original design: Perrin & Marlinspike, *The Double Ratchet Algorithm*,
  <https://signal.org/docs/specifications/doubleratchet/>.
