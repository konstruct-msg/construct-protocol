# Own Devices

A person may use one account on several devices. Each device has its own keys
and its own sessions; nothing secret is copied between them. This chapter
says how a device joins an account, how other people's clients learn to trust
it, how the devices keep in step, and how the transcript moves to a new one.

> **Status.** In use, early beta. History transfer works between Apple
> devices only.

## 14.1 Devices and sessions

A device id is the first 16 bytes of SHA-256 over the device's X25519
identity key, in hex ([Chapter 3](./03-identity-key-hierarchy.md)). A session
is a ratchet between two *devices*: an account with three devices is three
sessions for each of its contacts' devices.

The server says which devices an account has. A sender's client learns it
from the recipient's key bundles, and from the answer to a send, which lists
the recipient's active devices. That list is a reason to ask the key server,
never a key: a device takes part only once its bundle has been fetched and
checked. The same list is asked about once; a changed list, once more
(`construct-core/rules/src/device_set.rs`).

## 14.2 Linking a device

Two ways, by which side shows the QR code. The codes are written and read by
the core (`construct-core/src/device_link_qr.rs`).

**The device you have shows the code (flow A).**

```text
konstruct://link?token=…&fp=<hex>&s=<hex>
```

1. The old device asks the server for a link token
   (`InitiateDeviceLink`) and shows it with two values the server does not
   see: `fp`, the fingerprint of the old device's keys, and `s`, 32 random
   bytes.
2. The new device scans the code, makes its keys, and sends them with the
   token (`ConfirmDeviceLink`), with a MAC over the keys under `s`.
3. The old device gets the keys through the server and checks the MAC. It
   passes only for keys made by the device that saw the code.

**The new device shows the code (flow B).**

```text
konstruct://link-to-me?id=<device id>&pubkey=<base64>&fp=<hex>&name=…&platform=…
```

1. The new device makes its keys, submits a join request
   (`SubmitJoinRequest`) and shows the code.
2. The old device scans it, gets the keys from the server, and checks them
   against `fp`.
3. It approves (`ApproveJoinRequest`). The new device, which has been asking
   (`CheckJoinRequestStatus`), signs in with its own key.

The server keeps a request for ten minutes and an approval for two. "Expired"
from the server does not say that nobody approved, so a client tries to sign
in before it gives up (`rules/src/device_join.rs`).

Either way a device that is already in the account holds keys it got from
the new device and not from the server. That is what the next section
needs.

## 14.3 Device certificates

Without more, a server could add a device of its own to somebody's account
and receive a copy of everything written there. So the devices of an account
sign each other: after linking, the old device signs the new one's keys and
publishes the certificate (`PublishDeviceCertificate`).

```text
message   = "KonstruktDeviceCert-v1" ‖ 0x00
            ‖ signer_device_id(16) ‖ subject_device_id(16)
            ‖ subject X25519(32) ‖ subject Ed25519(32) ‖ subject hybrid public(1984)
            ‖ BE64(issued_at)
signature = Ed25519 ‖ ML-DSA-65, by the signer's hybrid identity key       (3373)

certificate = 0x01 ‖ signer_device_id(16) ‖ BE64(issued_at)
              ‖ signer hybrid public(1984) ‖ signature(3373)
```

- A signer MUST sign only keys it received next to the new device: checked
  against the QR fingerprint (flow B) or the MAC (flow A). Signing what the
  directory returns would vouch for a substitution.
- The subject's keys are not in the certificate. A verifier rebuilds the
  message from the subject's bundle.
- The signer's hybrid key is in it, so a device vouched for by one that has
  since left the account still verifies. A verifier MUST compare it with its
  own pin and MUST NOT trust it by itself.

A contact's client gives every device of a fresh bundle answer one verdict
(`judge`, `construct-core/src/crypto/device_certificate.rs`):

| Verdict | Meaning |
|---|---|
| `FirstOfAccount` | Nothing of this account was trusted yet; trusted on first use |
| `Pinned` | Trusted already, with the same key |
| `Vouched` | Signed by a trusted device, directly or through a chain |
| `Unvouched` | Signed by nobody trusted. The person is warned |
| `KeyChanged` | Trusted before, and now shows another hybrid key |
| `Invalid` | The bundle does not hold together; not a device |

**An unvouched device is announced, not refused.** The client shows a security
notice in the conversation, and the device still gets its copies: an honest
device whose certificate was lost would otherwise receive nothing, and nobody
would know. A person who sees the notice and did not expect it should ask the
contact, or compare safety numbers ([Chapter 15](./15-contacts-and-invites.md#155-safety-numbers)).

## 14.4 Keeping in step

| What | How |
|---|---|
| What you send | A copy to each of your other devices, sealed like any message (`SENDER_SYNC`). The server sees that there are such copies, and not whom the original was for |
| What you receive | Your contact sends each device its own copy |
| What you have read | A mark to your own devices only (`READ_SYNC`): the last incoming message read, named by its id and its sender's time. A contact never gets it (`rules/src/read_sync.rs`) |
| Whom you blocked | Through the server's block list ([Chapter 15](./15-contacts-and-invites.md)) |

**Whose copy is this?** A sealed message names the device it is for, but a
server that does not know that device puts the copy in every mailbox of the
account. The id of a copy to one's own device therefore also ends in a tag
only that pair of devices can compute (`src/crypto/device_copy_tag.rs`):

```text
secret = HKDF-SHA256(ikm = X25519(own identity, other device's identity),
                     salt = "ConstructSSTAG-v1", info = "", 32)
tag    = HMAC-SHA256(secret, base_message_id ‖ 0x00 ‖ target_device_id)[0..8], hex
```

It changes with every message, so it does not mark a device to the server.

## 14.5 Removing a device

Any device of the account can revoke another (`RevokeDevice`). The revoked
device is refused at its next call, and the refusal carries a number:
1 removed, 2 not found. Only 1 makes the device erase itself, and only over a
direct TLS connection to the server: a VEIL relay speaks to the client and
could forge it. The text of the refusal is for people and MUST NOT be acted
on (`rules/src/device_refusal.rs`).

What a removed device already received stays readable to whoever holds it
until it erases itself. Nothing can take that back.

## 14.6 Moving the transcript

A new device starts empty: past messages were encrypted to other devices and
the server does not have them. The old device can send the transcript, over
the local network or as a file. The protocol is the core's; the client moves
bytes (`construct-core/src/history/`).

**The stream (CTH1).** `"CTH1" 0x01`, then records `type u8 ‖ len LE64 ‖
protobuf` (`construct-protos` `client/history_snapshot.proto`):

| Type | Record | | Type | Record |
|---|---|---|---|---|
| 0 | end | | 5 | reaction |
| 1 | manifest | | 6 | a contact's device |
| 2 | contact | | 7 | call |
| 3 | chat | | 8 | media |
| 4 | message | | | |

**The channel.** The two devices agree on a key from X25519 and ML-KEM-1024
together, and each frame of the handshake carries a hybrid signature. Key
material comes from the link QR, or from keys already known.

```text
key   = HKDF-SHA256(ikm = ecdh ‖ kem_ss, salt, info = snapshot_id, 32)
        salt = "construct_transfer_v2"      local network (CTT1 v2)
             | "construct_history_file_v1"  a file (CTHF)
chunk = LE32(len) ‖ nonce(12) ‖ ChaCha20-Poly1305(≤ 64 KiB) ‖ tag(16)
        nonce = LE32(index) ‖ 0(8)      aad = snapshot_id ‖ user_id ‖ LE32(index)
end   = four zero bytes
```

Each chunk is bound to its stream and its place in it. A frame is checked in
one order — ids, key id, known keys, QR pin, signature — and nothing is
decapsulated before all of it has passed (`src/history/frames.rs`).

**How it lands.** Every client applies the same rules
(`src/history/project.rs`), or one transfer would become two transcripts:

- a contact's names and avatar are filled in, never overwritten;
- a sharing flag is only raised; a block is only added;
- a message already held is kept;
- one's own message lands as sent, another's as delivered;
- a media file is written only under a server media id that some message
  names (`src/history/media_gate.rs`), so a stream cannot plant a file.

## 14.7 References

- Core: `src/crypto/device_certificate.rs`, `src/device_link_qr.rs`,
  `src/crypto/device_copy_tag.rs`, `src/history/channel.rs`,
  `rules/src/device_join.rs`, `rules/src/device_set.rs`,
  `rules/src/device_refusal.rs`, `rules/src/read_sync.rs`.
- Schemas: `construct-protos/services/auth_service.proto`,
  `construct-protos/client/history_snapshot.proto`.
- Vectors: `knst_device_certificate.json`, `knst_device_copy_tag.json`,
  `knst_history_snapshot.json`, `knst_read_markers.json` in
  `construct-protos` `conformance/`.
