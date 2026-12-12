# The Life of a Message

> **Orientation chapter.** One text message, from the keystroke to the other
> person's screen, with a pointer to the chapter that specifies each step.
> Descriptive.

Alice writes to Bob. Both have had Konstruct for a while; Bob has a phone and
a computer.

```text
 Alice's device                 the server                    Bob's devices
 ──────────────                 ──────────                    ─────────────
 1 the text
 2 frame, pad
 3 encrypt, per device
 4 seal
 5 send, no sign-in   ───────▶ 6 read the recipient
                               7 is it paid for?
                               8 a copy per mailbox  ───────▶ 9  live stream, or push
                                                              10 open the seal
                                                              11 decrypt, show
                      ◀─────── 12 "delivered": a message of its own
```

## On Alice's device

**1–2. Frame and pad.** The text goes into a KNST frame: a 30-byte header
that says what this is, then the content. A long message is cut into chunks
of 3770 bytes, up to 256. Each frame is padded to a multiple of 255 bytes, so
its size shows little of its length
([5](./05-message-encryption.md#584-the-plaintext-frame-knst-and-what-a-decrypted-message-is),
[8](./08-metadata-privacy.md)).

**3. Encrypt, once per device.** Alice has a separate session with each of
Bob's devices, so the frame is encrypted twice, and a third time for her own
other device, which shows her what she sent. Each is a step of a Double
Ratchet with a post-quantum refresh mixed in
([5](./05-message-encryption.md)). Alice's client knows Bob's devices from
his key bundles; it does not ask for them before every message
([14](./14-own-devices.md)).

If there is no session yet, one is opened here: fetch Bob's key bundle, check
what the server signed, run the handshake
([4](./04-session-handshake.md)). The message leaves in the same step — Bob
does not have to be online.

**4. Seal.** The ciphertext is sealed again, so that what is left to read is
only the recipient. After the first exchange the seal is keyed by the session
itself, and Bob finds the session by a tag no one else can compute. Before
that it carries a certificate, sealed, that says who is writing
([8](./08-metadata-privacy.md)).

**5. Send.** `SendSealedMessage` goes on a connection that does not carry
Alice's access token. A short random delay comes first, so that the moment of
sending does not mirror the keystroke. The connection is direct — QUIC or
HTTP/2 — or goes through VEIL ([6](./06-transport.md)).

## On the server

**6. Read the recipient.** The server opens the outer layer, which is
addressed to it: the recipient's account and device, a random delivery tag,
and what pays for the message. It does not learn who sent it. If the
recipient lives on another server, this one forwards the envelope and does
not open it.

**7. Is it paid for?** A sender the server does not know cannot be limited by
name, so a message pays with one of two things
([9](./09-privacy-pass.md)):

- an **intake tag**, which Bob's contacts can compute and which costs nothing;
- or an anonymous **token**, of which every account gets so many an hour.

**8. A copy in a mailbox.** The envelope is written to the mailbox of the
device it names — a queue that keeps it for 7 days at most. The write comes
before the wake-up signal, so a device that wakes finds its message.

## On Bob's devices

**9. Hear about it.** A device with the application open has a live stream
and gets the envelope at once. Otherwise an Apple device gets a push, which
says that there is something and not what, or from whom; an Android device
keeps its own connection, without Google ([16](./16-push.md)).

**10–11. Open and show.** The tag finds the session; the session gives the
key; the ratchet gives the frame. The content type inside the frame, not
anything on the envelope, says whether this is a text, a receipt, a call
signal or a reaction. Receiving fetches nothing from the server: a first
message is opened with the key its certificate names. The message goes into
the encrypted local database ([17](./17-storage-on-device.md)).

Only then does the device move its **cursor** past the message, and only then
does the server delete it. A message that is still waiting for something
holds the cursor; if the application dies, the server still has it
(`construct-core/rules/src/stream_cursor.rs`).

**12. Receipt.** The "delivered" mark is an ordinary sealed message back to
Alice, and the server cannot tell it from any other. There is no "read" mark
to the sender; read marks go only between a person's own devices.

## When something goes wrong

| What happens | What the system does |
|---|---|
| No network | The message waits on the device and the same ciphertext is sent again (`rules/src/send_failure.rs`) |
| Sent to one of Bob's devices and not the other | The missing copies are retried for a day, from 30 seconds apart to an hour (`rules/src/fanout_retry.rs`) |
| Bob linked a new device | The answer to the send lists Bob's active devices; Alice's client asks the key server for the new one, and checks it |
| Bob's device cannot decrypt | It answers DECRYPTION_ERROR, naming the state it lacks; Alice's client opens a new session and sends again. There is no reset, and no one presses a button ([5](./05-message-encryption.md)) |
| Messages arrive out of order | The ratchet keeps the skipped keys: 1000 of them, for 7 days |
| Bob's phone is off for more than 7 days | The queue drops what is older. The device is told that there is a gap, and tells Bob (`rules/src/mailbox_gap.rs`) |
| The server is blocked | The client goes through a VEIL relay, and leaves a relay that does not answer ([6](./06-transport.md#65-veil--the-path-for-blocked-networks)) |

## Who learns what

| | Alice's network | The server | Apple (push) |
|---|---|---|---|
| The text | – | – | – |
| That Alice wrote | an encrypted connection to the server, or to a VEIL relay | not from the message; it sees the address the connection came from | – |
| That Bob received | – | yes | that the application on Bob's device got a push |
| When, and about how long | yes | yes | when |

Why each cell is what it is, and what could be done about it, is
[Chapter 8](./08-metadata-privacy.md).
