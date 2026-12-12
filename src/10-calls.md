# Voice and Video Calls

Two people can call each other, with audio or video, on Apple devices and
Android. The Linux and Windows client has the signalling but not the media yet. This chapter says how a call is set up and encrypted, and what
the server and the relay can see of it. Group calls do not exist.

Calls use WebRTC. The state machine of a call (its phases, timings and what to do
on each signal) is in the core's rules crate and the same on every client:
`construct-core/rules/src/call_machine.rs`, `calls.rs`.

## 10.1 Two planes: signalling and media

A WebRTC call has two data planes:

- the **signalling** plane — the SDP offer/answer that negotiates codecs
  and keys, and the ICE candidates that discover a network path;
- the **media** plane — the actual encrypted audio/video (SRTP).

Konstruct's property is that the signalling plane rides the existing
end-to-end-encrypted message path, and because the media keys are agreed
*inside* that signalling, the media plane is end-to-end encrypted between
the two devices too.

## 10.2 Signalling

**Content.** Offers, answers and network candidates are encrypted in the peer's
Double Ratchet session ([Chapter 5](./05-message-encryption.md)) as content type
12. On the message path they are sealed like any other message: the server sees
neither the sender nor that this message is about a call.

**Two routes:**

| Route | Used for | What the server sees |
|---|---|---|
| Sealed messages | the first offer | a sealed message to the callee |
| `SignalingService.Signal`, a live stream | everything after both ends are connected | which two accounts are in a call; the signals themselves are encrypted |

**Ringing.** The caller asks the server to ring the callee (`InitiateCall`). For an
Apple device that is asleep the server sends a VoIP push. Today this push carries
the **caller's account id, the call id, voice or video, and the time**, so Apple
sees them. This is a known leak that will be removed ([Chapter 7 §7.3](./07-implementation-status.md#73-open-security-issues),
[Chapter 16](./16-push.md)). The client does not trust the push: who is calling is
confirmed by the encrypted offer.

**All devices ring.** An offer goes to every device of the callee. When one
answers, the others get a hangup with the reason "accepted elsewhere". A device
is identified by the session its signal was decrypted with, never by an id inside
the signal.

**Timings** (`call_machine.rs`): an unanswered call ends after 90 seconds; an
answered one waits 45 seconds for an offer that has not arrived; a broken path
is restarted after 2 seconds, up to 3 times.

## 10.3 Media encryption

Call media uses WebRTC's standard **DTLS-SRTP**. The DTLS handshake that
establishes the SRTP keys authenticates itself with certificate
fingerprints — and those fingerprints are exchanged **inside the SDP**,
which travelled over the E2EE signalling channel above. An active
network attacker therefore cannot substitute its own DTLS fingerprints
(that would require forging an E2EE-authenticated SDP), so for a 1:1 call
the media is **end-to-end encrypted between the two devices**. No
application-layer media re-encryption (e.g. SFrame) is required for the
two-party case; SFrame would only be needed for a future group/SFU
topology where a server forwards media.

The DTLS handshake is post-quantum: DTLS 1.3 with the hybrid key exchange
X25519MLKEM768, so recording a call today and breaking X25519 later does not
reveal it. libwebrtc keeps this group behind the field trial
`WebRTC-EnableDtlsPqc`, which both clients turn on before they create a peer
connection (`WebRTCSession.swift`, `WebRtcRuntime.kt`). An attacker in the middle
cannot force a weaker group: the fingerprints that authenticate the handshake
travel inside the post-quantum session.

Limit: libwebrtc does not tell the application which group was agreed. If one
side's build lacks the trial, the call silently uses X25519 alone and neither
client can refuse it. A test on iOS (`WebRTCFieldTrialsTests`) fails if a WebRTC
update removes the trial.

Neither the Konstruct server nor a TURN relay used for NAT traversal can
decrypt the media: a TURN relay forwards only opaque SRTP.

## 10.4 Network addresses

**A call is never direct.** Both clients allow only relayed (TURN) paths, so the
two people do not learn each other's network address. The relay learns both. If
there is no relay to use, the call fails; it does not fall back to a direct path
(`CallIcePlan` on both clients). Credentials for the relay are fetched per call.

## 10.5 What can still be seen

| | Who sees it |
|---|---|
| Content of a call | Nobody but the two devices. |
| That two accounts are calling, when, voice or video | The server. Apple or Google too, if the callee's phone had to be woken. |
| Both network addresses, duration, volume | The TURN relay. It is run by the same operator as the server. |

## 10.6 References

- Core: `construct-core/rules/src/call_machine.rs`, `calls.rs`.
- Apple: `Services/Calls/` (`CallManager.swift`, `CallSignalCrypto.swift`,
  `CallIcePlan.swift`, `WebRTCSession.swift`).
- Android: `calls/` (`CallIcePlan.kt`, `WebRtcCallMedia.kt`, `WebRtcRuntime.kt`).
- Server: `signaling-service/`.
- Protos: `signaling/webrtc.proto`, `services/signaling_service.proto`.
