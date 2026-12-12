# Introduction

> **Document status:** v0.5.0 — draft (see the [Changelog](./changelog.md)).
> **Implementation reference:** `construct-core` 0.96.0, checked 2026-12-11 (see [Implementation Status](./07-implementation-status.md)).
> **Document license:** [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) ·
> **Reference implementation:** Apache-2.0.

This document is the public technical specification of the **Konstruct
messenger protocol** — what it does, how it does it, and where it
provably falls short today.

It is written against the open-source reference implementation. Every
algorithmic claim in this document is verifiable by reading the cited
source file in the `konstruct-msg/construct-core` repository. If
something in the text does not match the code, the code wins and the
text is a bug — please [open a security advisory](./disclosure.md).

> **Looking for a single-page read?**
> [→ View the whole specification as one page](./print.html) (concatenated,
> searchable with Ctrl+F).

## What Konstruct is

A messenger protocol built on the Signal Protocol design — X3DH
handshake + Double Ratchet for ongoing messaging — extended with:

- A mandatory hybrid post-quantum handshake (PQXDH v2): an
  **ML-KEM-1024** (NIST FIPS 203) secret enters the initial root key
  beside the X25519 outputs, so every message — the first included — is
  protected by both.
- Sessions that renew by sending: a device keeps a few previous states,
  and an unreadable message is answered with a decryption error naming
  the state it was written on. There is no reset message to forge,
  replay or ration.
- A sparse continuous post-quantum ratchet (Suite 4) that adds new
  ML-KEM-768 contributions after session establishment, one derived key
  per message since construct-core 0.24.0 (§2.4).

  Post-quantum protection covers the **content** of one-to-one messages
  and attachments, who sent a sealed one-to-one message, and the key
  exchange of calls. Server signatures, device authentication, groups
  and Privacy Pass are still classical;
  [Threat Model — Post-quantum coverage](./01-threat-model.md#post-quantum-coverage)
  lists every layer.
- Metadata-minimising sealed sender, backed by Privacy Pass tokens for
  abuse resistance.
- A pluggable transport layer (**VEIL**) designed to keep the messenger
  reachable when the network operator is hostile.
- Devices of one account that vouch for each other: the old device signs
  the keys of the new one, so a device the server added on its own is
  the one nobody signed ([Chapter 14](./14-own-devices.md)).
- One Rust core for every client. The core decides what two clients must
  compute alike — sessions, message formats, retry rules, what a message
  row holds — and a client shows it
  ([Components and Repositories](./components.md)).

## What this document is not

- **Not a security audit.** No third-party cryptographic audit has been
  performed at the time of writing. The text identifies known open
  issues but does not certify the absence of others.
- **Not a marketing site.** Public-facing positioning lives at
  [konstruct.cc](https://konstruct.cc). This document is for
  implementers, auditors, and readers who want the protocol at the
  level of cryptographic detail needed to reason about it or build a
  compatible client.
- **Not a full protocol RFC.** The 1:1 wire formats and the error
  registry are here; federation and group messaging are documented at
  the level of status and design, not as complete interop
  specifications.

## Conventions

This specification uses [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119)
keywords (MUST, MUST NOT, SHOULD, MAY) where it makes a normative
requirement on an implementation. Descriptive prose uses ordinary
English.

A code reference is a file and a symbol in it —
`construct-core/src/knst.rs` (`encode_chunks`) — never a line number,
which is wrong after the next commit. `scripts/check_citations.py` fails
when a cited file is gone. A path with no repository in front of it is
in [construct-core](https://github.com/konstruct-msg/construct-core).

## Where to start

| You want to | Read |
|---|---|
| Know whether to trust it | [Threat Model](./01-threat-model.md), then [Implementation Status](./07-implementation-status.md) |
| Understand how a message travels | [The Life of a Message](./life-of-a-message.md) |
| Work on the code | [Components and Repositories](./components.md), then [The Life of a Message](./life-of-a-message.md) |
| Write a compatible client | Chapters 2–5, 8 and 14 in order, with the [Error Registry](./appendix-a-errors.md) and the test vectors in [construct-protos](https://github.com/konstruct-msg/construct-protos/tree/main/conformance) |
| Audit the cryptography | Chapters 2–5, 8, 9, 11, [Appendix B](./appendix-b-pq-comparison.md) |

## Status at a glance

| Area | Status |
|---|---|
| Cryptographic core (PQXDH v2, Double Ratchet, Suite 4 ratchet) | Implemented; every client uses it. |
| iOS | Beta through [TestFlight](https://testflight.apple.com/join/NH3WssFh). Not in the App Store yet. |
| macOS | Beta, notarised disk images in the [construct-apple releases](https://github.com/konstruct-msg/construct-apple/releases). |
| Android | Beta, in the [construct-android releases](https://github.com/konstruct-msg/construct-android/releases). Not in a store. |
| Linux and Windows, terminal | In development, on the shared Rust client. |
| Sealed sender | On for every message a client sends, with no way to switch it off in a release build. Privacy Pass enforcement runs in `warn` mode. |
| Several devices per account | Implemented: linking, device certificates, history transfer. |
| Voice and video calls, 1:1 | Implemented on iOS, macOS and Android. |
| VEIL (censored networks) | In production: `veil-front`. The older obfs4 and WebTunnel transports are retired. |
| Groups (MLS) | Core implemented; no product surface. [Chapter 12](./12-group-messaging.md) |
| Federation | Implemented in the server; not run between two operators. |
| External security audit | Not yet performed. |

The detail, per platform and per component, is in
[Implementation Status](./07-implementation-status.md).
