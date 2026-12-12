# Architecture Overview

> **Orientation chapter.** This is the map of the whole system: how the
> cryptographic core ([Message Encryption](./05-message-encryption.md)) and
> the [Transport Layer](./06-transport.md) fit together, and how Konstruct
> stays reachable as a network operator turns hostile. It is *descriptive
> architecture* — normative (RFC 2119) requirements live in the per-component
> chapters it points to. For the authoritative per-component build state, see
> [Implementation Status](./07-implementation-status.md).

Konstruct is a layered system with **one invariant at the bottom and a ladder
of reachability strategies above it**. The invariant: end-to-end encryption is
always on and never depends on any server (see [Threat Model](./01-threat-model.md)
and [Message Encryption](./05-message-encryption.md)). Everything above the
crypto core exists to answer a single question — *can this message reach its
recipient?* — as the network becomes more adversarial, degrading gracefully
from a fast direct connection down to a device-to-device mesh that needs no
network at all.

## Design position

Four goals pull against one another. This is where Konstruct stands on each:

| Goal | Position |
|---|---|
| **Security (E2EE)** | A *floor*, not a tradeoff. Content confidentiality/integrity is always on and independent of any server. |
| **Censorship-resistance** | The *primary driver*. The hardest tier is a national **allowlist** (only an explicit set of destinations is reachable), which pure obfuscation cannot cross. |
| **Usability** | Kept high. The choice of path and of relay asks nothing of the user. |
| **Anonymity** | Metadata *minimisation* (sealed sender), **not** network-layer unlinkability. Konstruct deliberately does **not** run a mixnet. |

The anonymity position is load-bearing enough to state precisely. Konstruct
provides **pseudonymity with no real-world anchor**, not unlinkability against
a global observer:

| Provided | Not provided (deliberately out of scope) |
|---|---|
| Identity is a **key** — registration is passwordless, with no phone number, email, or mandatory username. The server holds no personal datum that links an account to a real person. | **Network-layer unlinkability** — who-talks-to-whom against an adversary who can watch both legs of a relay or correlate timing. That is a mixnet's job; a single relay hop hides the user's IP, not the linkage. |
| Sealed sender removes sender identity from the delivery path. | It does not hide the recipient from the delivery node, nor undo what the server holds for other reasons (blocks, contact edges as keyed hashes — [Chapter 8](./08-metadata-privacy.md)). |

A mixnet (Sphinx packets, per-hop cover traffic) would add network-layer
unlinkability at a large cost to usability and — being enumerable — to
censorship-resistance itself. For Konstruct's users that tradeoff is not worth
it; the sealed-sender ceiling is the accepted metadata boundary.

## The layered model

Above the always-on cryptographic floor, the system is five layers plus an
offline foundation. Each is a distinct concern with its own implementation;
they are composed, not merged.

```
   always-on floor ─── E2EE (Double Ratchet · sealed sender)  ·  identity = a key (no personal data)
   ══════════════════════════════════════════════════════════════════════════════════════
   ▲ outward path
   │  Transport        move bytes + obfuscation   (QUIC/H3 · veil-front HTTPS · H2 fallback)
   │  EntryDirectory   find a reachable entry point that is not blocked
   │  RouteLayer       a single proxy hop that hides the user's IP from the server
   │  Overlay          location-independent addressing & discovery (route_id, DHT)
   │  Delivery         federation, store-and-forward, trust posture
   ▼
   Mesh floor          device-to-device with no network at all   (foundation)
```

| Layer | Role | Where it lives | Status |
|---|---|---|---|
| **Transport** | Carry bytes; obfuscate them where a censor inspects. The direct path is gRPC over HTTP/3 (QUIC) or HTTP/2; the obfuscated one is `veil-front`, HTTPS through a relay. Which one the next call takes is one state machine shared by the clients. | `construct-transport`, `construct-veil`, `construct-core/rules/src/transport_route.rs` | Both in production. |
| **EntryDirectory** | Know more than one relay and leave one that stops answering. | `construct-core/rules/src/veil_fronts.rs`, `construct-server` `veil-service` | A signed list of relays, each pinned to its certificate key, is delivered over the working path; a relay that does not answer is left. Discovery for a client that has no working path at all is by hand (a link or a QR code). |
| **RouteLayer** | One proxy hop hiding the user's IP from the home server (IP-hiding, not unlinkability). | the `veil-front` relay in `construct-veil` | In production, as the same relay. Deeper anonymity (a mixnet) is out of scope. |
| **Overlay** | Address an account by a key it chose, not by an id a server assigned. | `construct-core/rules/src/account_address.rs` | The address travels in invites and contact cards, and a sealed message can name its recipient by it. Discovery across servers (a DHT) is planned. |
| **Delivery** | Sealed delivery between independent servers; two nodes inside one country forming a self-contained island. | `construct-server/crates/construct-federation` | Federation implemented; not run between two operators. |
| **Mesh floor** | Keep 1:1 messaging alive with no internet and no server, over local radio. | design (see below) | Analysis only; a proof-of-concept spike is the next step. |

An account's address is its Ed25519 recovery public key — the one its recovery
phrase derives ([Chapter 11](./11-account-recovery.md)). The server finds the
account by `route_id = SHA-256(0x0001 ‖ key)`. The key carries no location, so
an account that moves to another server, to a domestic island or onto the mesh
keeps its address. A client computes its own address from the phrase and never
takes it from the server: a key the server handed over could name another
account, and everyone invited would write there.

## Graceful degradation by network tier

The layers active at any moment depend on how hostile the network is. The same
system reconfigures itself down the ladder:

| Layer | Free (no censor) | Moderate–hard DPI (blacklist) | Allowlist island (whitelist) | Blackout (no network) |
|---|---|---|---|---|
| **Transport** | plain QUIC, direct | veil-front, obfuscated HTTPS | obfuscation optional, in-zone | mesh links (WiFi-Direct / BLE) |
| **EntryDirectory** | — | discover a foreign entry | discover a *domestic* entry | — |
| **RouteLayer** | — | one hop, hide IP | — | — |
| **Overlay** | `route_id` | `route_id` | in-zone (island) DHT | mesh announce, no server |
| **Delivery** | home server | foreign, federated | domestic island, no foreign egress | store-carry-forward, delay-tolerant |

Two properties of this table matter. First, **obfuscation answers "can they
tell what this is?", not "can this arrive at all?"** — under an allowlist the
censor drops a packet by destination before inspecting it, so the answer there
is not a better disguise but an in-zone deployment that never needs to cross the
border (in-country federation, a domestic-only overlay). Second, **veil-front
has no transport fallback beneath it**; if its relay is blocked, reachability
depends on the EntryDirectory layer having diverse entries, and ultimately on
the mesh floor. The layers are coupled: finishing the transport is not the same
as finishing censorship-resistance.

## The offline mesh floor (design)

The lowest rung keeps two people messaging with no infrastructure at all. It
does not exist yet. As designed, it is a separate offline stack with its own
addressing, routing and store-and-forward, and it carries Konstruct's
end-to-end payloads unchanged.

The design direction adopts **Reticulum** (a cryptographic networking stack
that routes over any medium) as the overlay, for two reasons: its
destination addressing is a hash of a public key, as `route_id` is; and it
does not depend on the medium, so a radio is an interface to it and not a new
routing engine.

| Interface | Range | Bandwidth | Platform reach | Role |
|---|---|---|---|---|
| WiFi-Direct / Wi-Fi Aware (Android); Multipeer/AWDL (iOS) | ~50–100 m | high | same-platform only (the two do not interoperate) | preferred high-bandwidth link |
| **BLE** | ~10 m | low | iOS + Android | the cross-platform floor |
| LoRa | kilometres | very low (duty-cycle limited) | companion radio hardware | long-range, later |

Message security remains Konstruct's end-to-end layer; a mesh relay learns no
more than an online sealed-sender relay does. This rung is **analysis-stage**:
the gating questions are the Rust implementation path and cross-platform local
interoperability, to be resolved by a laptop-first spike before any mobile work.

## What the architecture does and does not provide

**Provided:** content confidentiality and integrity (E2EE, always on); no link
between an account and a real-world person; sealed sender removing the sender's
identity from the delivery request; and, on the VEIL path, the user's IP hidden
from the home server and the home server hidden from the censor. On the direct
path the server sees the address the connection comes from.

**Not provided:** unlinkability of who-talks-to-whom against an adversary who
observes both ends or correlates timing; recipient identity at the delivering
node; connection metadata (times, sizes, IPs a relay itself sees). A single
relay hop is IP-hiding, not anonymity, and Konstruct does not claim otherwise.

## Where the detail lives

| For | Read |
|---|---|
| Who the system protects against | [Threat Model](./01-threat-model.md) |
| What each repository holds | [Components and Repositories](./components.md) |
| One message, start to end | [The Life of a Message](./life-of-a-message.md) |
| The cryptographic floor these layers carry | [Message Encryption](./05-message-encryption.md) |
| Normative transport, CFE, and VEIL requirements | [Transport Layer](./06-transport.md) |
| The authoritative, per-component build state | [Implementation Status](./07-implementation-status.md) |
