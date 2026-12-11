# Anti-Abuse: Intake Tags and Privacy Pass Tokens

Sealed sender ([Chapter 8](./08-metadata-privacy.md)) removes the sender from
what a server can read, and with it the usual defence against abuse: a server
cannot limit an account it cannot see. Konstruct puts two credentials in its
place. Neither says who is sending.

| | Intake tag | Privacy Pass token |
|---|---|---|
| Who uses it | someone the recipient already talks to | everyone else: strangers, first contact |
| What it says | "the recipient vouched for whoever sent this" | "some account of this server, rate-limited when it got this, spends one" |
| Who issues it | the recipient | the server |
| Spent? | no; the same tag works all day | once |

A sealed envelope carries a tag when the sender holds the recipient's intake
key, and a token otherwise.

## 9.0 Intake tags

Every account has an **intake key**: 32 random bytes, the same on all its
devices. An account gives the key to each contact inside an encrypted contact
card ([Chapter 15](./15-contacts-and-invites.md)).

```
epoch      = floor(unix_seconds / 86400)                       // one UTC day
intake_tag = HMAC-SHA256(intake_key,
               "knst-intake-v1" ‖ 0x00 ‖ recipient account ‖ 0x00 ‖ epoch_be64)[0..16]
```

1. The recipient publishes its own tags for the next seven days
   (`PublishIntakeTags`).
2. A sender computes the same tag and puts it in the envelope, sealed to the
   server's X25519 key (`SealedInner.intake_tag_sealed`).
3. The server compares it with the published ones, for today and the day
   before. It never holds an intake key and cannot compute a tag.

Rules:

- The tag is **per recipient, never per pair**: all contacts of one recipient
  present the same bytes, so the server cannot tell them apart.
- A wrong or unreadable tag MUST count as no tag, never as a reason to refuse. A
  clock that is an hour behind then costs a token, not a message.
- A key has a **generation** number. A higher generation replaces a lower one. A
  publish with a lower generation than the server holds is refused, so a device
  restored from an old state cannot bring back a key the account has retired.
- Blocking someone rotates the key: a new one goes to every remaining contact.
  The blocked person still holds the old key, which no longer opens anything.

Reference: core `src/intake.rs`, `rules/src/intake.rs`; server
`messaging-service/src/intake.rs`.

The rest of this chapter is about tokens.

## 9.1 Design requirement

A token must be at once:

- **Unlinkable**: the server that redeems it cannot connect it to the moment
  it was issued or to the account it was issued to.
- **Unforgeable and one-time**: only the server's secret key can make one, and
  each spends once.

A blind verifiable pseudo-random function (VOPRF) gives both. The client
blinds its material before sending it, so the issuer evaluates something it
cannot recognise later; the client unblinds the answer.

## 9.2 The VOPRF construction

- Group: **Ristretto255**; `G = RISTRETTO_BASEPOINT_POINT`. Points are
  32-byte canonical compressed encodings; scalars are 32-byte canonical
  little-endian.
- Hash-to-group: `H(x) = RistrettoPoint::from_hash(SHA-512(x))`.
- Issuer secret: a scalar `k`; its public commitment is `K = k·G` (§9.5).

Let `nonce` be 32 random bytes chosen by the client, and `r` a random
blinding scalar.

```
Client blind:     T = H(nonce);   B = r·T                    → send B
Server evaluate:  Z = k·B                                    → return Z (+ DLEQ proof, §9.5)
Client unblind:   N = r⁻¹·Z = k·T
Token:            token = HKDF-SHA512( compress(N) ‖ nonce, info="ConstructPP-v1" )[0..32]
```

The core keeps `(token, nonce)` in a wallet and presents the pair when
spending. At redemption the server recomputes the same value from
`nonce` and its own `k`:

```
verify:  N' = k·H(nonce);   token' = HKDF-SHA512( compress(N') ‖ nonce, "ConstructPP-v1" );
         accept iff constant_time_eq(token, token')
```

Both sides reduce `k` with `from_bytes_mod_order`; a side that reduced it
differently would issue tokens that never redeem.

Reference: server `construct-crypto/src/privacy_pass.rs` (`verify_token`); core
`src/crypto/privacy_pass/`.

## 9.3 Issuance and the wallet

`AuthService.IssueTokens` (`identity-service/src/auth_rpc.rs`) takes the blinded
points `Bᵢ` and returns the evaluations `Zᵢ = k·Bᵢ`, the issuer commitment `K`,
its version, and a proof (§9.5). It is an authenticated call: the server knows
who asks for tokens, and cannot tell later which tokens those were.

Issuance is where abuse is limited: **120 tokens an hour per account, 30 for an
account younger than 24 hours**. If the account's age cannot be read, the lower
cap applies.

The wallet lives in the core (`src/crypto/privacy_pass/wallet.rs`). A client
hands it the server's answer and, to spend, the server's key; the core returns a
token already sealed to that key. An unsealed token never leaves the core. When
to ask for more is a shared rule (`rules/src/privacy_pass.rs`): batches of 20, at
least 90 seconds apart, kept at about 120.

## 9.4 Redemption and policy

`SealedInner` carries `token_nonce`, the sealed `token_bytes` and
`token_spend_id`. The server unseals the token, recomputes it from the nonce, and
records the nonce as spent for 30 days.

**One token pays for one message, not one envelope.** A long message goes as up
to 256 envelopes. All carry the same random 32-byte `token_spend_id`, the first
also a token; the server accepts the rest for two hours. The id is bound to the
recipient on the server's side, or one token would pay for 256 people.

What a failed check does is the server's setting `MSG_STEALTH_TOKEN_POLICY`:

| Policy | Behaviour |
|---|---|
| `off` | Nothing is checked. |
| `warn` | **Production today.** Checked and counted; the message is delivered either way. |
| `enforce` | A missing or bad token fails the send with `FAILED_PRECONDITION "privacy_pass:<label>"`: `missing_token`, `invalid_token`, `double_spent`, `decrypt_failed`, `unit_exhausted`, or `not_configured` (the server has no issuer key). An outage of the server's store does not refuse: the message is delivered unchecked. |

`enforce` will be turned on when the share of `missing_token` from current
clients is small enough.

On a refusal a client MUST NOT send the message identified
([Chapter 8 §8.4](./08-metadata-privacy.md#84-always-on-scope-and-the-fail-closed-invariant)).
It asks for tokens, seals the message again with a fresh one, and retries once; a
server that could force identified sends by refusing tokens could find out who
writes to whom on demand.

## 9.5 Verifiable issuance — batched DLEQ

Blinding hides the token from an issuer that follows the protocol. It does **not**
stop one that does not from a **key-tagging** attack: a
compromised server could evaluate a targeted user under a unique per-user
secret `kᵤ` while still publishing `K = k·G`, silently marking that user's
tokens so they de-anonymise the sealed sender at redemption.

The defence is a **batched Chaum–Pedersen DLEQ proof** returned with each
issuance: a non-interactive zero-knowledge proof that *every* `Zᵢ` was
evaluated with the *same* scalar `k` whose commitment `K = k·G` is published.
A per-user `kᵤ` produces a proof that **fails**, so the client rejects the
tokens instead of unknowingly carrying a tag.

The expected `K` is **pinned in the core** by version (`ISSUER_PINS`,
`src/crypto/privacy_pass/wallet.rs`). A batch of a pinned version without a valid
proof against the pin is refused. The `server_pubkey` in the answer is not
trusted: that is the value an attacker would choose. The server also publishes
`K` at `/.well-known/construct-server` (`token_issuer_public`). A batch of a
version the core does not know is accepted unchecked, so that a key rotated ahead
of an app release does not stop issuance.

The transcript, byte for byte (any change needs a new domain string). Server:
`construct-crypto/src/privacy_pass.rs`; core: `src/crypto/privacy_pass/mod.rs`.

- `DOMAIN = "ConstructPP-DLEQ-v1"` (ASCII, 19 bytes). Context tags: `0x00`
  seed, `0x01` coefficient, `0x02` nonce, `0x03` challenge.
- Hash-to-scalar: SHA-512 wide reduction over the concatenated byte-strings.

For a batch `(Bᵢ, Zᵢ)`, `i = 0..n`, in request order:

```
Composites (prover and verifier, identical):
  seed = SHA512( DOMAIN ‖ 0x00 ‖ K ‖ (B_0‖Z_0) ‖ … ‖ (B_{n-1}‖Z_{n-1}) )
  d_i  = SHA512→scalar( DOMAIN ‖ 0x01 ‖ seed ‖ u32_be(i) ‖ B_i ‖ Z_i )
  M    = Σ_i d_i·B_i ,   Zc = Σ_i d_i·Z_i

Prove (server; needs k):
  t  = SHA512→scalar( DOMAIN ‖ 0x02 ‖ k ‖ M ‖ Zc )     // deterministic nonce
  c  = SHA512→scalar( DOMAIN ‖ 0x03 ‖ K ‖ M ‖ Zc ‖ t·G ‖ t·M )
  s  = t + c·k ;   proof = c ‖ s                        // 64 bytes

Verify (client / auditor):
  A1' = s·G − c·K ,   A2' = s·M − c·Zc
  c'  = SHA512→scalar( DOMAIN ‖ 0x03 ‖ K ‖ M ‖ Zc ‖ A1' ‖ A2' )
  accept iff c' == c   (constant-time)
```

The deterministic nonce `t = H(DOMAIN ‖ 0x02 ‖ k ‖ M ‖ Zc)` binds the secret
`k` and the statement `(M, Zc)` (which never repeats across distinct
batches), so no RNG is used and there is no nonce-reuse-leaks-`k` failure
mode. A known-answer test on each side pins the whole transcript.

## 9.6 Limits

- **Under `warn`, anonymity holds and the spam limit does not.** Someone who
  strips the token out of their client can still send. The per-address limit on
  the sealed call ([Chapter 8 §8.6](./08-metadata-privacy.md#86-connection-layer-metadata-ip-minimisation))
  still applies.
- **The issuer knows who asked for tokens and when.** It does not know which
  tokens those became. Asking for tokens right before spending one would let it
  guess by time; the wallet keeps a stock for that reason.
- **An unknown issuer key version is not checked** (§9.5). A server could use
  this to mark tokens with a new version number. The core logs it.

## 9.7 References

- Core: `src/intake.rs`, `src/crypto/privacy_pass/`, `rules/src/intake.rs`,
  `rules/src/privacy_pass.rs`.
- Server: `construct-crypto/src/privacy_pass.rs`,
  `identity-service/src/auth_rpc.rs` (`issue_tokens`, `effective_issuance_cap`),
  `messaging-service/src/intake.rs`, `messaging-service/src/token_redeem.rs`,
  `messaging-service/src/envelope.rs` (`token_gate_action`).
