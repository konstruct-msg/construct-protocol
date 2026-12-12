# Account Recovery

Konstruct has no password, phone number or email, so nothing can be reset by
mail. An account can be recovered with **twelve words** written down by its
owner. There is also a second mechanism, **recovery shares**, which splits a key
between several people or places.

The server keeps only a public key. It cannot recover an account by itself, and
nobody can recover one whose words are lost.

## 11.1 Twelve words

### 11.1.1 The recovery key

The words are a standard BIP-39 phrase: 128 bits of randomness. From them the core
derives a hybrid signing key:

```
seed (64 B)  = PBKDF2-HMAC-SHA512(words, 2048 rounds, no passphrase)      // BIP-39
Ed25519 half = SLIP-0010 at m/44'/0'/0'/0'/0'                             // all hardened
ML-DSA half  = ML-DSA-65 from a seed derived by HKDF under
               "konstruct/v1/recovery/ml-dsa-65"
recovery public key = Ed25519 (32 B) ‖ ML-DSA-65 (1952 B) = 1984 B
```

Both halves must be broken to forge a signature, so a quantum computer alone
cannot take an account. The server accepts only hybrid keys.

The Ed25519 half is also the **account's address** ([Chapter 15](./15-contacts-and-invites.md)).

Reference: `construct-core/src/crypto/recovery.rs`.

### 11.1.2 The two messages it signs

The recovery key signs two things and nothing else
(`construct-core/server-trust/src/recovery.rs`):

```
setup = "konstruct/v1/recovery-setup" ‖ lp(account_id) ‖ BE64(timestamp) ‖ public_key
claim = "konstruct/v1/recovery-claim" ‖ public_key ‖ BE64(timestamp)
        ‖ lp(device_id) ‖ lp(verifying_key) ‖ lp(identity_public)
```

`lp` is a two-byte length before the value. A timestamp more than ten minutes from
the server's clock is refused.

1. **Setup.** After registration the app offers to write down the words. It signs
   `setup` and calls `SetRecoveryKey`. The server stores the public key. It can be
   set once and not changed.
2. **Recovery.** On a new device the person enters the words and the account's name
   or id. The device makes new keys of its own, signs `claim` **over those keys**,
   and calls `RecoverAccount`. The server checks both halves of the signature,
   then in one transaction removes every other device of the account and adds this
   one.

Because a claim names the new device's keys, seeing one does not let anyone use it
for another device. An account can be recovered once in seven days.

### 11.1.3 What comes back

| | |
|---|---|
| The account: its id, name, address | Yes |
| Contacts and messages | No. They are only on devices; another device or a history file can give them back ([Chapter 14](./14-own-devices.md)). |
| Sessions | No. New ones are opened by sending. |
| Safety numbers | New, because the device is new. Contacts are told that the device changed. |

Whoever has the words has the account.

## 11.2 Recovery shares

> **Status.** In the core and the server; among the clients, on Apple devices
> only.

A `vault_key` of 32 random bytes encrypts a bundle (ChaCha20-Poly1305) that the
server stores without being able to read. The key is split by Shamir's scheme
over GF(2⁸) into 2–10 shares, any chosen number of which rebuild it. Each share is
28 words from the SLIP-39 word list.

Losing some shares is survivable, and fewer than the chosen number reveal
nothing. The share *format* is our own: only the word list is SLIP-39's, and other
SLIP-39 software cannot read it.

Reference: `construct-core/src/crypto/social_recovery.rs`; server
`StoreRecoveryBundle`, `GetRecoveryBundle`.

## 11.3 References

- Core: `src/crypto/recovery.rs`, `src/crypto/social_recovery.rs`,
  `server-trust/src/recovery.rs`.
- Server: `identity-service/src/recovery.rs`.
