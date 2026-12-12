# Storage on the Device

The server keeps a message 7 days at most, so a person's history is on their
devices and nowhere else. This chapter says how it is kept there.

## 17.1 What it protects against

| Someone who | Can read |
|---|---|
| copies the database file — a backup, a copied folder, another program's reach | nothing: it is encrypted, and the key is elsewhere |
| takes a phone that has not been unlocked since it was started | nothing |
| takes a phone that was unlocked at least once, and breaks the operating system | everything: the key is available to a phone in this state, because a message that arrives while it is locked must be decrypted and stored |
| controls the running system | everything. Out of scope ([Chapter 1](./01-threat-model.md#out-of-scope-explicit-non-goals)) |

## 17.2 The database

One schema and one implementation for every client: the crate
`construct-core/store`.

- **SQLCipher 4**: every page is AES-256 with HMAC-SHA512. Rows, indexes, the
  full-text search index and the journal are ciphertext on disk.
- The key is 32 random bytes. It is used as it is; there is no password to
  stretch.
- Times are Unix milliseconds. Ids are strings.

**What is deleted is gone.** Under a key that a seized phone gives up,
"deleted" has to mean deleted. Freed space is overwritten (`secure_delete`),
the journal is emptied after every commit, and the search index drops a
removed row's words at once (`Store`, `construct-core/store/src/store.rs`).

**Files.** Received media is kept outside the database, also encrypted:

| Platform | How |
|---|---|
| Apple | `CTS1` (below), each file bound to its media id |
| Android | As it came from the server: ciphertext, with the key in the message |

```text
CTS1  = "CTS1" ‖ file_nonce(8) ‖ chunk₀ ‖ chunk₁ ‖ …
chunk = AES-256-GCM(key, nonce = file_nonce ‖ BE32(index), aad, ≤ 64 KiB) ‖ tag(16)
aad   = context ‖ BE32(index) ‖ final(1)
```

The last chunk is always there and is marked, so a file cut short does not
open as a shorter file; a chunk moved to another file or place does not open
at all (`construct-core/store/src/sealed_file.rs`).

## 17.3 The key

| Platform | Where the database key is | Where the identity keys and sessions are |
|---|---|---|
| iOS, macOS | Keychain: this device only, after the first unlock | Keychain, the same |
| Android | On disk, wrapped by a key in the Android Keystore that cannot leave it | Identity keys in an encrypted preferences file under a Keystore key; sessions in the database |
| Linux | Secret Service; or a passphrase (Argon2id) | In the database |
| Windows | Credential Manager; or a passphrase (Argon2id) | In the database |

Sessions and keys are written as CFE records, which the core makes and reads
([Chapter 6 §6.3](./06-transport.md#63-cfe--construct-frame-encoding)).

**A key that does not answer is never replaced.** If the key store refuses —
before the first unlock, or because an item is damaged — a client MUST say so
and MUST NOT make a new key or an empty database. Either would look like a
fresh start and would be the loss of everything.

**A database from a newer version is not opened.** It is not migrated down and
not recreated.

## 17.4 Backups

The database key and the identity keys never leave the device: on Apple they
are marked for this device only, and the Android application declares no
backup. A copy of a phone in a cloud is therefore a copy of ciphertext without
its key. A person's history moves to a new device by history transfer
([Chapter 14 §14.6](./14-own-devices.md#146-moving-the-transcript)), and their
account by the recovery phrase ([Chapter 11](./11-account-recovery.md)), which
does not bring the history.

## 17.5 Erasing

Signing out, deleting the account, and being removed by another device all
end in one wipe: the key first, so that whatever is left is already
unreadable, then the files. On Apple devices a second PIN, entered in place
of the real one, does the same and asks the server to delete the account.

## 17.6 References

- Core: `construct-core/store/src/lib.rs`, `construct-core/store/src/store.rs`,
  `construct-core/store/src/sealed_file.rs`,
  `construct-core/store/src/migrations.rs`.
- Apple: `ConstructMessenger/Services/Storage/LocalStoreKey.swift`,
  `ConstructMessenger/Services/Storage/LocalStoreSession.swift`,
  `ConstructMessenger/Services/Storage/LocalDataWipe.swift`.
- Android: `data/local/LocalStoreKey.kt`, `data/local/LocalStores.kt`.
- Linux and Windows:
  `construct-client/crates/construct-client/src/local_data.rs`.
