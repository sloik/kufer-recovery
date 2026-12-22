# Kufer vault format, version 1

This document is public: the security of a vault rests on its code, never on this format being secret.
Two implementations read it: the app (`app/Packages/VaultKit/Sources/VaultFormat`) and the offline recovery tool (`tools/recovery`).
Both must pass the vectors in `docs/format-vectors/`. A change to any byte layout needs a new version number.

All integers are unsigned big-endian. `||` is concatenation. "GCM" is AES-256-GCM with a 12-byte nonce and a 16-byte tag stored
after the ciphertext. "HKDF" is HKDF-SHA256 with a 32-byte output. JSON is UTF-8; readers ignore unknown keys. Identifiers are
16 random bytes, written as 32 lowercase hex digits in JSON and file names. Dates in JSON are whole seconds since 1970 (UTC).

## 1. The code

| Kind | What the user holds | KDF input bytes |
|---|---|---|
| `generated` | six words drawn independently and uniformly from one frozen list | ASCII list ID `\|\|` `0x00` `\|\|` six 2-byte word indices |
| `custom` | a passphrase of 32 or more code points | ASCII `B108-PW-1` `\|\|` `0x00` `\|\|` UTF-8 of the normalised passphrase |

**Lists.** `B108-EN-1` (7,772 words: the EFF large list without its four hyphenated entries) and `B108-PL-1` (7,776 Polish words,
unique after folding). A list is never edited in place. The word files are in `docs/format-vectors/wordlists/`, one word per
line; the index is the zero-based line number.

**Reading typed words (CRED-03).** Lowercase using this table only: `A`–`Z` to `a`–`z`, and `Ą Ć Ę Ł Ń Ó Ś Ź Ż` and their
lowercase forms to `a c e l n o s z z`. Any run of these characters separates words: tab, newline, carriage return, Unicode
space separators (category Zs), Unicode dashes (category Pd) and U+2212, comma, semicolon, full stop. A combining
mark U+0301, U+0328 or U+0307 directly after a letter is dropped; a second mark in a row is an error. Any other character is an error. Exactly six words must
remain, and each must match a list entry folded in the same way. The key file names the list.

**Custom passphrases, profile `B108-PW-1` (CRED-04).** Map every Unicode space separator (category Zs) to U+0020, then apply NFC.
No trimming, no case folding, no compatibility mapping. The app accepts a new passphrase only with 32 to 256 code points, no
leading or trailing space, and no code point of category Cc, Cf, Co, Cs or Cn or newer than Unicode 15.0. Readers only normalise.

## 2. Key derivation

1. `stretched` = Argon2id version 1.3 (0x13), t = 3, p = 4, m = 65,536 KiB, 16-byte salt, 32-byte output (RFC 9106, second recommended option).
2. `wrappingKey` = HKDF(ikm = `stretched`, salt = empty, info = `kufer/v1/wrap`).
3. The vault's 32-byte random **epoch key** is stored encrypted under `wrappingKey` in the key file.
4. Every stored object has its own key: `objectKey` = HKDF(ikm = epoch key, salt = the object's 32-byte random salt, info = `kufer/v1/object`).

A reader rejects any KDF parameters other than those above. There is no fallback to a weaker function.
Changing the code creates a new epoch key and encrypts everything again. The generation number rises by one.

## 3. Key file

```
"KUFERKEY" (8) || version u16 = 1 || headerLength u32 || header JSON || nonce (12) || GCM(epoch key) (32+16) || SHA-256 (32)
```

- GCM key = `wrappingKey`; additional data = every byte before the nonce.
- SHA-256 covers every byte before it. It separates "this file is damaged" from "the code did not open it". It gives no
  protection against a deliberate change; GCM does. A reader must not tell the user that a GCM failure proves a wrong code.
- `headerLength` is at most 65,536.

Header JSON:
```json
{"vaultID":"…","generation":0,"epoch":0,"label":"K7QM","credential":"generated","wordlist":"B108-EN-1",
 "kdf":{"name":"argon2id","version":19,"memoryKiB":65536,"iterations":3,"lanes":4,"salt":"<32 hex>"},"createdAt":1797890000}
```
`credential` is `generated` or `custom`; `wordlist` is present only for `generated`. `label` is four random characters from
`23456789ABCDEFGHJKLMNPQRSTUVWXYZ`. It is printed on the recovery card so a card can be matched to a backup. It says nothing about the code.

## 4. Object file

```
header (95 bytes) || chunk 0 || chunk 1 || …
header = "KUFEROBJ" (8) || version u16 = 1 || type u8 || vaultID (16) || objectID (16) || epoch u32 || revision u32
         || salt (32) || chunkSize u32 = 1,048,576 || plaintextLength u64
```

- Plaintext is split into chunks of `chunkSize`; the last chunk may be shorter. An empty plaintext has one empty chunk.
- Chunk *i* = GCM(plaintext chunk) with key `objectKey`, nonce = seven zero bytes `||` *i* as u32 `||` final flag (`0x01` for
  the last chunk, else `0x00`), additional data = the 95 header bytes.
- A nonce never repeats under one key because every object has a fresh random salt. Truncation, reordering and appended data all fail.
- A reader checks that the file length matches `plaintextLength` exactly before decrypting.

| Type | Content |
|---|---|
| 1 | document: `metaLength u32 \|\| meta JSON \|\| file bytes`; meta is `{"id","title","filename","type","importedAt"}` as of import; `metaLength` is at most 1,048,576 |
| 2 | local index (JSON, section 5 `documents`, `categories`, `tombstones` plus app-only fields; never leaves the device except in an OS backup) |
| 3 | snapshot manifest (JSON, section 5) |
| 4 | recognised text of one document (UTF-8) |
| 5 | unsaved draft (local only) |

## 5. Snapshot

```
keyFileLength u32 || key file || manifest object (type 3)
```
Manifest JSON:
```json
{"format":1,"vaultID":"…","lineage":"…","sequence":7,"parent":"<sha256 of the previous snapshot file, or null>",
 "createdAt":1797890000,"generation":0,"epoch":0,
 "documents":[{"id":"…","title":"…","filename":"scan.pdf","type":"com.adobe.pdf","size":12345,"category":"…","tags":["…"],
   "notes":"…","importedAt":0,"modifiedAt":0,"deletedAt":null,"object":"…","objectSHA256":"…","revision":1,
   "text":null,"textSHA256":null}],
 "categories":[{"id":"…","name":"…","symbol":"…"}],
 "tombstones":[{"id":"…","deletedAt":0}]}
```
The object headers, the key file and the manifest must agree on `vaultID` and `epoch`; the key file and the manifest also on `generation`.
`category` is a category `id`, `size` counts the file bytes without the meta part, `object` and `text` are object IDs. `objectSHA256` is over the whole
object file; an object that authenticates but has another hash is not part of this snapshot (it can only be offered under section 8).
The error kinds a reader reports, and the order of its checks, are defined in `docs/format-vectors/README.md`.

## 6. Backup folder

In the app's iCloud Drive folder, visible in the Files app:
```
<vaultID>/objects/<objectID>.kuferobject
<vaultID>/snapshots/<sequence, 8 digits>-<4 random hex>.kufersnapshot
```
Files are written once and never changed. Objects are uploaded first and the snapshot last, so a snapshot whose objects are
missing is incomplete, not valid. The app keeps the three newest snapshots it has verified.
**Visible without the code:** the vault ID, the number and size of the files, their dates, sequence numbers, the key-file header.
**Not visible:** titles, file names, categories, notes, tags, text, content.

## 7. Archive (`.kufer`)

A manual backup in one file:
```
"KUFERARC" (8) || version u16 = 1 || snapshotLength u64 || snapshot || { objectLength u64 || object file }* || u64 0
```

## 8. Recovering part of a damaged backup

Each object authenticates by itself. If a manifest cannot be read, a reader with a working key file may recover the type 1
objects whose vault ID and epoch match the key file. The result is labelled incomplete: it may contain older or deleted documents.
Nothing that fails authentication is ever shown.

## 9. What this does not protect against

- Anyone who has a copy of the encrypted files can guess the code offline without limit. The delays in the app do not apply
  there. Six random words give about 77.5 bits; nothing comparable can be promised for a passphrase a person made up.
- A code change does not affect copies already taken. They still open with the old code.
- A device restoring from a backup folder cannot know whether a newer snapshot was withheld.
- An authentic but older set of local files looks valid.
