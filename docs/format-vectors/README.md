# Test vectors for Kufer format version 1

`v1.json` is written by `node tools/recovery/test/make-vectors.mjs` from fixed inputs and fixed "randomness". It encodes with
`node:crypto` (OpenSSL, including its Argon2id) and shares no code with either reader. The layouts are in [../format.md](../format.md).
The word lists are the frozen ones in `wordlists/`.

All byte strings are lowercase hex unless the field says otherwise.

## Fields

| Field | Content |
|---|---|
| `seedRule` | how `plaintext: {seed, length}` expands into bytes |
| `argon2idRFC9106` | RFC 9106 section 5.3: inputs and `tag` |
| `hkdfRFC5869` | RFC 5869 test case 1 |
| `wordLists.<id>` | `count`, `sha256` of the list file, `temporary` (always false) |
| `codes[]` | `name`, `credential`, `wordlist`+`indices` or `passphrase` (text, NFC), `kdfInput`, `salt`, `stretched` (Argon2id), `wrappingKey` |
| `typed[]` | `code` (a name in `codes`), `typed` (text): reads as that code's `indices` |
| `typedErrors[]` | `list`, `typed`, `error`: `wordCount`, `unknownWord` or `badCharacter` |
| `passphrases[]` | `typed`, `code`: normalises to that code's `kdfInput` |
| `passphraseInputs[]` | `typed`, `kdfInput`: text the app would refuse to create, which a reader still only normalises |
| `objectKeys[]` | `epochKey`, `salt`, `objectKey` |
| `vaultID`, `epoch`, `epochKey` | what `keyFile` and `objects` belong to |
| `keyFile` | `code`, `bytes` |
| `objects[]` | plaintext sizes 0, 1, 1048576, 1048577: `name`, `type`, `vaultID`, `objectID`, `epoch`, `revision`, `salt`, `plaintext`, `plaintextSHA256`, `length`, `sha256` of the object file; `bytes` for the two small ones |
| `backup` | `code`, `vaultID`, `epochKey`, `manifest` (the JSON text), `snapshot`, `archive`, `objects[]`, `files[]` (`title`, `filename`, `deleted`, `size`, `sha256` of each document) |
| `negative[]` | see below | | `negativeSnapshots[]` | whole snapshot files whose manifest disagrees with the key file: `name`, `bytes`, `expect` (`wrongVault`, `wrongEpoch`, `wrongGeneration`); open with `backup.code` |

A 1 MiB object is not stored: build it with your encryptor from `plaintext`, `salt`, the IDs and `epochKey`, then compare `sha256`.
Key-file header bytes are not canonical JSON; a writer is not expected to reproduce them, only to read them.

## Negative cases

`base` is `keyFile` or the `name` of an object; apply `ops` in order to its bytes. A case with `bytes` and no `base` is a whole key file.

| Op | Effect |
|---|---|
| `{"flip": n, "mask": m}` | XOR byte `n` with `m` |
| `{"set": n, "hex": h}` | overwrite from byte `n` |
| `{"truncate": n}` | keep the first `n` bytes |
| `{"append": h}` | add bytes at the end |
| `{"swap": [a, n, b, m]}` | exchange the ranges `a..a+n` and `b..b+m` (a before b) |
| `{"rehash": true}` | recompute the key file's trailing SHA-256 |

Open a key file with the code `keyFile.code`, or `code` when the case has one. Open an object expecting `vaultID` and `epoch`,
or `expectVaultID` / `expectEpoch` when the case has them.

## Error kinds and the order of checks

`format.md` points here for these; this order decides which kind a case reports.

Key file: magic (`notKufer`), version (`unsupportedVersion`), length against `headerLength` (`damaged`), SHA-256 (`damaged`),
header JSON (`malformed`), KDF parameters (`unsupportedKDF`), other header fields (`malformed`), GCM (`authentication`).

Object: magic (`notKufer`), version (`unsupportedVersion`), type and chunk size (`malformed`), vault ID (`wrongVault`),
epoch (`wrongEpoch`), file length (`length`), GCM (`authentication`).

Manifest, after its object opens: JSON and required fields (`malformed`), `vaultID` (`wrongVault`), `epoch` (`wrongEpoch`),
`generation` (`wrongGeneration`), each against the key file.

Document: `metaLength` above 1,048,576 or above the plaintext that follows it (`malformed`).
