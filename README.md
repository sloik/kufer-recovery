# Kufer recovery

Opens a Kufer backup on a computer, without the app and without the internet. You need your backup and your code; nobody can
open a backup without the code.

- **The tool:** one HTML file, [`tools/recovery/dist/kufer-recovery.html`](tools/recovery/dist/kufer-recovery.html).
  [How to use and check it, in English and Polish](tools/recovery/README.md).
- **The file format:** [`docs/format.md`](docs/format.md), with [test vectors](docs/format-vectors/README.md), so that anyone can write another reader.

    node tools/recovery/build.mjs            builds the file again, byte for byte
    node --test tools/recovery/test/         runs the tests

## Licence

[MIT](LICENSE) for the tool and the format description. Not covered by it: the bundled [noble](tools/recovery/VENDORED.md) libraries (MIT, Paul Miller) and
the word lists in `docs/format-vectors/wordlists/`, which keep [their own licences and notices](docs/legal/wordlist-provenance.md).
