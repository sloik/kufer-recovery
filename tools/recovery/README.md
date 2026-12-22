# Kufer recovery tool

[Polski niżej](#polski)

`dist/kufer-recovery.html` is one file that reads a Kufer backup on a desktop computer: open it in a browser, from disk, with no
network. It was written from [docs/format.md](../../docs/format.md) alone and shares no code with the app.

## Check the file

Compare the SHA-256 with the one published with the release, from a place you trust:

    shasum -a 256 kufer-recovery.html        (macOS, Linux)
    certutil -hashfile kufer-recovery.html SHA256        (Windows)

A checksum taken from the same place as a tampered file proves nothing.

## Use it

1. Keep this file with your backup, apart from your recovery card.
2. Open it in a current browser. Choose a `.kufer` file, or the whole backup folder. In iCloud Drive, download the folder first.
3. Type the six words or the passphrase. Check the card label shown against your card.
4. Save one document, or all as a ZIP. `kufer-contents.csv` in the ZIP holds titles, categories, tags and notes.

**Saved files are not encrypted.** Use a computer you trust, and delete the copies when you no longer need them.
The page cannot wipe what the browser or the system kept in memory or swap; close the browser afterwards.

## Limits

- Tried in headless Chrome and headless Firefox 162 on macOS, opened from `file://`. Not tried: Safari, Edge, Windows, Linux,
  phones, a real folder drag and drop, and the folder button in Firefox.
- Measured: one 500 MiB document saved as ZIP in about 10 seconds in Chrome (Apple M1 Max). Larger sizes were not tried; each
  document is held by the browser while it is saved, so very large ones may fail for lack of memory.
- A ZIP is limited to 4 GB (no ZIP64). Save larger collections document by document.
- Recognised text of documents is not exported.

## Build and test

    node tools/recovery/build.mjs                    writes dist/ and prints its SHA-256
    node tools/recovery/test/make-vectors.mjs        rewrites docs/format-vectors/v1.json
    node --test tools/recovery/test/

No packages are installed. Third-party code: [VENDORED.md](VENDORED.md). The build refuses anything but the two
frozen word lists, and copies their required attribution from `docs/legal/wordlist-provenance.md` onto the page.

## Polski

`dist/kufer-recovery.html` to jeden plik, który odczytuje kopię zapasową Kufra na komputerze: otwórz go w przeglądarce, z dysku,
bez sieci. Powstał wyłącznie na podstawie opisu formatu i nie ma wspólnego kodu z aplikacją.

**Sprawdzenie pliku.** Porównaj sumę SHA-256 z opublikowaną przy wydaniu, wziętą z miejsca, któremu ufasz
(`shasum -a 256 kufer-recovery.html`, w Windows `certutil -hashfile kufer-recovery.html SHA256`).

**Użycie.**

1. Trzymaj ten plik razem z kopią, osobno od karty odzyskiwania.
2. Otwórz go w aktualnej przeglądarce. Wybierz plik `.kufer` albo cały folder kopii. Folder z iCloud Drive najpierw pobierz.
3. Wpisz sześć słów albo hasło. Porównaj oznaczenie karty na ekranie ze swoją kartą.
4. Zapisz pojedynczy dokument albo wszystkie jako ZIP. Plik `kufer-contents.csv` zawiera tytuły, kategorie, tagi i notatki.

**Zapisane pliki nie są zaszyfrowane.** Użyj zaufanego komputera i usuń kopie, gdy nie są już potrzebne. Po pracy zamknij
przeglądarkę.

**Ograniczenia.** Sprawdzone w Chrome i Firefox 162 bez okna na macOS; nie sprawdzone w Safari, Edge, Windows, Linux ani na
telefonach. Jeden dokument 500 MiB zapisuje się w Chrome w około 10 sekund; większych nie sprawdzano. ZIP ma limit 4 GB.
Rozpoznany tekst dokumentów nie jest eksportowany.
