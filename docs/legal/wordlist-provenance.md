# Word lists and passphrase blocklist: provenance and licences

All sources were retrieved on 2026-12-21 (Europe/Warsaw). This is a record of what the source pages and files say. It is not a legal review.

| File | Where | SHA-256 |
|---|---|---|
| `B108-EN-1.txt` | `docs/format-vectors/wordlists/`, `app/Packages/VaultKit/Sources/VaultFormat/Wordlists/` | `18586c092f641ecd1a471dd6ab35618ab69f0aa7483486424f7caf0996d06259` |
| `B108-PL-1.txt` | same two folders | `a24798c431d1f85c2308a46a31d3909966e9157ada43e6ec9ed42e4d166c1d2a` |
| `common-passphrases.txt` | app folder only | `8c65b4056f26316adac48d6bb61431189691b08bffa06c6108620540050787d7` |

Check: `python3 tools/wordlists/check_lists.py && python3 tools/wordlists/check_lists.py --self-test`.

The word lists are frozen. A list is never edited in place: a change is a new list ID.

## Attribution the app and the recovery tool must show

Both programs that carry the lists must show the text below (an acknowledgements screen, and the recovery tool's page).

> **English word list.** Adapted from the long passphrase wordlist of the Electronic Frontier Foundation
> (https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases), licensed under Creative Commons Attribution 4.0
> International (https://creativecommons.org/licenses/by/4.0/). Changes: the dice numbers and the four hyphenated entries
> (drop-down, felt-tip, t-shirt, yo-yo) were removed.
>
> **Polish word list.** Selected from the inflection data of the Grammatical Dictionary of Polish (SGJP), using word
> frequencies from the N-grams of the National Corpus of Polish (NKJP, IPI PAN, http://zil.ipipan.waw.pl/NKJPNGrams, CC BY).
> The words were filtered and reviewed for this app.

and, after it, the complete SGJP notice and disclaimer (section "SGJP" below), which its licence requires to accompany redistributions.

## English: EFF large wordlist

- File: <https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt>, SHA-256 `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e`, 7,776 lines.
- Announcement: <https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases>. No licence statement specific to the list was found
  there or in the file; the page footer links "Copyright (CC BY)".
- Licence: EFF's site-wide copyright policy, <https://www.eff.org/copyright>, retrieved 2026-12-21, exact wording:

  > Any and all original material on the EFF website may be freely distributed at will under the Creative Commons Attribution 4.0
  > International License (CC-BY) , unless otherwise noted. All material that is not original to EFF may require permission from the
  > copyright holder to redistribute.

  and: "If you redistribute something you got from the EFF site, it is appreciated if you make it known where the file originated".
- Our reading: the list is EFF's original material with no other note, so CC BY 4.0 applies. That is an inference from the policy; EFF was not asked.
- Derivation: second column of the file, the four hyphenated entries dropped, original order, 7,772 words.

## Polish: SGJP forms and NKJP frequencies

### Sources chosen

1. **SGJP inflection data** (which strings are Polish base forms, their word class, whether a noun is a common noun, qualifiers
   such as vulgar or archaic). File <http://download.sgjp.pl/morfeusz/20261213/sgjp-20261213.tab.gz>, dictionary ID
   `pl.sgjp.sgjp-2026.12.14`, SHA-256 `756a395fe4ad771ad76eb2de8066010af304da15e3c85aa67003090c80af15f9`. Licence: two-clause BSD,
   stated in the file header and at <http://morfeusz.sgjp.pl/doc/license/> ("Program i zawarte w nim dane fleksyjne zostają
   niniejszym nieodpłatnie udostępnione na tzw. dwuklauzulowej licencji BSD").
2. **NKJP 1-grams** (how often each form occurs in the 300 million token balanced subcorpus). Page
   <http://zil.ipipan.waw.pl/NKJPNGrams>, file `1grams.gz`, SHA-256 `73af49094621b2f86b594beba783c14aee8c8212f1aff3d61f281ab5d99e3dc9`.
   Licence, exact wording: "NKJP ngrams are made available on CC-BY licence." The page names no version.

### Looked at and not used

- SJP.PL (<https://sjp.pl/sl/odmiany/>): offered under "GPL 2 , LGPL 2.1 , CC BY 4.0 , Apache 2.0" at the user's choice. Usable, but SGJP alone
  gives the word class and qualifiers.
- OpenSubtitles frequency lists (hermitdave/FrequencyWords): its README says "MIT License for code. CC-by-sa-4.0 for content."
  Share-alike, so not used.
- wordfreq and the Leipzig Corpora Collection: not evaluated (not fetched; the Leipzig site did not answer).
- Community Polish diceware lists: too small and without a licence (research D13).

### How the list was made

`tools/wordlists/build_pl.py SGJP.tab.gz 1grams.gz OUT` with `tools/wordlists/pl-exclusions.txt` reproduces the file byte for byte
from the two inputs above.

- Candidates: common nouns (nominative singular, or plural-only nouns), adjectives (masculine, positive), infinitives and adverbs;
  4 to 9 letters; a-z and ąćęłńóśźż without q, v, x; base form seen at least 3 times and the word's forms at least 160 times in
  NKJP; vulgar, offensive and contemptuous words and those marked only as archaic, rare, dialect or literary dropped.
- Dropped: a word whose folded or same-sounding spelling (ó/u, rz/ż, ch/h) is a different frequent word (150 or more occurrences).
- Selection: no two words equal after folding, no word a prefix of another, words with few look-alikes first.
- Reading: every word that entered the list was read by the agent that built it (no second reader, no Polish-speaking person yet).
  After the first build the whole list was read again from start to end. Of 20,116 candidates, 8,887 are struck: names, place and nationality adjectives, brands, vulgar, sexual, ethnic, religious, drug, disease,
  death, violence, war and crime words, and words judged obscure or hard to spell. The judgement is strict and not uniform.
- Order: alphabetical by folded form.

### What the list does not achieve

- 364 pairs of words are one edit apart (Damerau-Levenshtein distance 1 after folding). Removing them all while keeping the frequency
  floor and the prefix rule was not possible.
- No unique four-letter prefix per word.
- "A Polish adult knows it" rests on corpus frequency and one reading, not on a test with people.

### SGJP notice (must accompany redistribution)

```text
Copyright © 2007–2026 Marcin Woliński, Zbigniew Bronk, Włodzimierz Gruszczyński, Witold Kieraś, Zygmunt Saloni, Danuta Skowrońska, Robert Wołosz

All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

Redistributions of source code must retain the above copyright notice,
this list of conditions and the following disclaimer.
Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY COPYRIGHT HOLDERS “AS IS” AND ANY EXPRESS
OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL COPYRIGHT HOLDERS OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF
THE POSSIBILITY OF SUCH DAMAGE.
```

## Passphrase blocklist

`common-passphrases.txt` is hand-made for this project: 409 entries written from memory (well-known passphrase examples, pangrams,
keyboard walks and repeated patterns, English and Polish proverbs, prayers, anthem, poem, song and film openings). No list or database
was copied; quotations are short and were not checked against their originals. It does not contain breached-password data.

**Normalisation** (the matcher must apply exactly this to the passphrase): lowercase with the table of `docs/format.md` section 1
(A-Z and the Polish letters), fold the Polish letters to a c e l n o s z z, then delete every character outside a-z and 0-9
(spaces and punctuation included). Entries are stored in that form, sorted and unique.
