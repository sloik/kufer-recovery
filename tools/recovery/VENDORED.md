# Vendored code

Taken unchanged from the npm release tarballs. The registry's `sha512` integrity value of each tarball was compared with the
downloaded file on 2026-12-21. Licences: MIT, kept beside the files and copied into the built page.

| Package | Tarball | sha512 integrity |
|---|---|---|
| @noble/hashes 2.5.1 | https://registry.npmjs.org/@noble/hashes/-/hashes-2.5.1.tgz | sha512-mhnBGOEFngMqupzVZ3fN0kiDrb5SMM9mXnG3FE4FlUSR+wRlaUr1P5GGvTc7aaiZfW5ZtDwPMILuy7IyNpIE4g== |
| @noble/ciphers 2.5.0 | https://registry.npmjs.org/@noble/ciphers/-/ciphers-2.5.0.tgz | sha512-8GB6VZwFrAex77/Mu3UBHhoTKxod8lc0yXxoGyhhyp9uXDLBVE4LoIQCJyOcQInmU7s7GcT0jqa3Vm7aTu7Xww== |

Only what Argon2id, HKDF, SHA-256 and AES-GCM need. No bundler and no WebCrypto: `build.mjs` wraps each file in its own scope.

| File | SHA-256 |
|---|---|
| `vendor/noble-hashes/utils.js` | `5b3845842f4fb7c85cf33eb1071ed1d8db73a7405a72e17223c1d74b6e78f212` |
| `vendor/noble-hashes/_u64.js` | `7d77cd3ac53dff972d8b1287c179a704c073f1699c9b9ecb701bec6d37d29c04` |
| `vendor/noble-hashes/_md.js` | `42e514786ef8c7f68c07c9c421a3163541106fd1bec17b97ca3237335cce1807` |
| `vendor/noble-hashes/_blake.js` | `c96a6beb67b88468af0382109bad1bd81e1262a59d2bbbec389043c388d29f46` |
| `vendor/noble-hashes/blake2.js` | `82f0c96f5340aa68ee1c8406c751dea6224077e4016ebe30143d28751649b0de` |
| `vendor/noble-hashes/argon2.js` | `571efbae4b89c5c5ce644fd5baa68e46e216bd072075febde2e5143fadbe0206` |
| `vendor/noble-hashes/hmac.js` | `45426a78e9df007643354b42d3b5be317751816e08123c096f90d91f703013b4` |
| `vendor/noble-hashes/hkdf.js` | `de2273ee2b59094eaf00e25b6c24dcb31de1c52b9e1ccf089ef454f1953c397a` |
| `vendor/noble-hashes/sha2.js` | `795faf0867cf58ba80587d2b0e717228c75522b45fed04859745e0e5dec69ee6` |
| `vendor/noble-hashes/LICENSE` | `4f221aee6e072336700c408c68ab3b96a3fc09f6aebe6f48f1bd99e5ef13faec` |
| `vendor/noble-ciphers/utils.js` | `2241b5d1811b3ce09ccac0f392cfb71e4962584f035b164e2f1ca5b5d4619fa7` |
| `vendor/noble-ciphers/_polyval.js` | `84a1d6aacd7a2c1b0b40b002af197579c9e879a94be38aaa705c12bc003b1380` |
| `vendor/noble-ciphers/aes.js` | `530a94a357bc40146641ef7e0dc2298ad65a1cd3895d00e2e13a6cd2ed0489c6` |
| `vendor/noble-ciphers/LICENSE` | `f36671a5487c9c5050efacb58011c37c24c55a889803cb036cf9d9a6347c1e2d` |
