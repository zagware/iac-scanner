# CBOM fixture: Rust source (Phase 4 `zagware:rust` detector input)

`tests/test_cbom_rust_detector.py::test_fixture_rust_app_full_set` pins these detections. The files
are never compiled.

`src/legacy.rs`

| Line | Rule | Finding |
|---|---|---|
| 10 | ZCB-RS-0013 | HMAC `SHA-1` (`type HmacSha1 = Hmac<Sha1>`; the SHA-1 type argument is not reported again) |
| 16 | ZCB-RS-0012 | MD5 (`Md5::new()` with `use md5::{Digest, Md5}`) |
| 18 | ZCB-RS-0024 | CSPRNG (`rand::thread_rng()`) |
| 19 | ZCB-RS-0017 | RSA `1024` (`RsaPrivateKey::new(&mut rng, KEY_BITS)` through the `const`) |
| 20 | ZCB-RS-0016 | AES `128`, mode `ecb` (`ecb::Encryptor::<Aes128>`) |
| 21 | ZCB-RS-0001 | SHA-1 (`ring::digest::SHA1_FOR_LEGACY_USE_ONLY`) |
| 23 | ZCB-RS-0026 | 3DES, mode `cbc` (`Cipher::des_ede3_cbc()`) |
| 25 | ZCB-RS-0029 | TLS `1.0` (`SslVersion::TLS1` in `set_min_proto_version`) |

Not reported: the commented-out `Md5::new()`, `SslMethod::tls()` (pins nothing), the
`SslVersion::TLS1_3` comparison on line 26, the raw string on line 27, and `HmacSha1::new_from_slice`
(a local alias, already reported where it is defined).

`src/modern.rs`

| Line | Rule | Finding |
|---|---|---|
| 15 | ZCB-RS-0023 | ML-KEM `768` (quantum-resistant positive) |
| 15 | ZCB-RS-0024 | CSPRNG (`OsRng`) |
| 16 | ZCB-RS-0015 | AES `256`, mode `gcm` (`Aes256Gcm`) |
| 17 | ZCB-RS-0019 | EdDSA `Ed25519` (`ed25519_dalek::SigningKey`) |
| 17 | ZCB-RS-0024 | CSPRNG (`OsRng`) |
| 18 | ZCB-RS-0009 | TLS `1.3` (`rustls::version::TLS13`) |
| 19 | ZCB-RS-0032 | ECDSA `P-256` (`jsonwebtoken::Algorithm::ES256`) |
| 20 | ZCB-RS-0012 | SHA-384 |

Not reported: the project's own `struct Sha1` (line 21 constructs it), the lifetimes `'a`, and the
`"Md5::new()"` string inside `format!`.

`src/main.rs` mentions no crypto crate and is pre-filtered (never tokenized).
