# c-app: C/C++/Objective-C CBOM detector fixture

Input for `tests/test_cbom_c_detector.py` (Phase 4 detector, `zagware:c`). No real key material.

Expected detections (file, line, rule, family/parameter/mode):

| File | Line | Rule | Detection |
|---|---|---|---|
| `src/box.c` | 5 | ZCB-CC-0036 | CSPRNG (`randombytes_buf`) |
| `src/box.c` | 6 | ZCB-CC-0027 | XSalsa20-Poly1305 256 (`crypto_secretbox_easy`) |
| `src/box.c` | 10 | ZCB-CC-0029 | EdDSA Ed25519 (`crypto_sign_keypair`) |
| `src/box.c` | 11 | ZCB-CC-0031 | Argon2 (`crypto_pwhash_str`) |
| `src/hash.m` | 7 | ZCB-CC-0060 | MD5 (`CC_MD5`) |
| `src/hash.m` | 8 | ZCB-CC-0061 | AES ecb (`CCCrypt` with `kCCOptionECBMode`) |
| `src/legacy.c` | 7 | ZCB-CC-0001 | MD5 (`EVP_md5()`, OpenSSL reached through `include/app/crypto_util.h`) |
| `src/legacy.c` | 12 | ZCB-CC-0002 | 3DES cbc (`EVP_des_ede3_cbc()`) |
| `src/legacy.c` | 13 | ZCB-CC-0008 | RSA 1024 (`RSA_generate_key_ex` with `#define LEGACY_BITS 1024`) |
| `src/legacy.c` | 14 | ZCB-CC-0024 | TLS 1.0 (`SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION)`) |
| `src/modern.cpp` | 11 | ZCB-CC-0002 | AES 256 gcm (`EVP_aes_256_gcm()`) |
| `src/modern.cpp` | 12 | ZCB-CC-0011 | ML-KEM 768 (`EVP_PKEY_CTX_new_from_name(…, "ML-KEM-768", …)`) |
| `src/modern.cpp` | 13 | ZCB-CC-0025 | Hybrid-KEM X25519MLKEM768 and X25519 (`SSL_CTX_set1_groups_list`) |
| `src/modern.cpp` | 14 | ZCB-CC-0024 | TLS 1.3 (`TLS1_3_VERSION`) |
| `src/modern.cpp` | 15 | ZCB-CC-0017 | PBKDF2 SHA-256 (`PKCS5_PBKDF2_HMAC(…, EVP_sha256(), …)`; the digest is the parameter, not a separate asset) |
| `src/tls_mbed.c` | 6 | ZCB-CC-0037 | MD5 (`mbedtls_md5_starts`) |
| `src/tls_mbed.c` | 7 | ZCB-CC-0049 | RSA 1024 (`mbedtls_rsa_gen_key`) |
| `src/tls_mbed.c` | 8 | ZCB-CC-0053 | TLS 1.2 (`mbedtls_ssl_conf_min_tls_version`) |
| `src/win.c` | 6 | ZCB-CC-0056 | HMAC SHA-1 (`BCryptOpenAlgorithmProvider` with `BCRYPT_ALG_HANDLE_HMAC_FLAG`) |
| `src/win.c` | 7 | ZCB-CC-0058 | RC4 (`CryptDeriveKey(…, CALG_RC4, …)`, `wincrypt.h` via `windows.h`) |

Not detected on purpose: the declarations in `crypto_util.h`, the comment in `legacy.c` (a `//`
comment continued onto the next line by a backslash), `app_md5()` (a project function), the raw
string and `u8` string in `modern.cpp`, the Objective-C message `[self MD5:data]` in `hash.m`,
`src/no_include.c` (`EVP_md5` and `MD5` without any crypto header) and `docs/notes.txt` (not a C
file).
