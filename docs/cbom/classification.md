# CBOM classification and severity

Every asset the CBOM engine finds gets a **classical status**, a **quantum status** and, if it is
risky, a **severity**. One table in `scanner.py` (`_CBOM_ALGO_CLASS`) decides this for every
detector, so the same algorithm gets the same verdict wherever it was found. This page describes
that table. What each detector can recognise is in [language-support.md](language-support.md).

## Statuses

| Classical status | Meaning |
|---|---|
| `broken` | Practically attacked, or disallowed by NIST SP 800-131A Rev.2 / the relevant RFC. Do not use. |
| `deprecated` | Not broken in practice, but below current guidance. Plan a replacement. |
| `acceptable` | Fine against classical attackers today. |
| `unknown` | The family is not recognised. |

| Quantum status | Meaning |
|---|---|
| `vulnerable` | Broken by Shor's algorithm on a cryptographically relevant quantum computer: RSA, DSA, DH, elliptic curves. NIST IR 8547 deprecates these from 2030 and disallows them from 2035. |
| `weakened` | Grover's algorithm roughly halves the strength. Fine today, but CNSA 2.0 asks for 256-bit symmetric keys and SHA-384+. |
| `resistant` | Post-quantum algorithms, and symmetric primitives with enough margin. |
| `not-applicable` | Already classically broken or deprecated, so the quantum question is moot. |
| `unknown` | It depends on something the scanner cannot see, such as the key size or the negotiated TLS key exchange. |

## Classification table

Rows are checked top to bottom for each family, and the first matching condition wins. A
condition is `<N` or `>=N` (numeric parameter), `=X` (exact parameter), `?` (no parameter known)
or `*` (anything).

### Public-key algorithms

| Family | Condition | Classical | Quantum |
|---|---|---|---|
| RSA | `<2048` | broken | vulnerable |
| RSA | otherwise, including size unknown | acceptable | vulnerable |
| DSA | `<2048` | broken | vulnerable |
| DSA | otherwise | **deprecated**: FIPS 186-5 no longer approves DSA for new signatures | vulnerable |
| DH | `<2048` | broken | vulnerable |
| DH | otherwise | acceptable | vulnerable |
| ECDSA, ECDH | `=P-192` | broken | vulnerable |
| ECDSA, ECDH | otherwise (P-224 and up, secp256k1, brainpool…) | acceptable | vulnerable |
| EdDSA, X25519, X448, ElGamal | any | acceptable | vulnerable |
| ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS, FN-DSA | any | acceptable | resistant |
| Hybrid-KEM (`X25519MLKEM768`, `SecP256r1MLKEM768`…) | any | acceptable | resistant |

### Symmetric ciphers

| Family | Condition | Classical | Quantum |
|---|---|---|---|
| AES, Twofish | `>=256` | acceptable | resistant |
| AES, Twofish | size unknown | acceptable | unknown |
| AES, Twofish | 128 or 192 | acceptable | weakened |
| ChaCha20, ChaCha20-Poly1305, Salsa20, XSalsa20-Poly1305 | any (256-bit keys) | acceptable | resistant |
| Blowfish, CAST5 | any (64-bit blocks, Sweet32) | deprecated | not-applicable |
| DES, 3DES, RC2, RC4 | any | broken | not-applicable |

**ECB mode overrides the table.** Any cipher in ECB mode is classically `broken`, whatever its key
size, because ECB leaks the structure of the plaintext. So `AES-256-ECB` is broken. Its quantum
status still comes from the table (resistant), but severity follows the classical status (HIGH).

### Hashes, MACs and key derivation

| Family | Condition | Classical | Quantum |
|---|---|---|---|
| SHA-2, SHA-3, BLAKE2 | `>=384` | acceptable | resistant |
| SHA-2, SHA-3, BLAKE2 | size unknown | acceptable | unknown |
| SHA-2, SHA-3, BLAKE2 | below 384 (SHA-224, SHA-256, SHA3-256, BLAKE2s) | acceptable | weakened |
| MD2, MD4, MD5, SHA-1 | any | broken | not-applicable |
| RIPEMD-160 | any (80-bit collision bound) | deprecated | not-applicable |
| HMAC | `=MD5` or `=SHA-1` | deprecated | not-applicable |
| HMAC | digest unknown | acceptable | unknown |
| HMAC | any other digest | acceptable | resistant |
| PBKDF2, HKDF | `=MD5` | deprecated | not-applicable |
| PBKDF2, HKDF | any other digest, or unknown | acceptable | resistant |
| scrypt, Argon2, bcrypt | any | acceptable | resistant |
| CSPRNG (an OS-backed random source) | any | acceptable | resistant |

A plain SHA-1 *hash* is broken, while HMAC-SHA-1 is only deprecated and PBKDF2-SHA-1 is
acceptable. HMAC and PBKDF2 do not depend on the collision resistance that SHA-1 has lost.

### Protocols and tokens

| Family | Condition | Classical | Quantum |
|---|---|---|---|
| TLS | `=1.0`, `=1.1` | broken (RFC 8996) | not-applicable |
| TLS | `=1.2`, `=1.3` | acceptable | unknown |
| DTLS | `=1.0` | broken | not-applicable |
| DTLS | `=1.2`, `=1.3` | acceptable | unknown |
| SSL | any (RFC 6176, RFC 7568) | broken | not-applicable |
| JWT-none (a token verifier that accepts `alg: none`) | any | broken (RFC 8725 §3.1) | not-applicable |

The quantum status of TLS 1.2/1.3 depends on the key exchange negotiated, which a version setting
does not show, so it is `unknown`. The scanner can settle it for an `openssl.cnf` that pins
`Groups` (`resistant` if any group is ML-KEM or a hybrid KEM, `vulnerable` otherwise), but the
pinned CBOMkit-theia (v1.1.2) does not report `Groups` yet, so today this applies only once theia
is upgraded.

### Certificates

A certificate takes its **quantum** status from its public key. Its **classical** status is the
worse of its public key's and its signature digest's, so:

| Certificate | Classical | Quantum | Severity |
|---|---|---|---|
| RSA-2048, signed with SHA-256 | acceptable | vulnerable | LOW |
| RSA-2048, signed with SHA-1 | broken (from SHA-1) | vulnerable | HIGH |
| RSA-1024, signed with SHA-256 | broken (from the key) | vulnerable | HIGH |
| ECDSA P-384 | acceptable | vulnerable | LOW |

## Severity

The default policy (`ZAGWARE_CBOM_POLICY=default`, the only one so far) maps statuses to
severities, checking the rows in order:

| Condition | Severity |
|---|---|
| classical `broken` | HIGH |
| classical `deprecated` | MEDIUM |
| quantum `vulnerable` | LOW |
| quantum `weakened`, or either status `unknown` | INFO |
| everything else (acceptable and resistant) | none: inventory only |

Inventory-only assets are counted in the comment's summary table and listed in the CycloneDX
documents, but are never findings. `ZAGWARE_MIN_SEVERITY` hides findings below a level, as it does
for IaC. `ZAGWARE_CBOM_FAIL_ON=broken` fails the run on net-new HIGH findings, and
`=vulnerable` also on net-new quantum-vulnerable ones.

The spec plans two more policies: `pqc-strict` (quantum-vulnerable → MEDIUM, weakened → LOW) and
`cnsa2` (quantum-vulnerable → HIGH, AES-128/SHA-256 → MEDIUM).

## Asset names

The name shown in the comment and the CycloneDX `name` are built from the family, parameter and
mode:

| Family | Parameter | Mode | Name |
|---|---|---|---|
| RSA | `1024` | | `RSA-1024` |
| RSA | (unknown) | | `RSA` |
| AES | `128` | `ecb` | `AES-128-ECB` |
| AES | (unknown) | `gcm` | `AES-GCM` |
| SHA-2 | `256` | | `SHA-256` |
| SHA-3 | `384` | | `SHA3-384` |
| HMAC | `SHA-256` | | `HMAC-SHA-256` |
| PBKDF2 | `SHA-1` | | `PBKDF2-SHA-1` |
| ECDSA | `P-384` | | `ECDSA-P-384` |
| EdDSA | `Ed25519` | | `Ed25519` |
| Hybrid-KEM | `X25519MLKEM768` | | `X25519MLKEM768` |
| ML-KEM | `768` | | `ML-KEM-768` |
| TLS | `1.0` | | `TLS 1.0` |
| DH | `768` | | `DH-768` |

Certificates also carry their subject in the comment, e.g. `RSA-1024 (partner.example.com)`.

## Parameter conventions

Detectors must emit parameters in exactly these forms, or the table cannot match them:

| Family | Parameter |
|---|---|
| RSA, DSA, DH | Modulus or prime size in bits: `2048` |
| ECDSA, ECDH | Curve name: `P-256`, `P-384`, `P-521`, `P-192`, `secp256k1`… (`prime256v1` and `secp256r1` are written `P-256`) |
| EdDSA | `Ed25519` or `Ed448` |
| AES, Twofish, RC2, RC4, DES | Key size in bits: `128`, `256` |
| SHA-2, SHA-3, BLAKE2 | Digest size in bits: `256`, `512` |
| HMAC, PBKDF2, HKDF | The digest's display name: `SHA-1`, `SHA-256`, `MD5` |
| ML-KEM, ML-DSA, FN-DSA | Parameter set: `768`, `65`, `512` |
| Hybrid-KEM | The TLS group name: `X25519MLKEM768` |
| TLS, DTLS | Version: `1.0`, `1.2`, `1.3` |
| SSL | `2` or `3` |
| others | empty |

Modes are lowercase: `ecb`, `cbc`, `ctr`, `gcm`, `ccm`, `ofb`, `cfb`, `kw`, `siv`… A mode outside
the CycloneDX enumeration is written as `other` in the CycloneDX document and kept as-is in
`cbom-new.json`.

## Family vocabulary

Detectors may only report these families (`zagware_cbom.common.FAMILIES`). Each rules loader
rejects a rule naming any other family.

RSA, DSA, DH, ECDSA, ECDH, EdDSA, X25519, X448, ElGamal, ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS, FN-DSA,
Hybrid-KEM, AES, ChaCha20-Poly1305, ChaCha20, XSalsa20-Poly1305, Salsa20, DES, 3DES, RC2, RC4,
Blowfish, CAST5, Twofish, MD2, MD4, MD5, SHA-1, SHA-2, SHA-3, BLAKE2, RIPEMD-160, HMAC, PBKDF2,
HKDF, scrypt, Argon2, bcrypt, TLS, DTLS, SSL, CSPRNG, JWT-none.

Algorithms outside this list (Camellia, ARIA, SEED, SM4, IDEA, Rabbit…) are not reported by the
Zagware detectors. A family theia reports that the table does not know is classified `unknown` and
shown as INFO.
