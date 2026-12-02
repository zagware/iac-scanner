# CBOM language and file support

What each CBOM detector reads, how it connects a call to a crypto API, which values it can
extract, what it assumes, and what it misses. Every rule is listed in [rules.md](rules.md), and
what happens to a detection afterwards is in [classification.md](classification.md).

## Summary

| Source | Files | Detector | How code is read | API names resolved through | Rules |
|---|---|---|---|---|---|
| Certificates | `.pem` `.crt` `.cer` `.der` `.p7b`… and PEM blocks in any file | `theia:certificates` | X.509 parsing (CBOMkit-theia) | n/a | 1 |
| OpenSSL config | `openssl.cnf` | `theia:opensslconf` | Config parsing (CBOMkit-theia) | n/a | 3 |
| Python | `*.py` | `zagware:python` | Full syntax tree (stdlib `ast`) | Imports and aliases, per scope | 73 |
| Go | `*.go` | `zagware:go` | Full syntax tree (`go/parser`) | Imports, including renamed imports | 74 |
| Key files | any file | `zagware:keys` | PEM and OpenSSH formats (`encoding/pem`, `crypto/x509`) | n/a | 8 |
| Java, Kotlin | `*.java` `*.kt` `*.kts` | `zagware:jvm` | Tokens (`zagware_cbom.clike`) | Imports (explicit, wildcard, Kotlin `as`) or fully-qualified names | 22 |
| JDK policy | `java.security`, `*.security` | `zagware:jvm` | `java.util.Properties` syntax | n/a | 3 |
| JavaScript, TypeScript | `*.js` `*.mjs` `*.cjs` `*.jsx` `*.ts` `*.tsx` `*.mts` `*.cts` | `zagware:js` | Tokens (`zagware_cbom.clike`) | `require`, ES `import`, TS `import = require`, known globals | 38 |

## What every detector has in common

- **Literals only.** A key size, curve, digest, mode or version is read when it is written as a
  literal at the call (`1024`, `"P-256"`, `'aes-128-ecb'`). Go, Java/Kotlin and JS/TS also follow
  a name bound once in the same file to a literal (`const ALG = "AES/GCM/NoPadding"`).
  Python reads literal arguments only.
- **Unknown values degrade, never guess.** A non-literal size leaves the parameter empty and the
  asset is classified at family level (`RSA`, `AES-GCM`). A non-literal *algorithm name*, a string
  concatenation, or an interpolated string (`` `aes-${bits}-cbc` ``, Kotlin `"AES/$mode"`) is not
  reported at all, because the family itself is unknown.
- **Comments are not code**, and strings are only values. `// Cipher.getInstance("DES")` and a
  regex literal containing `createHash('md5')` report nothing.
- **Pre-filtering.** Every detector skips a file whose bytes mention none of its module or API
  names before parsing or tokenizing it. That is why scans of large trees stay fast.
- **Parse failures are per file.** A file that does not parse is skipped and counted, never fatal.
- **Tests count.** Crypto in test code, fixtures and examples is reported like any other code.
  Exclude those directories with `ZAGWARE_EXCLUDE_PATHS`, or suppress the findings.

Measured worst cases, with every file containing crypto calls so nothing is pre-filtered:

| Detector | Corpus | Time |
|---|---|---|
| `zagware:python` | Python 3.14 standard library, ~1M LOC | ~4.5 s (only crypto-mentioning files parsed); ~29 s if every file is parsed |
| `zagware:jvm` | 500 Java/Kotlin files, 85k LOC | 2.9 s (~3.4 s per 100k LOC) |
| `zagware:js` | 498 JS/TS files, 100k LOC | 5.5 s |

---

## Certificates and `openssl.cnf` (CBOMkit-theia)

**Certificates.** Every X.509 certificate theia finds becomes one `certificate` asset per
location, with its public-key algorithm and size (RSA bits) or curve, its signature algorithm,
subject, issuer and validity dates. The certificate is classified by its public key for quantum
status. For classical status it takes the **worse** of its key and its signature digest, so an
RSA-2048 certificate signed with SHA-1 is broken.

**`openssl.cnf`.** The scanner reads theia's file properties for:

| Setting | Becomes |
|---|---|
| `MinProtocol`, `MaxProtocol` | A `protocol` asset (`TLS 1.0`, `TLS 1.2`, `SSL 3`…) |
| `default_md` | A hash asset |
| `Groups` (or `Curves`) | **Not yet.** The pinned theia (v1.1.2) does not report it. See below |

The scanner is ready for `Groups`: when theia reports it, each group becomes an asset
(`ML-KEM-768`, a hybrid KEM such as `X25519MLKEM768`, `ECDH-P-256`, `X25519`, `DH-2048` for
`ffdhe2048`). The groups then decide the quantum status of a TLS 1.2/1.3 asset in the same file:
resistant if any group is ML-KEM or a hybrid KEM, vulnerable otherwise. Upstream theia added the
property after v1.1.2, so with the current pin a TLS 1.2/1.3 setting's quantum status is
`unknown`. Cipher-suite strings are not classified, because theia expands `DEFAULT` into dozens
of suites.

**Not covered:** keystores (JKS, PKCS#12), certificate chains as trust decisions, private keys
inside theia's output (the `zagware:keys` detector handles key files instead).

---

## Python (`zagware:python`)

**How it reads code.** Each `*.py` file is parsed with the standard library's `ast` (never
imported or executed). Imports are resolved per scope: `import hashlib as h`,
`from cryptography.hazmat.primitives import hashes`, `from Crypto.Cipher import AES as A`, and star
imports of known modules. A matched name is rewritten to its fully-qualified form before the rules
are applied, so aliases never hide a call. A function passed by reference (`hmac.new(k, m,
hashlib.sha1)`, `digestmod=hashlib.md5`) counts too. Arguments are read by position or keyword.
`*args` and `**kwargs` make the argument unreadable, so its value is left unknown.

**Coverage.**

| Library | Detected | Values read |
|---|---|---|
| `hashlib` | Named constructors, `new(name)`, `pbkdf2_hmac`, `scrypt`, `file_digest` | Digest name |
| `hmac` | `new`, `HMAC`, `digest` | `digestmod` (name, constructor or module) |
| `ssl` | `PROTOCOL_*` constants that pin a version, `TLSVersion.*` members | Version |
| `secrets` | Every random-value function (CSPRNG inventory) | — |
| pyca `cryptography` | RSA/DSA/DH key generation, EC keys and curves, ECDH, ECDSA, Ed25519/Ed448, X25519/X448, `Cipher(algorithm, mode)`, cipher algorithm classes, AEADs (`AESGCM`, `AESCCM`, `AESOCB3`, `AESSIV`, `AESGCMSIV`, `ChaCha20Poly1305`), hashes, HMAC, PBKDF2HMAC, HKDF, Scrypt, Argon2id, Fernet | `key_size`, curve objects, algorithm and mode objects, `bit_length` |
| PyCryptodome (`Crypto.*`, `Cryptodome.*`) | Block and stream ciphers and their `MODE_*`, hashes, HMAC, RSA/DSA/ECC keys, PBKDF2, scrypt, HKDF, bcrypt, `get_random_bytes` | Mode constant, key bits, curve name |
| PyNaCl | `SecretBox`, `Aead`, public-key `Box`/`SealedBox`, signing keys, `pwhash` (Argon2, scrypt), `nacl.hash`, `nacl.utils.random` | — |
| PyJWT, python-jose | `encode` (algorithm) and `decode` (each entry of `algorithms`, including `none`) | Algorithm strings |
| paramiko | RSA, DSS, ECDSA and Ed25519 key classes | `bits`, `curve` |
| pyOpenSSL | `PKey().generate_key`, `sign`/`verify` digests, `X509().sign`, `SSL.*_METHOD` and `*_VERSION` constants | Key type and bits, digest name |
| `bcrypt`, python-rsa | `hashpw`/`checkpw`/`kdf`; `rsa.newkeys` | `nbits` |

**Assumed defaults** (the library's documented behaviour when the argument is omitted):

| Call | Assumed |
|---|---|
| `jwt.encode(...)` (PyJWT, python-jose) without `algorithm` | HS256 |
| PyCryptodome `HMAC.new(key)` without `digestmod` | MD5 |
| PyCryptodome `PBKDF2` without `hmac_hash_module` | SHA-1 |
| paramiko `DSSKey.generate()` without `bits` | 1024 |
| `Fernet` | AES-128-CBC (reported as the cipher) |

**Reported as.** An EC key from `ec.generate_private_key` may serve ECDSA or ECDH. It is reported
as ECDSA, which classifies identically. PyNaCl's XChaCha20-Poly1305 is reported as
ChaCha20-Poly1305.

**Not covered.** PyCryptodome cipher key sizes (they come from the key bytes). `ECC.import_key`
(curve unknown). A custom `prf` passed to PyCryptodome's PBKDF2. Crypto reached through
`getattr`, `importlib`, or a variable holding a module.

---

## Go (`zagware:go`)

**How it reads code.** `zagware-cryptoscan-go`, a stdlib-only Go program built in the image, parses
each `*.go` file with `go/parser` (never type-checked or compiled). Imports are resolved by path,
so renamed imports (`import cr "crypto/rand"`) work. A name-based scope model follows a variable
bound once to a value (`key := make([]byte, 32)`, `var k [16]byte`) to recover key lengths, and
connects a block cipher to the mode built from it in the same function.

**Coverage.**

| Package | Detected | Values read |
|---|---|---|
| `crypto/md5`, `sha1`, `sha256`, `sha512`, `sha3` | Constructors and `Sum*` | Digest size from the function |
| `crypto/des`, `rc4`, `aes` | Cipher constructors | AES key size from a known key length |
| `crypto/cipher` | GCM, CBC, CTR, CFB, OFB over a block cipher created in the same function | Family and key size from that cipher |
| `crypto/rsa` | Key generation, PKCS#1 v1.5/PSS signatures, OAEP/PKCS#1 encryption | Modulus bits for `GenerateKey` |
| `crypto/ecdsa`, `crypto/elliptic` | Key generation, signatures, `elliptic.P*` curves | Curve |
| `crypto/ecdh` | `P256`, `P384`, `P521`, `X25519` | Curve |
| `crypto/ed25519`, `crypto/dsa` | Keys and signatures | DSA size from the `dsa.L*N*` constant |
| `crypto/hmac`, `crypto/pbkdf2`, `crypto/hkdf` | HMAC, PBKDF2, HKDF | The hash constructor argument |
| `crypto/mlkem`, `crypto/mldsa`, `crypto/hpke` | ML-KEM-768/1024, ML-DSA parameter sets, HPKE KEMs (pure and hybrid), AEADs and KDFs | Parameter set |
| `crypto/rand` | `Read`, `Int`, `Prime`, `Text`, `Reader` (CSPRNG inventory) | — |
| `crypto/tls` | `tls.Config{MinVersion, MaxVersion, CipherSuites, CurvePreferences}` | `tls.Version*` constants in those fields only, never in comparisons; RC4 and 3DES suites; classical and hybrid ML-KEM groups |
| `golang.org/x/crypto` | md4, ripemd160, blowfish, cast5, twofish, salsa20, chacha20, chacha20poly1305, curve25519, bcrypt, scrypt, argon2, pbkdf2, hkdf, blake2b/2s, sha3 (incl. legacy Keccak), nacl box/secretbox/sign, ed25519 | As for the stdlib equivalents |

**Not covered.** Crypto behind interfaces, function values or reflection. Values computed at run
time. `crypto/mldsa` is Go 1.27+ and the rules are ready for it, but the pinned toolchain
(Go 1.26) does not ship it.

**Known false positive.** Matching is name-based: a local variable that shadows an imported crypto
package name (`md5 := ...; md5.New()`) is still matched.

---

## Key files (`zagware:keys`)

The same Go program checks **every** file (not only `*.go`) for key material, and reports one
`related-crypto-material` asset per key: algorithm, size or curve, and whether it is a private or
public key. Key bytes, comments and fingerprints are never emitted.

| Format | Reported |
|---|---|
| PEM `PRIVATE KEY` (PKCS#8, unencrypted) | Algorithm from its AlgorithmIdentifier, size or curve |
| PEM `RSA PRIVATE KEY` (PKCS#1), `EC PRIVATE KEY` (SEC 1), `DSA PRIVATE KEY` | RSA modulus bits, EC curve, DSA prime bits |
| `openssh-key-v1` private keys | Algorithm from the unencrypted public-key header, so passphrase-protected keys are still identified |
| PEM `PUBLIC KEY` (PKIX), `RSA PUBLIC KEY` (PKCS#1) | Algorithm and size or curve |
| OpenSSH public key lines (`authorized_keys`, `*.pub`, `known_hosts`) | `ssh-rsa`, `ssh-dss`, `ssh-ed25519`, `ssh-ed448`, `ecdsa-sha2-nistp256/384/521`, and the `sk-` security-key variants |

Encrypted PEM keys (`ENCRYPTED PRIVATE KEY`, `Proc-Type: 4,ENCRYPTED`) are skipped: their DER is
ciphertext. `CERTIFICATE` blocks are left to theia. Committing a private key is also a secret,
which the Secrets engine (betterleaks) reports separately.

---

## Java and Kotlin (`zagware:jvm`)

**How it reads code.** Each file is tokenized by `zagware_cbom.clike`, which understands
comments (Kotlin block comments nest), string literals, Java text blocks, Kotlin raw strings and
Kotlin string templates. A class name only matches if the file imports it (explicitly, through a
wildcard such as `import javax.crypto.*`, or with a Kotlin `import … as` alias), or if it is
written fully qualified in place. So `Cipher.getInstance("DES")` in a file without the import is
not reported, and neither is an unrelated `Calendar.getInstance()`. Kotlin constructor calls
(no `new`) are recognised.

**JCA: `getInstance` names.**

| Class | Reported | Notes |
|---|---|---|
| `Cipher` | Family, key size and mode from the transformation `ALG[/MODE[/PADDING]]` | See below |
| `MessageDigest` | The digest | |
| `Mac` | HMAC with the digest (`HmacSHA256` → HMAC SHA-256) | |
| `Signature` | The key algorithm **and** the digest, as two assets | `SHA1withRSA` → RSA + SHA-1. Bare schemes: `Ed25519`, `RSASSA-PSS`, `ML-DSA-65` |
| `KeyPairGenerator` | The key algorithm, sized from `initialize(n)` or a parameter spec | See key sizes |
| `KeyGenerator` | The symmetric algorithm, sized from `init(n)` | |
| `KeyAgreement` | DH, ECDH, XDH, X25519, X448 | |
| `SecretKeyFactory` | `PBKDF2WithHmac*` (PBKDF2 with the HMAC digest), DES, DESede | `PBEWith*` as below |
| `KeyFactory` | The key algorithm, size unknown | |
| `KEM` | ML-KEM (JDK 24+) | |
| `SSLContext` | A pinned protocol version | `TLS`, `DTLS` and `Default` pin nothing and are not reported |
| `SecureRandom` | CSPRNG inventory: `new SecureRandom()`, `getInstance(…)`, `getInstanceStrong()` | |

**Cipher transformations.** Matching is case-insensitive and ignores punctuation.

| Transformation | Reported as | Classified |
|---|---|---|
| `AES/ECB/PKCS5Padding` | AES, mode `ecb` | broken (ECB) |
| `AES` (no mode) | AES, mode `ecb`: SunJCE's default for `"AES"` is `AES/ECB/PKCS5Padding` | broken |
| `AES_256/GCM/NoPadding` | AES-256-GCM | acceptable, quantum-resistant |
| `AES/GCM/NoPadding` | AES-GCM, size unknown (the key size is not in the call) | acceptable, quantum unknown |
| `RSA/ECB/OAEPWithSHA-256AndMGF1Padding` | RSA, **no mode**: the `ECB` in an RSA transformation means nothing | acceptable, quantum-vulnerable |
| `DESede/CBC/PKCS5Padding` | 3DES-CBC | broken |
| `PBEWithMD5AndDES` | Two assets: DES-CBC and MD5 | broken |
| `PBEWithHmacSHA256AndAES_256` | Two assets: AES-256-CBC and PBKDF2 (HMAC SHA-256) | acceptable |

Also recognised: `DES`, `RC2`, `RC4`/`ARCFOUR`, `Blowfish`, `CAST5`, `Twofish`, `ChaCha20`,
`ChaCha20-Poly1305`, the `AESWrap`/`DESedeWrap` key-wrap names, and the modes CBC, CFB, OFB, CTR,
CTS, PCBC, XTS, KW, KWP, GCM, CCM, EAX, OCB and GCM-SIV (authenticated modes make the primitive
`ae`).

**Key sizes.** The size is attached to the `getInstance` line when it can be found:

- `kpg.initialize(1024)` or `kg.init(256)` on the variable the generator was assigned to, later
  in the same file;
- `initialize(new RSAKeyGenParameterSpec(3072, …))` or `initialize(new ECGenParameterSpec("secp384r1"))`;
- Kotlin scope functions on the call: `KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }`
  (also `also`, `run`, and `let` with the implicit `it`).

A parameter spec that no `initialize` consumes is reported on its own. An EC curve is reported as
ECDSA (same classification as ECDH). `secp256r1` and `prime256v1` are both `P-256`.

**Protocols.** `setEnabledProtocols(new String[]{…})`, `setProtocols(…)`, Kotlin
`enabledProtocols = arrayOf(…)`, and `System.setProperty` of `jdk.tls.client.protocols`,
`jdk.tls.server.protocols` or `https.protocols` report one protocol asset per listed version.

**BouncyCastle** (only in files importing `org.bouncycastle`): lightweight-API digests (`SHA1Digest`,
`MD5Digest`, `SHA3Digest(256)`…), engines (`AESEngine`, `DESedeEngine`, `RC4Engine`,
`BlowfishEngine`, `ChaCha7539Engine`…), with the mode taken from a wrapper built directly around
the engine (`new CBCBlockCipher(new AESEngine())`, `GCMBlockCipher.newInstance(AESEngine.newInstance())`).
Also public-key and post-quantum generators, signers, agreements and KEMs (RSA, DSA, ECDSA, DH,
ECDH, Ed25519/Ed448, X25519/X448, ElGamal, ML-KEM/Kyber, ML-DSA/Dilithium, SLH-DSA/SPHINCS+), and
`HMac`, `PKCS5S2ParametersGenerator` (PBKDF2), `HKDFBytesGenerator`, `Argon2BytesGenerator`,
`SCrypt` and `BCrypt`. A digest passed into `HMac`, HKDF or PBKDF2 becomes their parameter and is
not reported again.

**Assumed defaults.** A block cipher with no mode is ECB (as above). `PKCS5S2ParametersGenerator()`
uses SHA-1. `XDH` generates X25519.

**Not covered.** Camellia, SEED, ARIA, SM4, ECIES, DHKEM and Keccak engines (no family in the
classification vocabulary). The OAEP digest (`OAEPWithSHA-1…` would otherwise read as a broken
SHA-1, which it is not in OAEP). Key sizes in BouncyCastle `*GenerationParameters`.
`Security.setProperty` overrides of the JDK policy. OkHttp's `TlsVersion`, Spring Security and
other frameworks' configuration. A Kotlin `.let { g -> g.initialize(…) }` with a named lambda
parameter. `XDH` with `initialize(448)` is still reported as X25519.

---

## JDK security policy (`java.security`)

Files named `java.security`, or ending in `.security`, are read as `java.util.Properties` (line
continuations, `#`/`!` comments, `=`/`:` separators). They say what a JDK **permits**, so the
detector reports weak entries that are *missing* from a disabled list:

| Property | Reported when **not** listed |
|---|---|
| `jdk.tls.disabledAlgorithms` | `SSLv3`, `TLSv1`, `TLSv1.1`, `DTLSv1.0` (protocols); `RC4`, `DES`, `3DES_EDE_CBC`, `MD5withRSA` (as MD5) |
| `jdk.certpath.disabledAlgorithms` | `MD2`, `MD5`, `SHA1` (as certificate digests) |
| `jdk.tls.legacyAlgorithms` | Weak entries listed here that `jdk.tls.disabledAlgorithms` does not disable, since the JDK still negotiates them as a last resort |

- An entry with constraints counts as listed: `SHA1 jdkCA & usage TLSServer` disables SHA1 for the
  check.
- **A property absent from the file reports nothing.** The file may be a partial override
  (`-Djava.security.properties=…`), and the JDK's own defaults then apply.
- Each asset is reported on the property's first line.

Example: the JDK 8 style policy
`jdk.tls.disabledAlgorithms=SSLv3, RC4, DES, MD5withRSA, DH keySize < 1024, EC keySize < 224, 3DES_EDE_CBC, anon, NULL`
reports TLS 1.0, TLS 1.1 and DTLS 1.0 as permitted (all HIGH).

---

## JavaScript and TypeScript (`zagware:js`)

**How it reads code.** Each file is tokenized by `zagware_cbom.clike` in JS mode, which also reads
TypeScript, JSX and TSX: it understands comments, template literals (interpolated ones are never
literals), and regex literals versus division. Type annotations, generics (`jwtVerify<Payload>(…)`)
and `as const` do not get in the way. `*.d.ts` declaration files and minified `*.min.js` /
`*.min.mjs` / `*.min.cjs` files are skipped.

**Bindings.** Each file's module bindings are resolved before matching:

| Form | Example |
|---|---|
| CommonJS | `const crypto = require('node:crypto')`, `const { createHash, subtle: s } = require('crypto')`, `require('crypto').createHash(…)` |
| ES modules | `import crypto from 'crypto'`, `import * as c from 'node:crypto'`, `import { createHash as h } from 'crypto'`, `import jwt, { verify } from 'jsonwebtoken'`, dynamic `import('crypto')` |
| TypeScript | `import crypto = require('crypto')`; type-only imports bind nothing |
| Globals | `crypto`, `window.crypto`, `globalThis.crypto`, `self.crypto`, `global.crypto` when not shadowed by a local; `crypto.subtle` and `crypto.webcrypto.subtle` as WebCrypto |
| Subpath modules | `crypto-js/md5`, `crypto-js/hmac-sha1`, `crypto-js/sha256`… as their CryptoJS function |

A call on a receiver that is not a crypto binding (`foo.createHash('md5')`, `theme.subtle.digest`)
is not reported. Builder chains such as `new SignJWT(…).setIssuedAt().setProtectedHeader({ alg })`
are followed through methods that return their receiver.

**Coverage.**

| Library | Detected | Values read |
|---|---|---|
| Node `crypto` | `createHash`/`hash`, `createHmac`, `createCipheriv`/`createDecipheriv` (and the deprecated `createCipher`), `generateKeyPair(Sync)`, `generateKey(Sync)`, `createSign`/`createVerify`/`sign`/`verify`, `pbkdf2(Sync)`, `scrypt(Sync)`, `hkdf(Sync)`, `createECDH`, `createDiffieHellman`, `getDiffieHellman`/`createDiffieHellmanGroup`, and `randomBytes`/`randomInt`/`randomUUID`/`randomFill`/`getRandomValues` (CSPRNG) | OpenSSL digest and cipher names (`aes-128-ecb`, `aes256`, `des-ede3-cbc`, `bf-cbc`, `chacha20-poly1305`, `id-aes128-GCM`…); `modulusLength`, `namedCurve`, `primeLength`, `group`, `hashAlgorithm`; AES `length`; MODP group sizes |
| TLS (`tls`, `https`, `http2`) | `minVersion`/`maxVersion: 'TLSv1'`…, `secureProtocol: 'TLSv1_method'`…, and assignments to `tls.DEFAULT_MIN_VERSION`/`DEFAULT_MAX_VERSION` | Version strings |
| WebCrypto `subtle` | `digest`, `generateKey`, `importKey`, `encrypt`, `decrypt`, `sign`, `verify`, `deriveKey`, `deriveBits`, `wrapKey`, `unwrapKey`, with the algorithm as a string or object | `name` (RSA-OAEP, RSASSA-PKCS1-v1_5, RSA-PSS, ECDSA, ECDH, Ed25519, Ed448, X25519, X448, AES-GCM/CBC/CTR/KW, HMAC, PBKDF2, HKDF), `modulusLength`, `namedCurve`, `length`, `hash` (as a string or `{ name }`) |
| `jsonwebtoken` | `sign` (`algorithm`), `verify` (each entry of `algorithms`, including `none`) | Algorithm strings |
| `jose` | `SignJWT`/`CompactSign`/`FlattenedSign` `.setProtectedHeader({ alg })`, `jwtVerify`/`compactVerify`/`flattenedVerify`/`generalVerify` `algorithms`, `generateKeyPair`/`generateSecret` | `alg`, `modulusLength`, `crv` |
| `node-forge` | `forge.md.*.create()`, `forge.hmac.create().start(md, …)`, `forge.cipher.createCipher`/`createDecipher`, `forge.pki.rsa.generateKeyPair`, Ed25519 keys, `forge.random.getBytes`, `forge.pkcs5.pbkdf2` | Digest and cipher names, `bits` |
| `crypto-js` | `CryptoJS.MD5`/`SHA1`/`SHA256`/`SHA3`/`RIPEMD160`…, `Hmac*`, `AES`/`DES`/`TripleDES`/`RC4`/`Blowfish` `.encrypt`/`.decrypt`, `PBKDF2` | `mode: CryptoJS.mode.ECB` (default CBC), `hasher`, SHA3 `outputLength` |
| `bcrypt`, `bcryptjs` | `hash`, `hashSync`, `genSalt`, `genSaltSync`, `compare`, `compareSync` | — |

TLS option keys are only reported in files that load `tls`, `https` or `http2`, or call
`createSecureContext`, `createServer`, `createSecureServer`, `connect` or `Agent`, and only when
the value is a TLS version (so `{ minVersion: '1.2.3' }` in a semver config is ignored).

**Assumed defaults.**

| Call | Assumed |
|---|---|
| `jwt.sign(…)` (jsonwebtoken) without `algorithm` | HS256 |
| `jose.generateKeyPair('RS256')` without `modulusLength` | 2048 |
| `forge.pkcs5.pbkdf2(…)` without `md` | SHA-1 |
| crypto-js ciphers without `mode` | CBC |
| crypto-js `PBKDF2` without `hasher` | unknown: the default changed from SHA-1 to SHA-256 in crypto-js 4.2 |
| `generateKeyPair('ec', …)` | ECDSA (same classification as ECDH) |

**Not covered.** Rabbit, Camellia, ARIA, SEED, IDEA and SM4 (no family in the vocabulary).
crypto-js `EvpKDF`, `algo.X.createEncryptor` and `algo.HMAC.create`. The old `forge.aes.*` and
`forge.rc2.*` APIs. JWE key-management and content-encryption algorithms (only JWS `alg`). Node's
`mgf1HashAlgorithm` and DSA `divisorLength` options. The `argon2` npm package. Algorithm objects
held in non-`const` variables or built by expressions. Browser crypto libraries other than those
listed (e.g. `tweetnacl`, `@noble/*`, `sjcl`).

Committed bundles (`dist/`, `build/`, vendored `*.js`) are scanned like source unless they are
minified with a `.min.*` name. Exclude them with `ZAGWARE_EXCLUDE_PATHS` if they add noise.
