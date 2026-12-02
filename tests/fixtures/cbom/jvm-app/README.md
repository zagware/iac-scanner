# CBOM fixture: JVM source (Phase 3 `zagware:jvm` detector input)

`tests/test_cbom_jvm_detector.py::test_fixture_jvm_app_full_set` pins these detections.

`src/main/java/com/example/LegacyCrypto.java`

| Line | Rule | Finding |
|---|---|---|
| 18 | ZCB-JV-0001 | AES, mode `ecb` (`AES/ECB/PKCS5Padding`, classified broken) |
| 23 | ZCB-JV-0001 | RSA, no mode (`RSA/ECB/OAEPWith…`: the ECB token is meaningless for RSA) |
| 24 | ZCB-JV-0001 | AES, mode `gcm`, primitive `ae` (through the `TRANSFORMATION` constant) |
| 29 | ZCB-JV-0007 | RSA `1024` (`kpg.initialize(1024)` on the bound variable) |
| 35 | ZCB-JV-0003 | MD5 |
| 36 | ZCB-JV-0005 / 0006 | RSA signature and its SHA-1 digest (`SHA1withRSA`) |
| 37 | ZCB-JV-0004 | HMAC `SHA-256` |
| 40 | ZCB-JV-0016 | CSPRNG (`new SecureRandom()`) |
| 44 | ZCB-JV-0013 | TLS `1.0` (`SSLContext.getInstance("TLSv1")`) |
| 45 | ZCB-JV-0014 | TLS `1.1` and TLS `1.2` (`setEnabledProtocols`) |

Not reported: the commented-out `Cipher.getInstance("DES")`, `Calendar.getInstance()` and
`SSLContext.getInstance("TLS")` (best available, pins nothing).

`src/main/kotlin/com/example/Modern.kt`

| Line | Rule | Finding |
|---|---|---|
| 15 | ZCB-JV-0007 | ECDSA `P-256` (`.apply { initialize(ECGenParameterSpec("secp256r1")) }`) |
| 17 | ZCB-JV-0007 | RSA `3072` (`.apply { initialize(3072) }`) |
| 21 | ZCB-JV-0012 | ML-KEM `768` (quantum-resistant positive) |
| 24 | ZCB-JV-0020 | AES, mode `gcm` (BouncyCastle `GCMBlockCipher.newInstance(AESEngine.newInstance())`) |
| 25 | ZCB-JV-0022 | HMAC `SHA-256` (`HMac(SHA256Digest())`; the digest is not reported again) |
| 26 | ZCB-JV-0020 | 3DES (`DESedeEngine()`) |
| 30 | ZCB-JV-0015 | SSL `3` and TLS `1.3` (`jdk.tls.client.protocols` system property) |

Not reported: `Cipher.getInstance("AES/$mode/PKCS5Padding")` (a string template, not a literal)
and the `ECGenParameterSpec` consumed by the `initialize` on line 15.
