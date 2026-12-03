# php-app: PHP CBOM detector fixture

Input for `tests/test_cbom_php_detector.py` (Phase 4 detector, `zagware:php`). No real key material.

Expected detections (file, line, rule, family/parameter/mode):

| File | Line | Rule | Detection |
|---|---|---|---|
| `lib/legacy.inc` | 3 | ZCB-PHP-0036 | SSL 3 (`'crypto_method' => STREAM_CRYPTO_METHOD_SSLv3_CLIENT`) |
| `lib/legacy.inc` | 4 | ZCB-PHP-0008 | 3DES cbc (`openssl_encrypt` with `$cipher`, assigned once to `"des-ede3-cbc"`) |
| `lib/legacy.inc` | 5 | ZCB-PHP-0022 | AES ecb (`mcrypt_encrypt(MCRYPT_RIJNDAEL_128, …, MCRYPT_MODE_ECB)`) |
| `lib/legacy.inc` | 6 | ZCB-PHP-0021 | MD5 (`crypt($password, '$1$' . $salt)`) |
| `src/Crypto.php` | 16 | ZCB-PHP-0001 | MD5 (`md5()`) |
| `src/Crypto.php` | 21 | ZCB-PHP-0008 | AES 128 ecb (`openssl_encrypt` with `self::CIPHER`) |
| `src/Crypto.php` | 26 | ZCB-PHP-0011 | RSA 1024 (`openssl_pkey_new` bits and type) |
| `src/Crypto.php` | 27 | ZCB-PHP-0011 | ECDSA P-256 (`OPENSSL_KEYTYPE_EC`, `'curve_name' => 'prime256v1'`) |
| `src/Crypto.php` | 28 | ZCB-PHP-0012 | SHA-1 (`openssl_sign` with the `OPENSSL_ALGO_SHA1` default) |
| `src/Crypto.php` | 29 | ZCB-PHP-0047 | RSA 1024 (phpseclib3 `RSA::createKey(1024)`, group `use`) |
| `src/Crypto.php` | 29 | ZCB-PHP-0050 | 3DES cbc (phpseclib3 `new TripleDES('cbc')`) |
| `src/Crypto.php` | 34 | ZCB-PHP-0020 | Argon2 (`password_hash(…, PASSWORD_ARGON2ID)`) |
| `src/Crypto.php` | 40 | ZCB-PHP-0043 | HMAC SHA-256 (`JWT::encode(…, 'HS256')`) |
| `src/Crypto.php` | 41 | ZCB-PHP-0045 | RSA (`new Key($key, 'RS256')`) |
| `src/Crypto.php` | 42 | ZCB-PHP-0004 | HMAC SHA-256 (`hash_hmac('sha256')`) |
| `src/Crypto.php` | 42 | ZCB-PHP-0019 | CSPRNG (`random_bytes`) |
| `src/Crypto.php` | 48 | ZCB-PHP-0041 | TLS 1.0 (`CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_0`) |
| `src/Shadow.php` | 6 | ZCB-PHP-0003 | SHA-3 256 (`\hash('sha3-256')`) |
| `src/Shadow.php` | 10 | ZCB-PHP-0002 | SHA-1 (`\sha1()`, fully qualified) |
| `templates/view.phtml` | 4 | ZCB-PHP-0001 | MD5 (`<?= md5(…) ?>`) |
| `templates/view.phtml` | 6 | ZCB-PHP-0033 | BLAKE2 256 (`sodium_crypto_generichash`, default 32-byte output) |

Not detected on purpose: the comment and the interpolated `"aes-$bits-cbc"` in `Crypto.php`,
`md5('not the global md5')` in `Shadow.php` (the namespace declares its own `md5`), the inline
HTML and `<script>` text and the `/* sha1($x) */` comment in `view.phtml`, and
`lib/snippet.inc` (no `<?php`, so never tokenized).
