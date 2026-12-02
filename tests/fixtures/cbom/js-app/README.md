# js-app: JavaScript/TypeScript CBOM detector fixture

Input for `tests/test_cbom_js_detector.py` (Phase 3 detector, `zagware:js`). No real key material.

Expected detections (file, line, rule, family/parameter/mode):

| File | Line | Rule | Detection |
|---|---|---|---|
| `src/server.js` | 9 | ZCB-JS-0001 | MD5 (`crypto.createHash('md5')`) |
| `src/server.js` | 13 | ZCB-JS-0003 | AES 128 ecb (`createCipheriv('aes-128-ecb')`) |
| `src/server.js` | 17 | ZCB-JS-0004 | RSA 1024 (`generateKeyPairSync('rsa', { modulusLength: 1024 })`) |
| `src/server.js` | 19 | ZCB-JS-0016 | TLS 1.0 and TLS 1.3 (`https.Agent` minVersion / maxVersion) |
| `src/server.js` | 22 | ZCB-JS-0022 | HMAC SHA-256 (`jwt.sign` with the HS256 default) |
| `src/server.js` | 26 | ZCB-JS-0023 | RSA and JWT-none (`jwt.verify` algorithms) |
| `src/server.js` | 30 | ZCB-JS-0038 | bcrypt (`bcryptjs.hash`) |
| `src/token.ts` | 14 | ZCB-JS-0002 | HMAC SHA-256 (`createHmac('sha256')`) |
| `src/token.ts` | 17 | ZCB-JS-0004 | ECDSA P-256 (`generateKeyPairSync('ec', { namedCurve: 'prime256v1' })`) |
| `src/token.ts` | 20 | ZCB-JS-0012 | CSPRNG (`randomBytes`, via `import x = require('crypto')`) |
| `src/token.ts` | 21 | ZCB-JS-0003 | 3DES cbc (`'des-ede3-cbc' as const`) |
| `src/token.ts` | 26 | ZCB-JS-0024 | ECDSA P-256 (jose `SignJWT` ES256 after `setIssuedAt()`) |
| `src/token.ts` | 30 | ZCB-JS-0025 | HMAC SHA-256 (`jwtVerify<JWTPayload>` algorithms) |
| `src/token.ts` | 35 | ZCB-JS-0027 | SHA-1 (`forge.md.sha1.create()`) |
| `src/token.ts` | 36 | ZCB-JS-0029 | 3DES cbc (`forge.cipher.createCipher('3DES-CBC')`) |
| `src/web.mjs` | 6 | ZCB-JS-0020, ZCB-JS-0021 | RSA 2048 and SHA-2 256 (WebCrypto RSA-OAEP) |
| `src/web.mjs` | 9 | ZCB-JS-0020 | AES 256 gcm (`globalThis.crypto.subtle`) |
| `src/web.mjs` | 10 | ZCB-JS-0020 | HMAC SHA-1 (`window.crypto.subtle.importKey`; the hash is the HMAC parameter, not a separate digest) |
| `src/web.mjs` | 11 | ZCB-JS-0019 | SHA-1 (`subtle.digest`) |
| `src/web.mjs` | 12 | ZCB-JS-0012 | CSPRNG (`crypto.getRandomValues`) |
| `src/web.mjs` | 17 | ZCB-JS-0036 | AES ecb (`CryptoJS.mode.ECB`) |
| `src/web.mjs` | 18 | ZCB-JS-0035 | HMAC SHA-1 (`CryptoJS.HmacSHA1`) |
| `src/web.mjs` | 19 | ZCB-JS-0034 | SHA-2 256 (`crypto-js/sha256` default import) |

Not detected on purpose: the comment, regex and template literal in `server.js`,
`{ minVersion: '1.2.3' }` (not a TLS version), the unrelated `theme.subtle.digest` in
`web.mjs`, `src/types.d.ts` (declarations) and `dist/bundle.min.js` (generated).
