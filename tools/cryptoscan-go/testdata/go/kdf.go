// Detector corpus: parsed by the tests, never compiled.
package testdata

import (
	"crypto"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"hash"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	xhkdf "golang.org/x/crypto/hkdf"
	xpbkdf2 "golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/scrypt"
)

func macs(k []byte, h func() hash.Hash) {
	hmac.New(sha256.New, k)    // want ZCB-GO-0037|HMAC|SHA-256|
	hmac.New(md5.New, k)       // want ZCB-GO-0037|HMAC|MD5|
	hmac.New(sha1.New, k)      // want ZCB-GO-0037|HMAC|SHA-1|
	hmac.New(sha512.New384, k) // want ZCB-GO-0037|HMAC|SHA-384|
	hmac.New(sha3.New256, k)   // want ZCB-GO-0037|HMAC|SHA3-256|
	hmac.New(h, k)             // want ZCB-GO-0037|HMAC||
	newHash := sha512.New
	hmac.New(newHash, k)                                  // want ZCB-GO-0037|HMAC|SHA-512|
	hmac.New(crypto.SHA256.New, k)                        // want ZCB-GO-0037|HMAC|SHA-256|
	hmac.New(crypto.SHA3_512.New, k)                      // want ZCB-GO-0037|HMAC|SHA3-512|
	hmac.New(crypto.MD5.New, k)                           // want ZCB-GO-0037|HMAC|MD5|
	hmac.New(func() hash.Hash { return sha256.New() }, k) // want ZCB-GO-0037|HMAC|| ZCB-GO-0003|SHA-2|256|
}

func kdfs(pw, salt, secret, prk []byte) {
	pbkdf2.Key(sha256.New, "pw", salt, 600000, 32)        // want ZCB-GO-0041|PBKDF2|SHA-256|
	pbkdf2.Key(crypto.SHA512.New, "pw", salt, 1, 32)      // want ZCB-GO-0041|PBKDF2|SHA-512|
	hkdf.Key(crypto.SHA384.New, secret, salt, "info", 32) // want ZCB-GO-0042|HKDF|SHA-384|
	hkdf.Key(sha256.New, secret, salt, "info", 32)        // want ZCB-GO-0042|HKDF|SHA-256|
	hkdf.Extract(sha512.New, secret, salt)                // want ZCB-GO-0042|HKDF|SHA-512|
	hkdf.Expand(sha1.New, prk, "info", 32)                // want ZCB-GO-0042|HKDF|SHA-1|
	hpke.AES128GCM()                                      // want ZCB-GO-0047|AES|128|gcm
	hpke.AES256GCM()                                      // want ZCB-GO-0047|AES|256|gcm
	hpke.ChaCha20Poly1305()                               // want ZCB-GO-0048|ChaCha20-Poly1305||
	hpke.HKDFSHA256()                                     // want ZCB-GO-0049|HKDF|SHA-256|
	hpke.HKDFSHA384()                                     // want ZCB-GO-0049|HKDF|SHA-384|
	hpke.HKDFSHA512()                                     // want ZCB-GO-0049|HKDF|SHA-512|
	bcrypt.GenerateFromPassword(pw, 12)                   // want ZCB-GO-0059|bcrypt||
	bcrypt.CompareHashAndPassword(pw, pw)                 // want ZCB-GO-0059|bcrypt||
	scrypt.Key(pw, salt, 1<<15, 8, 1, 32)                 // want ZCB-GO-0060|scrypt||
	argon2.IDKey(pw, salt, 1, 64*1024, 4, 32)             // want ZCB-GO-0061|Argon2||
	argon2.Key(pw, salt, 3, 32*1024, 4, 32)               // want ZCB-GO-0062|Argon2||
	xpbkdf2.Key(pw, salt, 4096, 32, sha1.New)             // want ZCB-GO-0063|PBKDF2|SHA-1|
	xhkdf.New(sha256.New, secret, salt, nil)              // want ZCB-GO-0064|HKDF|SHA-256|
	xhkdf.Extract(sha256.New, secret, salt)               // want ZCB-GO-0064|HKDF|SHA-256|
	xhkdf.Expand(md5.New, prk, nil)                       // want ZCB-GO-0064|HKDF|MD5|
}
