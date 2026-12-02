// Detector corpus: parsed by the tests, never compiled.
package testdata

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rc4"

	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/cast5"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/salsa20"
	"golang.org/x/crypto/twofish"
)

var fileKey = make([]byte, 24)

func aesGCM(iv []byte) {
	key := make([]byte, 32)
	block, err := aes.NewCipher(key) // want ZCB-GO-0019|AES|256|
	_ = err
	cipher.NewGCM(block)                  // want ZCB-GO-0020|AES|256|gcm
	cipher.NewGCMWithNonceSize(block, 16) // want ZCB-GO-0020|AES|256|gcm
	cipher.NewGCMWithTagSize(block, 12)   // want ZCB-GO-0020|AES|256|gcm
	cipher.NewGCMWithRandomNonce(block)   // want ZCB-GO-0020|AES|256|gcm
}

func aesKeySizes(k []byte) {
	aes.NewCipher([]byte("0123456789abcdef")) // want ZCB-GO-0019|AES|128|
	aes.NewCipher(fileKey)                    // want ZCB-GO-0019|AES|192|
	var arr [32]byte
	aes.NewCipher(arr[:])                                                        // want ZCB-GO-0019|AES|256|
	aes.NewCipher([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}) // want ZCB-GO-0019|AES|128|
	aes.NewCipher(k)                                                             // want ZCB-GO-0019|AES||
	aes.NewCipher(make([]byte, 20))                                              // want ZCB-GO-0019|AES||
}

func desModes(k, iv []byte) {
	b, _ := des.NewCipher(k)          // want ZCB-GO-0016|DES||
	cipher.NewCBCEncrypter(b, iv)     // want ZCB-GO-0021|DES||cbc
	cipher.NewCBCDecrypter(b, iv)     // want ZCB-GO-0021|DES||cbc
	t, _ := des.NewTripleDESCipher(k) // want ZCB-GO-0017|3DES||
	cipher.NewCTR(t, iv)              // want ZCB-GO-0022|3DES||ctr
	cipher.NewCFBEncrypter(t, iv)     // want ZCB-GO-0023|3DES||cfb
	cipher.NewCFBDecrypter(t, iv)     // want ZCB-GO-0023|3DES||cfb
	cipher.NewOFB(t, iv)              // want ZCB-GO-0024|3DES||ofb
}

// A mode whose block cipher is not visible is not reported: it has no family.
func unknownBlock(b cipher.Block, iv []byte) {
	cipher.NewGCM(b)
	cipher.NewCBCEncrypter(b, iv)
}

// Rebinding makes the block ambiguous, so the mode is not attributed.
func rebound(k1, k2 []byte) {
	b, _ := aes.NewCipher(k1) // want ZCB-GO-0019|AES||
	b, _ = des.NewCipher(k2)  // want ZCB-GO-0016|DES||
	cipher.NewGCM(b)
}

func xcrypto(k, iv, salt, out, in, nonce, msg []byte, key *[32]byte, n *[24]byte) {
	rc4.NewCipher(k)                            // want ZCB-GO-0018|RC4||
	bf, _ := blowfish.NewCipher(k)              // want ZCB-GO-0052|Blowfish||
	cipher.NewCBCEncrypter(bf, iv)              // want ZCB-GO-0021|Blowfish||cbc
	blowfish.NewSaltedCipher(k, salt)           // want ZCB-GO-0052|Blowfish||
	cast5.NewCipher(k)                          // want ZCB-GO-0053|CAST5||
	twofish.NewCipher(make([]byte, 32))         // want ZCB-GO-0054|Twofish|256|
	salsa20.XORKeyStream(out, in, nonce, key)   // want ZCB-GO-0055|Salsa20||
	chacha20.NewUnauthenticatedCipher(k, nonce) // want ZCB-GO-0056|ChaCha20||
	chacha20.HChaCha20(k, nonce)                // want ZCB-GO-0056|ChaCha20||
	chacha20poly1305.New(k)                     // want ZCB-GO-0057|ChaCha20-Poly1305||
	chacha20poly1305.NewX(k)                    // want ZCB-GO-0057|ChaCha20-Poly1305||
	secretbox.Seal(nil, msg, n, key)            // want ZCB-GO-0068|XSalsa20-Poly1305||
	secretbox.Open(nil, msg, n, key)            // want ZCB-GO-0068|XSalsa20-Poly1305||
}
