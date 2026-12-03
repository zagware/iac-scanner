// Detector corpus: parsed by the tests, never compiled. Each "// want" lists
// the detections expected on its line as RULE|FAMILY|PARAMETER|MODE.
package testdata

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/md4"
	"golang.org/x/crypto/ripemd160"
	xsha3 "golang.org/x/crypto/sha3"
)

func hashes(data, out []byte, size int) {
	md5.New()                    // want ZCB-GO-0001|MD5||
	md5.Sum(data)                // want ZCB-GO-0001|MD5||
	sha1.New()                   // want ZCB-GO-0002|SHA-1||
	sha1.Sum(data)               // want ZCB-GO-0002|SHA-1||
	sha256.New()                 // want ZCB-GO-0003|SHA-2|256|
	sha256.Sum256(data)          // want ZCB-GO-0003|SHA-2|256|
	sha256.New224()              // want ZCB-GO-0004|SHA-2|224|
	sha256.Sum224(data)          // want ZCB-GO-0004|SHA-2|224|
	sha512.New()                 // want ZCB-GO-0005|SHA-2|512|
	sha512.Sum512(data)          // want ZCB-GO-0005|SHA-2|512|
	sha512.New384()              // want ZCB-GO-0006|SHA-2|384|
	sha512.Sum384(data)          // want ZCB-GO-0006|SHA-2|384|
	sha512.New512_224()          // want ZCB-GO-0007|SHA-2|224|
	sha512.Sum512_224(data)      // want ZCB-GO-0007|SHA-2|224|
	sha512.New512_256()          // want ZCB-GO-0008|SHA-2|256|
	sha512.Sum512_256(data)      // want ZCB-GO-0008|SHA-2|256|
	sha3.New224()                // want ZCB-GO-0009|SHA-3|224|
	sha3.Sum224(data)            // want ZCB-GO-0009|SHA-3|224|
	xsha3.New224()               // want ZCB-GO-0009|SHA-3|224|
	xsha3.Sum224(data)           // want ZCB-GO-0009|SHA-3|224|
	sha3.New256()                // want ZCB-GO-0010|SHA-3|256|
	sha3.Sum256(data)            // want ZCB-GO-0010|SHA-3|256|
	xsha3.New256()               // want ZCB-GO-0010|SHA-3|256|
	xsha3.Sum256(data)           // want ZCB-GO-0010|SHA-3|256|
	sha3.New384()                // want ZCB-GO-0011|SHA-3|384|
	sha3.Sum384(data)            // want ZCB-GO-0011|SHA-3|384|
	xsha3.New384()               // want ZCB-GO-0011|SHA-3|384|
	xsha3.Sum384(data)           // want ZCB-GO-0011|SHA-3|384|
	sha3.New512()                // want ZCB-GO-0012|SHA-3|512|
	sha3.Sum512(data)            // want ZCB-GO-0012|SHA-3|512|
	xsha3.New512()               // want ZCB-GO-0012|SHA-3|512|
	xsha3.Sum512(data)           // want ZCB-GO-0012|SHA-3|512|
	sha3.NewSHAKE128()           // want ZCB-GO-0013|SHA-3||
	sha3.NewSHAKE256()           // want ZCB-GO-0013|SHA-3||
	sha3.SumSHAKE128(data, 32)   // want ZCB-GO-0013|SHA-3||
	sha3.SumSHAKE256(data, 64)   // want ZCB-GO-0013|SHA-3||
	sha3.NewCSHAKE128(nil, nil)  // want ZCB-GO-0013|SHA-3||
	sha3.NewCSHAKE256(nil, nil)  // want ZCB-GO-0013|SHA-3||
	xsha3.NewShake128()          // want ZCB-GO-0013|SHA-3||
	xsha3.NewShake256()          // want ZCB-GO-0013|SHA-3||
	xsha3.ShakeSum128(out, data) // want ZCB-GO-0013|SHA-3||
	xsha3.ShakeSum256(out, data) // want ZCB-GO-0013|SHA-3||
	xsha3.NewCShake128(nil, nil) // want ZCB-GO-0013|SHA-3||
	xsha3.NewCShake256(nil, nil) // want ZCB-GO-0013|SHA-3||
	xsha3.NewLegacyKeccak256()   // want ZCB-GO-0014|Keccak|256|
	xsha3.NewLegacyKeccak512()   // want ZCB-GO-0015|Keccak|512|
	md4.New()                    // want ZCB-GO-0050|MD4||
	ripemd160.New()              // want ZCB-GO-0051|RIPEMD-160||
	blake2b.Sum256(data)         // want ZCB-GO-0065|BLAKE2|256|
	blake2b.Sum384(data)         // want ZCB-GO-0065|BLAKE2|384|
	blake2b.Sum512(data)         // want ZCB-GO-0065|BLAKE2|512|
	blake2b.New256(nil)          // want ZCB-GO-0065|BLAKE2|256|
	blake2b.New384(nil)          // want ZCB-GO-0065|BLAKE2|384|
	blake2b.New512(nil)          // want ZCB-GO-0065|BLAKE2|512|
	blake2s.Sum256(data)         // want ZCB-GO-0065|BLAKE2|256|
	blake2s.New256(nil)          // want ZCB-GO-0065|BLAKE2|256|
	blake2s.New128(nil)          // want ZCB-GO-0065|BLAKE2|128|
	blake2b.New(32, nil)         // want ZCB-GO-0066|BLAKE2|256|
	blake2b.New(size, nil)       // want ZCB-GO-0066|BLAKE2||
	blake2b.NewXOF(64, nil)      // want ZCB-GO-0067|BLAKE2||
	blake2s.NewXOF(32, nil)      // want ZCB-GO-0067|BLAKE2||
}
