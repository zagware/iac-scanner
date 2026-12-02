// Detector corpus: parsed by the tests, never compiled.
package testdata

import (
	weak "crypto/md5"
	. "crypto/sha1"
	_ "crypto/sha256"
	h "crypto/sha512"
	"fmt"

	"github.com/example/hashing/v2"
	md5 "github.com/example/notcrypto/md5"
	cp "golang.org/x/crypto/chacha20poly1305"
)

type hasher struct{}

func (hasher) New() {}

func aliases(k, x []byte) {
	weak.New()  // want ZCB-GO-0001|MD5||
	h.Sum384(x) // want ZCB-GO-0006|SHA-2|384|
	cp.NewX(k)  // want ZCB-GO-0057|ChaCha20-Poly1305||
	New()       // dot import: no selector, not reported
	md5.New()   // an unrelated package that happens to be called md5
	hashing.New()
}

func negatives() {
	s := "md5.New() and weak.New()" // string literals are not code
	var weak hasher
	weak.New() // want ZCB-GO-0001|MD5||  (a local shadowing the import: name-based, so reported)
	fmt.Println(s)
	f := h.New // a function value, not a call
	_ = f
	_ = h.Size // a constant, not a rule symbol
}
