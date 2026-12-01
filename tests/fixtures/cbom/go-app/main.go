// CBOM fixture: Go crypto usage. Parsed by the detector; built only to prove it compiles.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
)

func main() {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sum := md5.Sum([]byte("cache-key"))

	cfg := &tls.Config{MinVersion: tls.VersionTLS10}

	dk, _ := mlkem.GenerateKey768()
	_, ct := dk.EncapsulationKey().Encapsulate()

	fmt.Println(rsaKey.N.BitLen(), ecKey.Curve.Params().Name, sum[0], cfg.MinVersion, len(ct))
}
