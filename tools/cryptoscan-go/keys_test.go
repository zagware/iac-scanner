package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// All key material below is generated per test run (TEST-ONLY, never
// written outside t.TempDir()).

func pemOf(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func sshStr(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

func sshMPInt(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return sshStr(b)
}

func sshRSABlob(k *rsa.PublicKey) []byte {
	blob := sshStr([]byte("ssh-rsa"))
	blob = append(blob, sshMPInt(big.NewInt(int64(k.E)))...)
	return append(blob, sshMPInt(k.N)...)
}

func sshEd25519Blob(k ed25519.PublicKey) []byte {
	return append(sshStr([]byte("ssh-ed25519")), sshStr(k)...)
}

func sshECDSABlob(k *ecdsa.PublicKey, name, curve string) []byte {
	pub, _ := k.ECDH()
	return append(append(sshStr([]byte(name)), sshStr([]byte(curve))...), sshStr(pub.Bytes())...)
}

// opensshPrivate builds an openssh-key-v1 container. The private section is
// opaque to the detector; it carries a marker the output must never contain.
func opensshPrivate(cipher, kdf string, pubBlob, private []byte) []byte {
	b := []byte("openssh-key-v1\x00")
	b = append(b, sshStr([]byte(cipher))...)
	b = append(b, sshStr([]byte(kdf))...)
	b = append(b, sshStr(nil)...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, sshStr(pubBlob)...)
	return append(b, sshStr(private)...)
}

type keyCase struct {
	file, content string
	want          []string // rule|family|parameter|material_type|line
}

func TestKeyFiles(t *testing.T) {
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	x25519, _ := ecdh.X25519().GenerateKey(rand.Reader)

	pkcs8 := func(k any) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	spki := func(k any) []byte {
		der, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	sec1, _ := x509.MarshalECPrivateKey(p384)

	// secp256k1 and DSA are outside crypto/x509; build their DER directly
	// (synthetic values: only the structure and sizes matter here).
	k1Curve, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 132, 0, 10})
	secp256k1, _ := asn1.Marshal(struct {
		Version    int
		Algo       pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}, Parameters: asn1.RawValue{FullBytes: k1Curve}}, []byte{0x30, 0}})
	p1024 := new(big.Int).Lsh(big.NewInt(1), 1023)
	p1024.Add(p1024, big.NewInt(1))
	dsaDER, _ := asn1.Marshal(struct {
		Version       int
		P, Q, G, Y, X *big.Int
	}{0, p1024, big.NewInt(3), big.NewInt(5), big.NewInt(7), big.NewInt(11)})

	// RFC 1421 PEM encryption: deprecated, and exactly the input under test.
	legacyEnc, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsa1024), []byte("pw"), x509.PEMCipherAES256)
	if err != nil {
		t.Fatal(err)
	}

	edOpenSSH := opensshPrivate("none", "none", sshEd25519Blob(edPub), append([]byte("PRIVATE-SECTION-MARKER"), edPriv...))
	encOpenSSH := opensshPrivate("aes256-ctr", "bcrypt", sshECDSABlob(&p384.PublicKey, "ecdsa-sha2-nistp384", "nistp384"), []byte("ENCRYPTED-SECTION-MARKER"))
	rsaLine := "ssh-rsa " + base64.StdEncoding.EncodeToString(sshRSABlob(&rsa2048.PublicKey)) + " SECRET-COMMENT@host\n"
	edLine := base64.StdEncoding.EncodeToString(sshEd25519Blob(edPub))

	cases := []keyCase{
		{"id_rsa_legacy", "junk\n" + string(pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsa1024))),
			[]string{"ZCB-KEY-0003|RSA|1024|private-key|2"}},
		{"ec.key", string(pemOf("PRIVATE KEY", pkcs8(p256))),
			[]string{"ZCB-KEY-0002|ECDSA|P-256|private-key|1"}},
		{"ed.key", string(pemOf("PRIVATE KEY", pkcs8(edPriv))),
			[]string{"ZCB-KEY-0002|EdDSA|Ed25519|private-key|1"}},
		{"x25519.key", string(pemOf("PRIVATE KEY", pkcs8(x25519))),
			[]string{"ZCB-KEY-0002|X25519||private-key|1"}},
		{"rsa8.key", string(pemOf("PRIVATE KEY", pkcs8(rsa2048))),
			[]string{"ZCB-KEY-0002|RSA|2048|private-key|1"}},
		{"k1.key", string(pemOf("PRIVATE KEY", secp256k1)),
			[]string{"ZCB-KEY-0002|ECDSA|secp256k1|private-key|1"}},
		{"sec1.pem", string(pemOf("EC PRIVATE KEY", sec1)),
			[]string{"ZCB-KEY-0004|ECDSA|P-384|private-key|1"}},
		{"dsa.pem", string(pemOf("DSA PRIVATE KEY", dsaDER)),
			[]string{"ZCB-KEY-0005|DSA|1024|private-key|1"}},
		{"id_ed25519", string(pemOf("OPENSSH PRIVATE KEY", edOpenSSH)),
			[]string{"ZCB-KEY-0006|EdDSA|Ed25519|private-key|1"}},
		{"id_ecdsa", string(pemOf("OPENSSH PRIVATE KEY", encOpenSSH)),
			[]string{"ZCB-KEY-0006|ECDSA|P-384|private-key|1"}},
		{"pub.pem", string(pemOf("PUBLIC KEY", spki(&rsa2048.PublicKey))) + string(pemOf("PUBLIC KEY", spki(&p256.PublicKey))),
			[]string{"ZCB-KEY-0007|RSA|2048|public-key|1", "ZCB-KEY-0007|ECDSA|P-256|public-key|10"}},
		{"rsa_pub.pem", string(pemOf("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&rsa1024.PublicKey))),
			[]string{"ZCB-KEY-0008|RSA|1024|public-key|1"}},
		{"authorized_keys", "# keys\nno-pty,command=\"echo hi\" " + rsaLine,
			[]string{"ZCB-KEY-0009|RSA|2048|public-key|2"}},
		{"embed.go", "package x\n\nconst k = \"ssh-ed25519 " + edLine + " user@host\"\n\nconst p = `\n\t" +
			strings.ReplaceAll(string(pemOf("PUBLIC KEY", spki(edPub))), "\n", "\n\t") + "`\n",
			[]string{"ZCB-KEY-0009|EdDSA|Ed25519|public-key|3", "ZCB-KEY-0007|EdDSA|Ed25519|public-key|6"}},
		// Not ours or not readable: no detection.
		{"cert.pem", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", nil},
		{"enc8.pem", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIBvTBXBgkqhkiG9w0BBQ0wSjApBgkqhkiG9w0BBQwwHAQI\n-----END ENCRYPTED PRIVATE KEY-----\n", nil},
		{"enc_legacy.pem", string(pem.EncodeToMemory(legacyEnc)), nil},
		{"garbage.pem", "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n", nil},
		{"inline.txt", "-----BEGIN RSA PRIVATE KEY-----\\nMIIE\\n-----END RSA PRIVATE KEY-----\\n", nil},
	}

	root := t.TempDir()
	for _, c := range cases {
		if err := os.WriteFile(filepath.Join(root, c.file), []byte(c.content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dets, st, err := scanTree(root, nil, mustRules(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, d := range dets {
		if d.Detector != keysDetector || d.AssetType != "related-crypto-material" || d.OID == "" {
			t.Errorf("%s: unexpected detector/asset_type/oid: %+v", d.FilePath, d)
		}
		got[d.FilePath] = append(got[d.FilePath],
			d.RuleID+"|"+d.Family+"|"+d.Parameter+"|"+d.MaterialType+"|"+strconv.Itoa(d.Line))
	}
	for _, c := range cases {
		if strings.Join(got[c.file], ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: got %v, want %v", c.file, got[c.file], c.want)
		}
	}
	if st.encryptedKeys != 2 {
		t.Errorf("encryptedKeys = %d, want 2 (PKCS#8 and RFC 1421)", st.encryptedKeys)
	}
	if st.badKeys != 1 {
		t.Errorf("badKeys = %d, want 1 (garbage.pem)", st.badKeys)
	}

	// No key bytes, comments or private sections in the output: every body
	// line of every key we wrote must be absent.
	out, _ := json.Marshal(dets)
	for _, marker := range []string{"PRIVATE-SECTION-MARKER", "ENCRYPTED-SECTION-MARKER", "SECRET-COMMENT", "user@host", "BEGIN"} {
		if bytes.Contains(out, []byte(marker)) {
			t.Errorf("output contains %q", marker)
		}
	}
	for _, c := range cases {
		for _, l := range strings.Split(c.content, "\n") {
			l = strings.TrimSpace(l)
			if len(l) >= 16 && !strings.HasPrefix(l, "-----") && !strings.Contains(l, " ") && bytes.Contains(out, []byte(l)) {
				t.Errorf("%s: output contains key body line %q", c.file, l)
			}
		}
	}
	if bytes.Contains(out, []byte(edLine[:32])) {
		t.Error("output contains SSH public key base64")
	}
}
