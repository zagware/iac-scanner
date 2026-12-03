package main

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"strconv"
	"strings"
)

const keysDetector = "zagware:keys"

// keyInfo is everything a key contributes to a detection: algorithm and size,
// never bytes.
type keyInfo struct {
	family, primitive, parameter, oid string
}

var (
	pemBegin = []byte("-----BEGIN ")
	pemDash  = []byte("-----")
	sshBlob  = []byte("AAAA")
)

// scanKeyMaterial inventories PEM key blocks and OpenSSH public-key lines in
// any file. CERTIFICATE blocks are not ours (theia inventories certificates).
func scanKeyMaterial(rel string, data []byte, r *Rules, st *stats) []Detection {
	var out []Detection
	if bytes.Contains(data, pemBegin) {
		out = scanPEM(rel, data, r, st, out)
	}
	if r.sshLineRule != nil && bytes.Contains(data, sshBlob) {
		out = scanSSHLines(rel, data, r, st, out)
	}
	return out
}

func keyDetection(rel string, line int, k *KeyRule, info keyInfo, evidence string) Detection {
	return Detection{
		AssetType: "related-crypto-material", Primitive: info.primitive, Family: info.family,
		Parameter: info.parameter, OID: info.oid, FilePath: rel, Line: line, RuleID: k.ID,
		Evidence: evidence, Detector: keysDetector, MaterialType: k.MaterialType,
	}
}

// maxPEMHeader bounds the BEGIN line we look at; real key types are short,
// and an unbounded search for its end would rescan a newline-free file.
const maxPEMHeader = 128

// lineCounter turns increasing offsets into line numbers in one pass.
type lineCounter struct {
	data      []byte
	off, line int
}

func (c *lineCounter) at(off int) int {
	if c.line == 0 {
		c.line = 1
	}
	c.line += bytes.Count(c.data[c.off:off], []byte{'\n'})
	c.off = off
	return c.line
}

func scanPEM(rel string, data []byte, r *Rules, st *stats, out []Detection) []Detection {
	lines := lineCounter{data: data}
	// A type whose END marker is missing has none after any later BEGIN
	// either: searching again would rescan to EOF per header.
	noEnd := map[string]bool{}
	for off := 0; off < len(data); {
		i := bytes.Index(data[off:], pemBegin)
		if i < 0 {
			break
		}
		start := off + i
		off = start + len(pemBegin)
		window := data[start:min(len(data), start+maxPEMHeader)]
		eol := bytes.IndexByte(window, '\n')
		if eol < 0 {
			if start+len(window) < len(data) {
				continue
			}
			eol = len(window)
		}
		header := bytes.TrimRight(data[start:start+eol], " \t\r")
		if !bytes.HasSuffix(header, pemDash) || len(header) < len(pemBegin)+len(pemDash) {
			continue
		}
		typ := string(header[len(pemBegin) : len(header)-len(pemDash)])
		rule, known := r.pemRules[typ]
		encrypted := r.encryptedPEM[typ]
		if !known && !encrypted {
			continue
		}
		if noEnd[typ] {
			st.badKeys++
			continue
		}
		endMarker := []byte("-----END " + typ + "-----")
		j := bytes.Index(data[start:], endMarker)
		if j < 0 {
			noEnd[typ] = true
			st.badKeys++
			continue
		}
		end := start + j + len(endMarker)
		off = end
		if encrypted {
			st.encryptedKeys++
			continue
		}
		block, _ := pem.Decode(dedent(data[start:end]))
		if block == nil || block.Type != typ {
			st.badKeys++
			continue
		}
		// RFC 1421 encryption (Proc-Type: 4,ENCRYPTED): the DER is ciphertext.
		if _, ok := block.Headers["DEK-Info"]; ok {
			st.encryptedKeys++
			continue
		}
		info, evidence, ok := parseKeyBlock(rule, block.Bytes, r)
		if !ok {
			st.badKeys++
			continue
		}
		out = append(out, keyDetection(rel, lines.at(start), rule, info, evidence))
	}
	return out
}

// dedent strips per-line indentation and trailing whitespace so a PEM block
// embedded in indented source (a raw string literal, a YAML value) decodes.
func dedent(b []byte) []byte {
	lines := bytes.Split(b, []byte{'\n'})
	for i, l := range lines {
		lines[i] = bytes.Trim(l, " \t\r")
	}
	return append(bytes.Join(lines, []byte{'\n'}), '\n')
}

func parseKeyBlock(k *KeyRule, der []byte, r *Rules) (keyInfo, string, bool) {
	switch k.Format {
	case "pkcs8":
		var p struct {
			Version    int
			Algo       pkix.AlgorithmIdentifier
			PrivateKey []byte
		}
		if _, err := asn1.Unmarshal(der, &p); err != nil {
			return keyInfo{}, "", false
		}
		info, ok := fromAlgorithm(p.Algo, p.PrivateKey, true, r)
		return info, k.Evidence, ok
	case "pkix":
		var p struct {
			Algo      pkix.AlgorithmIdentifier
			PublicKey asn1.BitString
		}
		if _, err := asn1.Unmarshal(der, &p); err != nil {
			return keyInfo{}, "", false
		}
		info, ok := fromAlgorithm(p.Algo, p.PublicKey.RightAlign(), false, r)
		return info, k.Evidence, ok
	case "pkcs1_private", "pkcs1_public", "sec1", "openssl_dsa":
		algo := r.KeyOIDs[k.OID]
		info := keyInfo{family: algo.Family, primitive: algo.Primitive, parameter: algo.Parameter, oid: k.OID}
		var ok bool
		switch k.Format {
		case "pkcs1_private":
			info.parameter, ok = rsaBits(der, true)
		case "pkcs1_public":
			info.parameter, ok = rsaBits(der, false)
		case "sec1":
			var p struct {
				Version    int
				PrivateKey []byte
				Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
			}
			_, err := asn1.Unmarshal(der, &p)
			ok = err == nil
			info.parameter = r.CurveOIDs[p.Curve.String()]
		case "openssl_dsa":
			var p struct {
				Version int
				P       *big.Int
			}
			_, err := asn1.Unmarshal(der, &p)
			ok = err == nil && p.P != nil
			if ok {
				info.parameter = strconv.Itoa(p.P.BitLen())
			}
		}
		return info, k.Evidence, ok
	case "openssh":
		return parseOpenSSHPrivate(k, der, r)
	}
	return keyInfo{}, "", false
}

// fromAlgorithm identifies a PKCS#8 / SubjectPublicKeyInfo key by its
// AlgorithmIdentifier OID; key holds the inner private key (PKCS#8) or the
// public key bits (PKIX). Unknown OIDs are not reported.
func fromAlgorithm(algo pkix.AlgorithmIdentifier, key []byte, private bool, r *Rules) (keyInfo, bool) {
	oid := algo.Algorithm.String()
	a, ok := r.KeyOIDs[oid]
	if !ok {
		return keyInfo{}, false
	}
	info := keyInfo{family: a.Family, primitive: a.Primitive, parameter: a.Parameter, oid: oid}
	switch a.Size {
	case "rsa":
		info.parameter, ok = rsaBits(key, private)
	case "ec":
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(algo.Parameters.FullBytes, &curve); err == nil {
			info.parameter = r.CurveOIDs[curve.String()]
		} else if private {
			// Some encoders leave the curve only in the inner SEC 1 key.
			var p struct {
				Version    int
				PrivateKey []byte
				Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
			}
			if _, err := asn1.Unmarshal(key, &p); err == nil {
				info.parameter = r.CurveOIDs[p.Curve.String()]
			}
		}
	case "dsa", "dh":
		// Dss-Parms {p, q, g} and DHParameter {p, g, ...} both lead with p.
		var p struct{ P *big.Int }
		if _, err := asn1.Unmarshal(algo.Parameters.FullBytes, &p); err == nil && p.P != nil {
			info.parameter = strconv.Itoa(p.P.BitLen())
		}
	}
	return info, ok
}

// rsaBits reads the modulus size from a PKCS#1 RSAPrivateKey or RSAPublicKey
// with encoding/asn1 rather than crypto/x509, which rejects the small and
// unusual keys an inventory most needs to see.
func rsaBits(der []byte, private bool) (string, bool) {
	var n *big.Int
	if private {
		var k struct {
			Version int
			N       *big.Int
		}
		if _, err := asn1.Unmarshal(der, &k); err != nil {
			return "", false
		}
		n = k.N
	} else {
		var k struct{ N *big.Int }
		if _, err := asn1.Unmarshal(der, &k); err != nil {
			return "", false
		}
		n = k.N
	}
	if n == nil || n.Sign() <= 0 {
		return "", false
	}
	return strconv.Itoa(n.BitLen()), true
}

// sshString reads one RFC 4251 string (uint32 length + bytes).
func sshString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// parseSSHPublicBlob identifies an SSH wire-format public key: string type,
// then type-specific fields (RSA: mpint e, mpint n; DSA: mpint p, ...).
func parseSSHPublicBlob(blob []byte, r *Rules) (keyInfo, string, bool) {
	typ, rest, ok := sshString(blob)
	if !ok {
		return keyInfo{}, "", false
	}
	a, ok := r.SSHKeyTypes[string(typ)]
	if !ok {
		return keyInfo{}, "", false
	}
	info := keyInfo{family: a.Family, primitive: a.Primitive, parameter: a.Parameter, oid: a.OID}
	var mp []byte
	switch a.Size {
	case "rsa":
		if _, rest, ok = sshString(rest); !ok { // e
			return keyInfo{}, "", false
		}
		mp, _, ok = sshString(rest) // n
	case "dsa":
		mp, _, ok = sshString(rest) // p
	default:
		ok = sshKeyPresent(string(typ), rest)
	}
	if !ok {
		return keyInfo{}, "", false
	}
	if mp != nil {
		bits := new(big.Int).SetBytes(mp).BitLen()
		if bits == 0 {
			return keyInfo{}, "", false
		}
		info.parameter = strconv.Itoa(bits)
	}
	return info, string(typ), true
}

// sshKeyPresent reports whether an EdDSA or ECDSA blob really carries its
// key after the type: a truncated test fixture ("ssh-ed25519 AAAAC3Nz...IGb9")
// is not a key. Ed25519/Ed448 keys have a fixed length; an ECDSA blob is the
// curve name, then a non-empty point.
func sshKeyPresent(typ string, rest []byte) bool {
	field, rest, ok := sshString(rest)
	if !ok || len(field) == 0 {
		return false
	}
	switch {
	case strings.Contains(typ, "ed25519"):
		return len(field) == 32
	case strings.Contains(typ, "ed448"):
		return len(field) == 57
	case strings.Contains(typ, "ecdsa"):
		point, _, ok := sshString(rest)
		return ok && len(point) > 0
	}
	return true
}

var opensshMagic = []byte("openssh-key-v1\x00")

// parseOpenSSHPrivate reads only the unencrypted header of an openssh-key-v1
// key -- magic, cipher, kdf, kdf options, key count, first public key -- so
// passphrase-protected keys are identified without touching private bytes.
func parseOpenSSHPrivate(k *KeyRule, der []byte, r *Rules) (keyInfo, string, bool) {
	if !bytes.HasPrefix(der, opensshMagic) {
		return keyInfo{}, "", false
	}
	rest := der[len(opensshMagic):]
	var ok bool
	for range 3 { // ciphername, kdfname, kdfoptions
		if _, rest, ok = sshString(rest); !ok {
			return keyInfo{}, "", false
		}
	}
	if len(rest) < 4 || binary.BigEndian.Uint32(rest) < 1 {
		return keyInfo{}, "", false
	}
	pub, _, ok := sshString(rest[4:])
	if !ok {
		return keyInfo{}, "", false
	}
	info, typ, ok := parseSSHPublicBlob(pub, r)
	return info, k.Evidence + " (" + typ + ")", ok
}

// scanSSHLines finds "<type> AAAA..." OpenSSH public keys anywhere on a line
// (authorized_keys options before, a comment after, or inside quotes). The
// comment is never read.
func scanSSHLines(rel string, data []byte, r *Rules, st *stats, out []Detection) []Detection {
	line := 0
	for len(data) > 0 {
		line++
		var l []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			l, data = data[:i], data[i+1:]
		} else {
			l, data = data, nil
		}
		if !bytes.Contains(l, sshBlob) {
			continue
		}
		fields := bytes.Fields(l)
		for i := 0; i+1 < len(fields); i++ {
			typ := bytes.TrimLeft(fields[i], "\"'`")
			if _, ok := r.SSHKeyTypes[string(typ)]; !ok || !bytes.HasPrefix(fields[i+1], sshBlob) {
				continue
			}
			b64 := fields[i+1]
			n := 0
			for n < len(b64) && isBase64(b64[n]) {
				n++
			}
			blob, err := base64.StdEncoding.DecodeString(string(b64[:n]))
			if err != nil {
				st.badKeys++
				break
			}
			info, blobType, ok := parseSSHPublicBlob(blob, r)
			if !ok && n < len(b64) && b64[n] == '\\' {
				// The key continues on the next line of a string literal
				// ("...hr8Q\" + newline): the type is certain, the size not.
				info, blobType, ok = sshBlobHeader(blob, r)
			}
			if !ok || blobType != string(typ) {
				st.badKeys++
				break
			}
			out = append(out, keyDetection(rel, line, r.sshLineRule, info, blobType))
			break
		}
	}
	return out
}

func isBase64(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

// sshBlobHeader identifies a key from the type string alone, for a blob cut
// short by a line continuation. A size read from the cut key would be wrong,
// so RSA and DSA are reported without one; EdDSA and ECDSA types name theirs.
func sshBlobHeader(blob []byte, r *Rules) (keyInfo, string, bool) {
	typ, _, ok := sshString(blob)
	if !ok {
		return keyInfo{}, "", false
	}
	a, ok := r.SSHKeyTypes[string(typ)]
	if !ok {
		return keyInfo{}, "", false
	}
	return keyInfo{family: a.Family, primitive: a.Primitive, parameter: a.Parameter, oid: a.OID}, string(typ), true
}
