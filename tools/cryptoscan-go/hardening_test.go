package main

import (
	"bytes"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func mustRSAPEM(t *testing.T) []byte {
	t.Helper()
	k, err := rsa.GenerateKey(crand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	return pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k))
}

// Each name is used k times in the next one's fmt.Sprintf: without
// memoisation flow visits k^hops uses (QS-02).
func fanOutChain(k, hops int, sink string) string {
	var b strings.Builder
	b.WriteString("func f(x []byte) {\n\tv0 := md5.Sum(x)\n")
	for i := range hops {
		b.WriteString("\tv" + strconv.Itoa(i+1) + " := fmt.Sprintf(\"" + strings.Repeat("%x", k) + "\"")
		for range k {
			b.WriteString(", v" + strconv.Itoa(i))
		}
		b.WriteString(")\n")
	}
	b.WriteString("\t" + sink + " := v" + strconv.Itoa(hops) + "\n\t_ = " + sink + "\n}\n")
	return b.String()
}

func TestFlowFanOutIsLinear(t *testing.T) {
	for _, tc := range []struct {
		hops int
		want string
	}{{6, contextNonSecurity}, {8, ""}} {
		start := time.Now()
		got, _ := contexts(t, fanOutChain(20, tc.hops, "etag"))
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("k=20, %d hops took %v", tc.hops, d)
		}
		for line, ctx := range got {
			if ctx != tc.want {
				t.Errorf("%d hops, line %d: context %q, want %q", tc.hops, line, ctx, tc.want)
			}
		}
	}
}

func TestCredentialVeto(t *testing.T) {
	for _, body := range []string{
		"func checksum(p string) string { return fmt.Sprintf(\"%x\", md5.Sum([]byte(p))) }",
		"func cacheKey(path string) string { return hex.EncodeToString(md5.New().Sum(nil)) }",
		"func f(b []byte) { h := md5.New(); h.Write(b); etag := hex.EncodeToString(h.Sum(nil)); _ = etag }",
	} {
		got, _ := contexts(t, body)
		for line, ctx := range got {
			if ctx != contextNonSecurity {
				t.Errorf("line %d: context %q, want non-security in:\n%s", line, ctx, body)
			}
		}
	}
	for _, body := range []string{
		"func cacheKey(password string) string { return fmt.Sprintf(\"%x\", md5.Sum([]byte(password))) }",
		"func checksum(p string) string { return fmt.Sprintf(\"%x\", md5.Sum([]byte(p.Password))) }",
		"func f(apiKey string) { etag := md5.Sum([]byte(apiKey)); _ = etag }",
		"func f(userTokens []byte) { etag := md5.Sum(userTokens); _ = etag }",
		"func f(s string) { b := []byte(s + sessionID); etag := md5.Sum(b); _ = etag }",
		"func f(token string) { h := md5.New(); h.Write([]byte(token)); etag := hex.EncodeToString(h.Sum(nil)); _ = etag }",
		"func f(r R) { h := sha1.New(); io.Copy(h, r.privKey); r.Checksum = h.Sum(nil) }",
		"func signRequest(b []byte) string { cacheKey := fmt.Sprintf(\"%x\", sha1.Sum(b)); return cacheKey }",
		"func (c *C) hashPassword(b []byte) { etag := md5.Sum(b); _ = etag }",
		"func checksum(otp string) string { return fmt.Sprintf(\"%x\", md5.Sum([]byte(otp))) }",
	} {
		got, _ := contexts(t, body)
		for line, ctx := range got {
			if ctx != "" {
				t.Errorf("line %d: context %q, want none in:\n%s", line, ctx, body)
			}
		}
	}
}

func TestCredentialName(t *testing.T) {
	for name, want := range map[string]bool{
		"password": true, "userPassword": true, "api_key": true, "APIKey": true, "privKey": true,
		"credentials": true, "creds": true, "sessionID": true, "PIN": true, "signingKey": true,
		"cacheKey": false, "key": false, "path": false, "spinner": false, "design": false, "p": false,
	} {
		if got := credentialName(name); got != want {
			t.Errorf("credentialName(%q) = %v, want %v", name, got, want)
		}
	}
}

// ~30k BEGIN headers without an END in a 1 MiB file (QS-07): every header
// used to rescan to EOF and count lines from offset 0.
func TestUnterminatedPEMHeadersAreLinear(t *testing.T) {
	hdr := []byte("-----BEGIN RSA PRIVATE KEY-----\n")
	data := bytes.Repeat(hdr, maxFileSize/len(hdr))
	var st stats
	start := time.Now()
	out := scanKeyMaterial("k.pem", data, mustRules(t), &st)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("%d unterminated headers took %v", len(data)/len(hdr), d)
	}
	if len(out) != 0 || st.badKeys != len(data)/len(hdr) {
		t.Errorf("got %d detections, %d bad keys", len(out), st.badKeys)
	}
	// No newlines at all: the header search must not run to EOF each time.
	flat := bytes.Repeat([]byte("-----BEGIN RSA PRIVATE KEY"), maxFileSize/26)
	start = time.Now()
	scanKeyMaterial("k.pem", flat, mustRules(t), &st)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("newline-free headers took %v", d)
	}
}

// A key after many unterminated headers of another type is still found, on
// the right line.
func TestPEMLineAfterUnterminatedHeaders(t *testing.T) {
	src := mustRSAPEM(t)
	data := append(bytes.Repeat([]byte("-----BEGIN EC PRIVATE KEY-----\n"), 1000), src...)
	var st stats
	out := scanKeyMaterial("k.pem", data, mustRules(t), &st)
	if len(out) != 1 || out[0].Line != 1001 {
		t.Fatalf("got %+v", out)
	}
}

// A truncated OpenSSH line (ruby-jwt's spec fixture "ssh-ed25519
// AAAAC3NzaC1lZDI1NTE5AAAAIGb9") names a key type but carries no key, so it
// is not a key; a well-formed one still is.
func TestTruncatedSSHKeyLinesAreNotKeys(t *testing.T) {
	field := func(b []byte) []byte {
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
	}
	whole := base64.StdEncoding.EncodeToString(
		append(field([]byte("ssh-ed25519")), field(bytes.Repeat([]byte{7}, 32))...))
	short := base64.StdEncoding.EncodeToString(
		append(field([]byte("ssh-ed25519")), field([]byte{1, 2})...))
	curveOnly := base64.StdEncoding.EncodeToString(
		append(field([]byte("ecdsa-sha2-nistp256")), field([]byte("nistp256"))...))
	var st stats
	rules := mustRules(t)
	for _, line := range []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb9 user@host",
		"ssh-ed25519 " + short, "ecdsa-sha2-nistp256 " + curveOnly} {
		if out := scanKeyMaterial("spec.rb", []byte(`k = "`+line+`"`+"\n"), rules, &st); len(out) != 0 {
			t.Errorf("%q: got %+v", line, out)
		}
	}
	if out := scanKeyMaterial("id.pub", []byte("ssh-ed25519 "+whole+" me@host\n"), rules, &st); len(out) != 1 ||
		out[0].Parameter != "Ed25519" {
		t.Errorf("well-formed key: got %+v", out)
	}
	// paramiko's tests split a known_hosts key over a Python string's line
	// continuation: cut short, but a key, identified by its type alone.
	if out := scanKeyMaterial("t.py", []byte("k = 'h ssh-ed25519 "+short+"\\\nrest'\n"), rules, &st); len(out) != 1 ||
		out[0].Parameter != "Ed25519" {
		t.Errorf("continued key: got %+v", out)
	}
}

func TestMalformedInputNeverPanics(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	garbage := make([]byte, 64<<10)
	for i := range garbage {
		garbage[i] = byte(rng.UintN(256))
	}
	rules := mustRules(t)
	inputs := [][]byte{
		garbage,
		[]byte("package p\nimport \"crypto/md5\"\nfunc f() { md5.Sum(((((([]byte{"),
		[]byte("package p\nimport \"crypto/md5\"\nfunc f() { x := md5.Sum(b); y := fmt.Sprintf(\"%x\", x, x"),
		[]byte("-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----"),
		[]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\n-----END OPENSSH PRIVATE KEY-----\n"),
		[]byte("ssh-rsa AAAAB3NzaC1yc2EAAAAD\nssh-ed25519 AAAA"),
		append([]byte("-----BEGIN "), garbage...),
	}
	for _, in := range inputs {
		var st stats
		scanGoSource("x.go", in, rules, &st)
		scanKeyMaterial("x.pem", in, rules, &st)
	}
}

func TestStatsFile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "big.go"), md5Source+"//"+strings.Repeat("x", maxFileSize)+"\n")
	writeFile(t, filepath.Join(root, "small.go"), md5Source)
	writeFile(t, filepath.Join(root, "a", "bad.go"), "package x\nfunc f( {\n")
	writeFile(t, filepath.Join(root, "z.key"), "-----BEGIN RSA PRIVATE KEY-----\n")
	// Over the cap: only the Go source is listed; both are counted.
	writeFile(t, filepath.Join(root, "img.png"), strings.Repeat("\x89", 2<<20))
	writeFile(t, filepath.Join(root, "huge.go"), md5Source+"//"+strings.Repeat("x", 2<<20)+"\n")
	statsPath := filepath.Join(t.TempDir(), "stats.json")
	code, dets, out := runCLI(t, "-root", root, "-stats", statsPath)
	if code != 0 || !slices.Equal(paths(dets), []string{"small.go"}) {
		t.Fatalf("exit %d, scanned %v: %s", code, paths(dets), out)
	}
	if !strings.Contains(out, "1 unparseable Go files, 3 files over 1 MiB") {
		t.Fatalf("stderr summary changed: %s", out)
	}
	raw, err := os.ReadFile(statsPath)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		FilesSeen    int            `json:"files_seen"`
		NotInspected []notInspected `json:"not_inspected"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("stats is not JSON: %v: %s", err, raw)
	}
	want := []notInspected{{"a/bad.go", reasonParseError}, {"big.go", reasonTooLarge}, {"huge.go", reasonTooLarge}}
	if got.FilesSeen != 6 || !slices.Equal(got.NotInspected, want) {
		t.Fatalf("stats = %s", raw)
	}
	// Without -stats nothing is written; an empty tree lists nothing.
	empty := t.TempDir()
	if code, _, _ := runCLI(t, "-root", empty, "-stats", statsPath); code != 0 {
		t.Fatalf("exit %d", code)
	}
	raw, _ = os.ReadFile(statsPath)
	if strings.TrimSpace(string(raw)) != `{"files_seen":0,"not_inspected":[]}` {
		t.Fatalf("empty stats = %s", raw)
	}
}
