package main

import (
	"strconv"
	"strings"
	"testing"
)

// contexts scans one Go source (body is placed after a fixed import block)
// and returns line -> context for every MD5/SHA-1 detection, plus all
// detections.
func contexts(t *testing.T, body string) (map[int]string, []Detection) {
	t.Helper()
	src := "package p\n\nimport (\n\t\"crypto/hmac\"\n\t\"crypto/md5\"\n\t\"crypto/sha1\"\n\t\"crypto/sha256\"\n" +
		"\t\"encoding/base64\"\n\t\"encoding/hex\"\n\t\"fmt\"\n\t\"io\"\n)\n\n" +
		"var _, _, _, _, _, _, _, _ = hmac.New, md5.New, sha1.New, sha256.New, base64.StdEncoding, hex.EncodeToString, fmt.Sprintf, io.Copy\n\n" +
		body
	var st stats
	dets := scanGoSource("p.go", []byte(src), mustRules(t), &st)
	if st.parseErrors != 0 {
		t.Fatalf("source did not parse:\n%s", src)
	}
	out := map[int]string{}
	for _, d := range dets {
		if d.Family == "MD5" || d.Family == "SHA-1" {
			if _, dup := out[d.Line]; dup {
				t.Fatalf("two MD5/SHA-1 detections on line %d", d.Line)
			}
			out[d.Line] = d.Context
		}
	}
	if len(out) == 0 {
		t.Fatalf("no MD5/SHA-1 detection in:\n%s", body)
	}
	return out, dets
}

func TestNonSecurityContext(t *testing.T) {
	for _, body := range []string{
		"func f(b []byte) { etag := md5.Sum(b); _ = etag }",
		"func f(b []byte) { etag := md5.Sum(b) }",
		"func f(w W, b []byte) {\n\tetag := md5.Sum(b)\n\tw.Header().Set(\"ETag\", hex.EncodeToString(etag[:]))\n}",
		"func f(w W, b []byte) { w.Header().Set(\"ETag\", fmt.Sprintf(\"%x\", sha1.Sum(b))) }",
		"func f(b []byte) { cacheKey := fmt.Sprintf(\"%x\", sha1.Sum(b)); _ = cacheKey }",
		"func f(b []byte) {\n\th := md5.New()\n\th.Write(b)\n\tetag := hex.EncodeToString(h.Sum(nil))\n\t_ = etag\n}",
		"func f(r R) error {\n\th := sha1.New()\n\tif _, err := io.Copy(h, r); err != nil {\n\t\treturn err\n\t}\n\tr.Checksum = h.Sum(nil)\n\treturn nil\n}",
		"func f(b []byte) R { return R{ETag: base64.StdEncoding.EncodeToString(md5.New().Sum(nil))} }",
		"func f(b []byte) { m := map[string]string{\"ETag\": hex.EncodeToString(md5.New().Sum(nil))}; _ = m }",
		"func f(b []byte) { headers[\"Cache-Key\"] = hex.EncodeToString(md5.New().Sum(nil)) }",
		"func f(b []byte) { seenChecksums[md5.Sum(b)] = true }",
		"func f(b []byte) bool { _, ok := dedupe[sha1.Sum(b)]; return ok }",
		"func f(b []byte) { s := sha1.Sum(b); v, ok := pageCache.Get(s); pageCache.Add(s, v); _ = ok }",
		"func cacheKey(b []byte) string { return hex.EncodeToString(md5.New().Sum(nil)) }",
		"func (r *R) ETag() [16]byte { return md5.Sum(r.body) }",
		"var fileChecksum = md5.Sum([]byte(\"x\"))",
		"func f(b []byte) { var etag = md5.Sum(b); _ = etag }",
	} {
		got, _ := contexts(t, body)
		for line, ctx := range got {
			if ctx != contextNonSecurity {
				t.Errorf("line %d: context %q, want non-security in:\n%s", line, ctx, body)
			}
		}
	}
}

func TestNoNonSecurityContext(t *testing.T) {
	for _, body := range []string{
		"func f(pw []byte) { h := md5.Sum(pw); check(h) }",
		"func f(b []byte) { md5.Sum(b) }",
		"func f(b []byte) { x := md5.Sum(b); _ = x }",
		"func f(b []byte) { _ = md5.Sum(b) }",
		// mixed flows
		"func f(b, s []byte) bool { etag := md5.Sum(b); return etag == s }",
		"func f(b []byte) bool { etag := md5.Sum(b); if etag[0] == 0 { return true }; return false }",
		"func f(k, b []byte) { d := md5.Sum(b); cache[k] = d; hmac.New(sha256.New, d[:]) }",
		"func f(b []byte) [16]byte { d := sha1.Sum(b); r.ETag = d; return d }",
		"func f(b []byte) { etag := md5.Sum(b); etag = other; use(etag) }",
		"func f(etag [16]byte, b []byte) { etag = md5.Sum(b) }",
		"func f(b []byte) { etag = md5.Sum(b) }",
		"func f(b []byte) { etag := md5.Sum(b); p := &etag; use(p) }",
		"func f(b []byte) { h := md5.New(); h.Write(b) }",
		"func f(b []byte) { h := md5.New(); h.Write(b); store(h) }",
		"func f(b []byte) { h := md5.New(); etag := h.Sum(b); _ = etag }",
		// security-looking names veto the sink words
		"func f(pw []byte) { cachedPasswordChecksum := md5.Sum(pw); _ = cachedPasswordChecksum }",
		"func f(s []byte) { cacheToken := sha1.Sum(s); _ = cacheToken }",
		// non-matching sinks
		"func f(b []byte) { r.Digest = md5.Sum(b) }",
		"func f(w W, b []byte) { w.Header().Set(\"X-Signature\", hex.EncodeToString(md5.New().Sum(nil))) }",
		"func f(b []byte) R { return R{Sig: md5.Sum(b)} }",
		"func verify(b []byte) [16]byte { return md5.Sum(b) }",
		"func f(b []byte) { etag := func() [16]byte { return md5.Sum(b) }; _ = etag }",
		"func f(b []byte) { putETag(md5.Sum(b)) }",
		"func f(b []byte) { cacheKey := fmt.Sprintf(fmtString, sha1.Sum(b)); _ = cacheKey }",
		"func f(b []byte) { cacheKey := hex.EncodeToString(md5.New().Sum(nil)[:4]); _ = cacheKey }",
		"func f(b []byte) { store.Get(md5.Sum(b)) }",
		"var x = md5.Sum([]byte(\"x\"))",
	} {
		got, _ := contexts(t, body)
		for line, ctx := range got {
			if ctx != "" {
				t.Errorf("line %d: context %q, want none in:\n%s", line, ctx, body)
			}
		}
	}
}

// HMAC-MD5 and other families never carry the key, and it stays absent from
// the JSON when it does not apply.
func TestContextOnlyForMD5AndSHA1Hashes(t *testing.T) {
	_, dets := contexts(t, "func f(k, b []byte) {\n\tetag := hmac.New(md5.New, k)\n\t_ = etag\n"+
		"\tcacheKey := sha256.Sum256(b)\n\t_ = cacheKey\n\tchecksum := md5.Sum(b)\n\t_ = checksum\n}\n")
	seen := 0
	for _, d := range dets {
		if d.Family == "MD5" && d.RuleID == "ZCB-GO-0001" {
			seen++
			if d.Context != contextNonSecurity {
				t.Errorf("md5.Sum into checksum: context %q", d.Context)
			}
			continue
		}
		if d.Context != "" {
			t.Errorf("%+v: unexpected context", d)
		}
	}
	if seen != 1 {
		t.Fatalf("md5 detections = %d, want 1: %+v", seen, dets)
	}
}

func TestSinkName(t *testing.T) {
	for name, want := range map[string]bool{
		"etag": true, "ETag": true, "Etag": true, "e_tag": true, "cacheKey": true, "CACHE_KEY": true,
		"md5Checksum": true, "CheckSum": true, "dedupeKey": true, "dedup": true, "checksums": true,
		"Cache-Control": true, "HTTPCacheKey": true,
		"cached": false, "cachepassword": false, "cachePassword": false, "digest": false,
		"etagSignature": false, strings.Repeat("x", 200) + "ETag": false, "": false,
	} {
		if got := sinkName(name); got != want {
			t.Errorf("sinkName(%q) = %v, want %v", name, got, want)
		}
	}
}

// A long single-declaration chain stops at the depth limit (no context).
func TestFlowIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("func f(x []byte) {\n\tv0 := md5.Sum(x)\n")
	for i := range 20 {
		b.WriteString("\tv" + strconv.Itoa(i+1) + " := v" + strconv.Itoa(i) + "\n")
	}
	b.WriteString("\tetag := v20\n\t_ = etag\n}\n")
	got, _ := contexts(t, b.String())
	for line, ctx := range got {
		if ctx != "" {
			t.Errorf("line %d: context %q past the depth limit", line, ctx)
		}
	}
	got, _ = contexts(t, "func f(x []byte) {\n\tv0 := md5.Sum(x)\n\tv1 := v0\n\tetag := v1\n\t_ = etag\n}\n")
	for line, ctx := range got {
		if ctx != contextNonSecurity {
			t.Errorf("line %d: context %q, want non-security", line, ctx)
		}
	}
}
