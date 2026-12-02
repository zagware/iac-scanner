package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const md5Source = "package x\n\nimport \"crypto/md5\"\n\nfunc f() { md5.New() }\n"

func writeFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runCLI(t *testing.T, args ...string) (int, []Detection, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	var dets []Detection
	if code == 0 && !slices.Contains(args, "-version") {
		if err := json.Unmarshal(stdout.Bytes(), &dets); err != nil {
			t.Fatalf("stdout is not a JSON array: %v", err)
		}
		if dets == nil {
			t.Fatalf("stdout must be a JSON array, got %q", stdout.String())
		}
	}
	return code, dets, stdout.String() + stderr.String()
}

func paths(dets []Detection) []string {
	var out []string
	for _, d := range dets {
		out = append(out, d.FilePath)
	}
	return slices.Compact(out)
}

func TestSymlinksAreNeverFollowed(t *testing.T) {
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "evil.go"), md5Source)
	writeFile(t, filepath.Join(outside, "dir", "evil.go"), md5Source)
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "real.go"), md5Source)
	if err := os.Symlink(filepath.Join(outside, "evil.go"), filepath.Join(root, "link.go")); err != nil {
		t.Skip("symlinks unsupported:", err)
	}
	if err := os.Symlink(filepath.Join(outside, "dir"), filepath.Join(root, "linkdir")); err != nil {
		t.Fatal(err)
	}
	code, dets, _ := runCLI(t, "-root", root)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := paths(dets); !slices.Equal(got, []string{"real.go"}) {
		t.Fatalf("scanned %v, want only real.go", got)
	}
}

func TestSkipPrefixesAndGitDir(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"keep.go", "vendor/a.go", "vendorx/b.go", "skipme.go", "deep/x/y.go", ".git/hooks/h.go", "sub/.git/c.go"} {
		writeFile(t, filepath.Join(root, p), md5Source)
	}
	code, dets, _ := runCLI(t, "-root", root, "-skip", "vendor/", "-skip", "./skipme.go", "-skip", "deep/x")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	// "vendor" must not swallow "vendorx"; .git is skipped at any depth.
	if got := paths(dets); !slices.Equal(got, []string{"keep.go", "vendorx/b.go"}) {
		t.Fatalf("scanned %v", got)
	}
}

func TestOversizeFilesAreSkipped(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "big.go"), md5Source+"//"+strings.Repeat("x", maxFileSize)+"\n")
	writeFile(t, filepath.Join(root, "small.go"), md5Source)
	code, dets, out := runCLI(t, "-root", root)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := paths(dets); !slices.Equal(got, []string{"small.go"}) {
		t.Fatalf("scanned %v", got)
	}
	if !strings.Contains(out, "1 files over 1 MiB") {
		t.Fatalf("summary does not count the oversize file: %s", out)
	}
}

func TestParseErrorsAreCountedNotFatalNorEchoed(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "bad.go"), "package x\nimport \"crypto/md5\"\nfunc f( { md5.New() } // UNIQUE-SOURCE-TEXT\n")
	writeFile(t, filepath.Join(root, "good.go"), md5Source)
	code, dets, out := runCLI(t, "-root", root)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := paths(dets); !slices.Equal(got, []string{"good.go"}) {
		t.Fatalf("scanned %v", got)
	}
	if !strings.Contains(out, "1 unparseable Go files") || strings.Contains(out, "UNIQUE-SOURCE-TEXT") || strings.Contains(out, "bad.go") {
		t.Fatalf("summary must count the parse error without naming or echoing it: %s", out)
	}
}

func TestOutputIsSortedAndEmptyTreeIsEmptyArray(t *testing.T) {
	root := t.TempDir()
	code, dets, out := runCLI(t, "-root", root)
	if code != 0 || len(dets) != 0 || !strings.HasPrefix(out, "[]") {
		t.Fatalf("empty tree: exit %d, output %q", code, out)
	}
	writeFile(t, filepath.Join(root, "b.go"), md5Source)
	writeFile(t, filepath.Join(root, "a.go"), "package x\n\nimport (\n\t\"crypto/md5\"\n\t\"crypto/sha1\"\n)\n\nfunc f() {\n\tsha1.New()\n\tmd5.New(); sha1.New()\n}\n")
	_, dets, _ = runCLI(t, "-root", root)
	var got []string
	for _, d := range dets {
		got = append(got, d.FilePath+":"+strconv.Itoa(d.Line)+":"+d.RuleID)
	}
	want := []string{"a.go:9:ZCB-GO-0002", "a.go:10:ZCB-GO-0001", "a.go:10:ZCB-GO-0002", "b.go:5:ZCB-GO-0001"}
	if !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
}

func TestExitCodes(t *testing.T) {
	if code, _, _ := runCLI(t, "-root", filepath.Join(t.TempDir(), "missing")); code != 1 {
		t.Errorf("missing root: exit %d, want 1", code)
	}
	file := filepath.Join(t.TempDir(), "f.go")
	writeFile(t, file, md5Source)
	if code, _, _ := runCLI(t, "-root", file); code != 1 {
		t.Errorf("file as root: exit %d, want 1", code)
	}
	if code, _, _ := runCLI(t); code != 2 {
		t.Errorf("no -root: exit %d, want 2", code)
	}
	code, _, out := runCLI(t, "-version")
	if code != 0 || strings.TrimSpace(out) != version {
		t.Errorf("-version: exit %d, output %q", code, out)
	}
}
