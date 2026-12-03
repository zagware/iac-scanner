// Command zagware-cryptoscan-go inventories the cryptography in a source tree
// for the Zagware scanner's CBOM engine: Go source (detector "zagware:go") and
// standalone key files (detector "zagware:keys"). It reads attacker-authored
// trees, so it never follows symlinks, reads only regular files up to 1 MiB,
// never executes or type-checks the code, and emits nothing from a scanned
// file except the short symbol/format string in "evidence" -- never source
// text, key bytes, comments or fingerprints.
//
// Usage: zagware-cryptoscan-go -root <dir> [-skip <relpath>]... [-stats <path>] [-version]
//
// stdout is a JSON array of detections sorted by (file_path, line, rule_id).
// Exit status is 0 on success, including when individual files could not be
// parsed (they are counted in one stderr summary line); non-zero only for
// fatal errors such as a bad root or a failed write.
//
// -stats <path> also writes {"files_seen": N, "not_inspected": [{"path": ...,
// "reason": ...}]} to path: N regular files considered, and every Go source
// (.go) the binary declined, sorted by path -- "too-large" (over 1 MiB),
// "parse-error" (go/parser rejects it) or "unreadable" (open or read
// failed). Other declined files are only counted in the stderr summary.
// Paths are root-relative POSIX paths in the same form as detection file_path.
package main

import (
	"bufio"
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// version is set at build time: -ldflags "-X main.version=<scanner version>".
var version = "dev"

const maxFileSize = 1 << 20

// Detection is the shared detector contract (docs/specs/cbom.md §4, sans
// classification). Classification is the scanner's job, not ours.
type Detection struct {
	AssetType    string `json:"asset_type"`
	Primitive    string `json:"primitive"`
	Family       string `json:"family"`
	Parameter    string `json:"parameter"`
	Mode         string `json:"mode"`
	OID          string `json:"oid"`
	FilePath     string `json:"file_path"`
	Line         int    `json:"line"`
	RuleID       string `json:"rule_id"`
	Evidence     string `json:"evidence"`
	Detector     string `json:"detector"`
	MaterialType string `json:"material_type,omitempty"`
	// Context is "non-security" for an MD5/SHA-1 hash whose value only feeds
	// cache/ETag/checksum/dedupe sinks (heuristic, context.go); else absent.
	Context string `json:"context,omitempty"`
}

type stats struct {
	seen          int // regular files considered (read or declined)
	files         int // regular files read
	parseErrors   int // Go files that did not parse
	oversize      int // files over maxFileSize
	unreadable    int // entries that could not be listed, opened or read
	encryptedKeys int // PEM keys whose algorithm is unreadable without the passphrase
	badKeys       int // PEM/SSH key blocks that did not parse or use an unknown algorithm
	declined      []notInspected
}

const (
	reasonTooLarge   = "too-large"
	reasonParseError = "parse-error"
	reasonUnreadable = "unreadable"
)

// notInspected is one -stats entry: a file the binary declined to inspect.
type notInspected struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// decline records a file for -stats. Only Go sources are listed: other files
// over the cap are overwhelmingly binaries, images and lock files (they are
// still counted in the summary).
func (st *stats) decline(rel, reason string) {
	if strings.HasSuffix(rel, ".go") {
		st.declined = append(st.declined, notInspected{rel, reason})
	}
}

// writeStats writes the -stats JSON object to p.
func writeStats(p string, st *stats) error {
	declined := st.declined
	if declined == nil {
		declined = []notInspected{}
	}
	slices.SortFunc(declined, func(a, b notInspected) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Reason, b.Reason))
	})
	data, err := json.Marshal(struct {
		FilesSeen    int            `json:"files_seen"`
		NotInspected []notInspected `json:"not_inspected"`
	}{st.seen, declined})
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(data, '\n'), 0o644)
}

type skipList []string

func (s *skipList) String() string     { return strings.Join(*s, ",") }
func (s *skipList) Set(v string) error { *s = append(*s, v); return nil }

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("zagware-cryptoscan-go", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("root", "", "directory to scan (required)")
	var skips skipList
	flags.Var(&skips, "skip", "root-relative path prefix (directory or file) to skip; repeatable")
	showVersion := flags.Bool("version", false, "print the version and exit")
	statsPath := flags.String("stats", "", "also write files_seen and the declined .go files (not_inspected) as JSON to this path")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, version)
		return 0
	}
	if *root == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: zagware-cryptoscan-go -root <dir> [-skip <relpath>]... [-stats <path>] [-version]")
		return 2
	}
	rules, err := loadRules(rulesJSON)
	if err != nil {
		fmt.Fprintf(stderr, "zagware-cryptoscan-go: %v\n", err)
		return 1
	}
	dets, st, err := scanTree(*root, skips, rules)
	if err != nil {
		fmt.Fprintf(stderr, "zagware-cryptoscan-go: %v\n", err)
		return 1
	}
	w := bufio.NewWriter(stdout)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(dets); err != nil {
		fmt.Fprintf(stderr, "zagware-cryptoscan-go: writing output: %v\n", err)
		return 1
	}
	if err := w.Flush(); err != nil {
		fmt.Fprintf(stderr, "zagware-cryptoscan-go: writing output: %v\n", err)
		return 1
	}
	if *statsPath != "" {
		if err := writeStats(*statsPath, &st); err != nil {
			fmt.Fprintf(stderr, "zagware-cryptoscan-go: writing stats: %v\n", err)
			return 1
		}
	}
	fmt.Fprintf(stderr, "zagware-cryptoscan-go: %d files, %d detections; skipped %d unparseable Go files, "+
		"%d files over 1 MiB, %d unreadable entries, %d encrypted keys, %d unparseable keys\n",
		st.files, len(dets), st.parseErrors, st.oversize, st.unreadable, st.encryptedKeys, st.badKeys)
	return 0
}

// normSkips turns -skip values into clean root-relative POSIX prefixes.
func normSkips(skips []string) []string {
	out := make([]string, 0, len(skips))
	for _, s := range skips {
		s = filepath.ToSlash(s)
		for strings.HasPrefix(s, "./") {
			s = s[2:]
		}
		if s = strings.Trim(s, "/"); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func skipped(rel string, skips []string) bool {
	for _, s := range skips {
		if rel == s || strings.HasPrefix(rel, s+"/") || s == "." {
			return true
		}
	}
	return false
}

// scanTree walks root without following symlinks and runs both detectors on
// every regular file. Only an unusable root is an error.
func scanTree(root string, skipArgs []string, rules *Rules) ([]Detection, stats, error) {
	var st stats
	// The root itself is the caller's choice and may be a symlink; nothing
	// below it is followed.
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, st, fmt.Errorf("bad root: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return nil, st, fmt.Errorf("bad root: %w", err)
	}
	if !info.IsDir() {
		return nil, st, fmt.Errorf("bad root: %s is not a directory", root)
	}
	skips := normSkips(skipArgs)
	dets := []Detection{}
	err = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == resolved {
				return err
			}
			st.unreadable++
			if rel, rerr := filepath.Rel(resolved, p); rerr == nil {
				st.decline(filepath.ToSlash(rel), reasonUnreadable)
			}
			return nil
		}
		if p == resolved {
			return nil
		}
		rel, err := filepath.Rel(resolved, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if d.Name() == ".git" || skipped(rel, skips) {
				return fs.SkipDir
			}
			return nil
		}
		// Symlinks, devices, sockets and FIFOs are never opened.
		if !d.Type().IsRegular() || skipped(rel, skips) {
			return nil
		}
		st.seen++
		data, ok := readRegular(p, rel, &st)
		if !ok {
			return nil
		}
		st.files++
		if strings.HasSuffix(rel, ".go") {
			dets = append(dets, scanGoSource(rel, data, rules, &st)...)
		}
		dets = append(dets, scanKeyMaterial(rel, data, rules, &st)...)
		return nil
	})
	if err != nil {
		return nil, st, fmt.Errorf("walking root: %w", err)
	}
	slices.SortFunc(dets, compareDetections)
	dets = slices.Compact(dets)
	return dets, st, nil
}

func compareDetections(a, b Detection) int {
	return cmp.Or(
		cmp.Compare(a.FilePath, b.FilePath),
		cmp.Compare(a.Line, b.Line),
		cmp.Compare(a.RuleID, b.RuleID),
		cmp.Compare(a.Family, b.Family),
		cmp.Compare(a.Parameter, b.Parameter),
		cmp.Compare(a.Mode, b.Mode),
		cmp.Compare(a.Evidence, b.Evidence),
	)
}

// readRegular opens p without following a symlink, or blocking on a FIFO,
// swapped in after the walk listed it, re-checks that it is a regular file,
// and reads at most maxFileSize bytes.
func readRegular(p, rel string, st *stats) ([]byte, bool) {
	f, err := os.OpenFile(p, os.O_RDONLY|openFlags, 0)
	if err != nil {
		st.unreadable++
		st.decline(rel, reasonUnreadable)
		return nil, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		st.unreadable++
		st.decline(rel, reasonUnreadable)
		return nil, false
	}
	if !info.Mode().IsRegular() {
		st.unreadable++
		return nil, false
	}
	if info.Size() > maxFileSize {
		st.oversize++
		st.decline(rel, reasonTooLarge)
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		st.unreadable++
		st.decline(rel, reasonUnreadable)
		return nil, false
	}
	if len(data) > maxFileSize {
		st.oversize++
		st.decline(rel, reasonTooLarge)
		return nil, false
	}
	return data, true
}
