package main

import (
	"go/ast"
	"go/token"
	"strconv"
)

// Non-security context heuristic (docs/specs/cbom.md §7 Phase 4). An MD5 or
// SHA-1 hash call is marked "context": "non-security" when its value
// provably flows only into cache / ETag / checksum / dedupe sinks. It is a
// heuristic and deliberately conservative: anything not listed below means
// "no context".
//
// The value of the call is followed through: x[:] (full slice), h.Sum(nil)
// on a hasher, hex.EncodeToString(v), base64.<Std|URL|RawStd|RawURL>Encoding
// .EncodeToString(v) and fmt.Sprintf("<literal>", ..., v, ...). It must reach
// at least one sink and nothing else. Sinks:
//   - assignment to a field named like a sink (x.ETag = v);
//   - assignment to an index with a sink-named string key (m["ETag"] = v) or
//     a sink-named container (cache[k] = v);
//   - a composite-literal element under a sink-named field or string key
//     (Resp{ETag: v}, map[string]string{"ETag": v});
//   - the value of x.Set/Add("<sink key>", v) (w.Header().Set("ETag", v));
//   - use as the index of a sink-named container (seenChecksums[v]) or as an
//     argument of its Get/Set/Add/Delete/Remove/Contains/Load/Store/
//     LoadOrStore method (cache.Get(v));
//   - return from a sink-named function (func cacheKey(...)); never a closure.
//
// Assignment to a local name (x := v, var x = v) follows the name: within
// its top-level function it must be declared exactly once (no plain
// re-assignment, parameter, range variable, ++/--, address-of, or other
// binding) and every use must itself flow only into sinks or be discarded
// (_ = x); a hasher may also be fed by h.Write/h.WriteString/io.Copy/
// io.CopyN/io.CopyBuffer/io.WriteString calls whose results are discarded or
// assigned. A sink-named
// name is a sink itself (unused is fine); any other needs at least one use
// reaching a sink. A package-level var is a sink only when sink-named (its
// uses in other declarations are not visible).
//
// Names match when one of their words (split on non-alphanumerics, camelCase
// and digit boundaries; two adjacent words may join, so ETag is "etag"; a
// plural "s" is ignored) is cache/etag/checksum/dedup/dedupe and none is a
// veto word (password, secret, token, signature, auth, salt, hmac, ...).
//
// Credential veto: no context at all when the hash input looks like a
// credential -- an identifier in the hash call's arguments, in the arguments
// of h.Write/h.WriteString/io.Copy... feeding the hasher, or in the single
// value a local name in them was bound to (followed up to maxFlowDepth
// hops), or the enclosing top-level function's name, contains a veto word.
// "key" alone is not one (cacheKey is the canonical non-security name).

const contextNonSecurity = "non-security"

const (
	flowReject = iota
	flowNeutral
	flowSink
)

const maxFlowDepth = 8

var (
	sinkWords = map[string]bool{"cache": true, "etag": true, "checksum": true, "dedup": true, "dedupe": true}
	vetoWords = map[string]bool{
		"password": true, "passwd": true, "pwd": true, "passphrase": true, "pass": true, "secret": true,
		"token": true, "credential": true, "creds": true, "cred": true, "auth": true, "session": true,
		"private": true, "privkey": true, "apikey": true, "otp": true, "pin": true, "signature": true,
		"sig": true, "sign": true, "signing": true, "hmac": true, "nonce": true, "salt": true,
	}
	containerMethods = map[string]bool{
		"Get": true, "Set": true, "Add": true, "Delete": true, "Remove": true, "Contains": true,
		"Load": true, "Store": true, "LoadOrStore": true,
	}
	hashFeeders = map[string]bool{"io.Copy": true, "io.CopyN": true, "io.CopyBuffer": true, "io.WriteString": true}
	base64Encs  = map[string]bool{
		"encoding/base64.StdEncoding": true, "encoding/base64.URLEncoding": true,
		"encoding/base64.RawStdEncoding": true, "encoding/base64.RawURLEncoding": true,
	}
)

func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func identWords(s string) []string {
	var words []string
	start := -1
	for i := range len(s) {
		c := s[i]
		if !isLower(c) && !isUpper(c) && !isDigit(c) {
			if start >= 0 {
				words = append(words, s[start:i])
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
			continue
		}
		prev := s[i-1]
		if isLower(prev) && isUpper(c) || isDigit(prev) != isDigit(c) ||
			isUpper(prev) && isUpper(c) && i+1 < len(s) && isLower(s[i+1]) {
			words = append(words, s[start:i])
			start = i
		}
	}
	if start >= 0 {
		words = append(words, s[start:])
	}
	return words
}

func normWord(w string) string {
	b := []byte(w)
	for i, c := range b {
		if isUpper(c) {
			b[i] = c + 'a' - 'A'
		}
	}
	w = string(b)
	if n := len(w); n > 1 && w[n-1] == 's' && (sinkWords[w[:n-1]] || vetoWords[w[:n-1]]) {
		return w[:n-1]
	}
	return w
}

// sinkName reports whether an identifier or string key names a cache /
// ETag / checksum / dedupe value.
func sinkName(name string) bool {
	if len(name) > 64 {
		return false
	}
	words := identWords(name)
	sink := false
	for i, w := range words {
		w = normWord(w)
		if vetoWords[w] {
			return false
		}
		sink = sink || sinkWords[w]
		if i+1 < len(words) {
			pair := normWord(words[i] + words[i+1])
			if vetoWords[pair] {
				return false
			}
			sink = sink || sinkWords[pair]
		}
	}
	return sink
}

// credentialName reports whether a name contains a veto word (a word or two
// adjacent words joined: apiKey, privKey).
func credentialName(name string) bool {
	words := identWords(name)
	for i, w := range words {
		if vetoWords[normWord(w)] || i+1 < len(words) && vetoWords[normWord(w+words[i+1])] {
			return true
		}
	}
	return false
}

// credentialInput reports whether any identifier in e, or in the single
// value a local name in e was bound to (each name expanded once), is
// credential-named.
func (g *goFile) credentialInput(e ast.Node, depth int, seen map[string]bool) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if found {
			return false
		}
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		if credentialName(id.Name) {
			found = true
			return false
		}
		if depth < maxFlowDepth && g.names != nil && !seen[id.Name] {
			seen[id.Name] = true
			if info := g.names[id.Name]; info != nil && info.def != nil {
				found = g.credentialInput(info.def, depth+1, seen)
			}
		}
		return !found
	})
	return found
}

// credentialArgs applies credentialInput to every argument of c.
func (g *goFile) credentialArgs(c *ast.CallExpr) bool {
	seen := map[string]bool{}
	for _, a := range c.Args {
		if g.credentialInput(a, 0, seen) {
			return true
		}
	}
	return false
}

func stringLit(e ast.Expr) (string, bool) {
	lit, ok := unparen(e).(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING || len(lit.Value) > 66 {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	return s, err == nil
}

// namedSink matches a sink-named identifier or the last name of a selector.
func namedSink(e ast.Expr) bool {
	switch e := unparen(e).(type) {
	case *ast.Ident:
		return sinkName(e.Name)
	case *ast.SelectorExpr:
		return sinkName(e.Sel.Name)
	}
	return false
}

func keySink(e ast.Expr) bool {
	s, ok := stringLit(e)
	return ok && sinkName(s)
}

func isNil(e ast.Expr) bool {
	id, ok := unparen(e).(*ast.Ident)
	return ok && id.Name == "nil"
}

func hasArg(c *ast.CallExpr, e ast.Expr) bool {
	for _, a := range c.Args {
		if a == e {
			return true
		}
	}
	return false
}

type nameInfo struct {
	stores int
	def    ast.Expr // the value of its single x := v / var x = v, if any
	uses   []*ast.Ident
	bad    bool
}

type nameDepth struct {
	name  string
	depth int
}

// nonSecurity reports whether the hash call c is used only as a cache / ETag
// / checksum / dedupe value (see the file comment).
func (g *goFile) nonSecurity(c *ast.CallExpr) bool {
	if g.parents == nil {
		g.parents = map[ast.Node]ast.Node{}
		var stack []ast.Node
		ast.Inspect(g.decl, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			if len(stack) > 0 {
				g.parents[n] = stack[len(stack)-1]
			}
			stack = append(stack, n)
			return true
		})
	}
	if fd, ok := g.decl.(*ast.FuncDecl); ok {
		if credentialName(fd.Name.Name) {
			return false
		}
		if g.names == nil {
			g.names = g.nameIndex()
		}
	}
	if g.credentialArgs(c) {
		return false
	}
	return g.flow(c, 0) == flowSink
}

// discarded reports whether a call's results (byte counts and errors for
// the hash feeders) go nowhere that matters: a statement or an assignment.
func (g *goFile) discarded(c *ast.CallExpr) bool {
	switch p := g.parents[c].(type) {
	case *ast.ExprStmt:
		return true
	case *ast.AssignStmt:
		return len(p.Rhs) == 1 && p.Rhs[0] == c
	}
	return false
}

// encodes reports whether call p only re-encodes its argument e.
func (g *goFile) encodes(p *ast.CallExpr, e ast.Expr) bool {
	switch g.symbol(p.Fun) {
	case "encoding/hex.EncodeToString":
		return len(p.Args) == 1 && p.Args[0] == e
	case "fmt.Sprintf":
		if len(p.Args) < 2 || p.Args[0] == e {
			return false
		}
		_, ok := stringLit(p.Args[0])
		return ok && hasArg(p, e)
	}
	if sel, ok := unparen(p.Fun).(*ast.SelectorExpr); ok && sel.Sel.Name == "EncodeToString" {
		return base64Encs[g.symbol(sel.X)] && len(p.Args) == 1 && p.Args[0] == e
	}
	return false
}

func (g *goFile) flow(e ast.Expr, depth int) int {
	for {
		p := g.parents[e]
		for pe, ok := p.(*ast.ParenExpr); ok; pe, ok = p.(*ast.ParenExpr) {
			e, p = pe, g.parents[pe]
		}
		switch p := p.(type) {
		case *ast.SliceExpr:
			if p.X == e && p.Low == nil && p.High == nil && p.Max == nil {
				e = p
				continue
			}
		case *ast.SelectorExpr:
			call, ok := g.parents[p].(*ast.CallExpr)
			if !ok || call.Fun != p {
				return flowReject
			}
			switch p.Sel.Name {
			case "Sum":
				if len(call.Args) == 1 && isNil(call.Args[0]) {
					e = call
					continue
				}
			case "Write", "WriteString":
				if _, ok := e.(*ast.Ident); ok && g.discarded(call) {
					if g.credentialArgs(call) {
						return flowReject
					}
					return flowNeutral
				}
			}
		case *ast.CallExpr:
			if !hasArg(p, e) {
				return flowReject
			}
			if g.encodes(p, e) {
				e = p
				continue
			}
			if _, ok := e.(*ast.Ident); ok && hashFeeders[g.symbol(p.Fun)] && p.Args[0] == e && g.discarded(p) {
				if g.credentialArgs(p) {
					return flowReject
				}
				return flowNeutral
			}
			sel, ok := unparen(p.Fun).(*ast.SelectorExpr)
			if !ok {
				return flowReject
			}
			if (sel.Sel.Name == "Set" || sel.Sel.Name == "Add") && len(p.Args) == 2 && p.Args[1] == e && keySink(p.Args[0]) {
				return flowSink
			}
			if containerMethods[sel.Sel.Name] && namedSink(sel.X) {
				return flowSink
			}
		case *ast.IndexExpr:
			if p.Index == e && namedSink(p.X) {
				return flowSink
			}
		case *ast.KeyValueExpr:
			if _, ok := g.parents[p].(*ast.CompositeLit); ok && p.Value == e {
				if id, ok := p.Key.(*ast.Ident); ok && sinkName(id.Name) || keySink(p.Key) {
					return flowSink
				}
			}
		case *ast.ReturnStmt:
			for n := g.parents[p]; n != nil; n = g.parents[n] {
				switch f := n.(type) {
				case *ast.FuncLit:
					return flowReject
				case *ast.FuncDecl:
					if sinkName(f.Name.Name) {
						return flowSink
					}
					return flowReject
				}
			}
		case *ast.AssignStmt:
			if (p.Tok != token.DEFINE && p.Tok != token.ASSIGN) || len(p.Lhs) != len(p.Rhs) {
				return flowReject
			}
			for i, r := range p.Rhs {
				if r == e {
					return g.target(p.Lhs[i], depth)
				}
			}
		case *ast.ValueSpec:
			if len(p.Names) != len(p.Values) {
				return flowReject
			}
			for i, v := range p.Values {
				if v == e {
					return g.name(p.Names[i], depth)
				}
			}
		}
		return flowReject
	}
}

func (g *goFile) target(t ast.Expr, depth int) int {
	switch t := unparen(t).(type) {
	case *ast.Ident:
		if t.Name == "_" {
			return flowNeutral // discarded: flows nowhere
		}
		return g.name(t, depth)
	case *ast.SelectorExpr:
		if sinkName(t.Sel.Name) {
			return flowSink
		}
	case *ast.IndexExpr:
		if keySink(t.Index) || namedSink(t.X) {
			return flowSink
		}
	}
	return flowReject
}

func (g *goFile) name(id *ast.Ident, depth int) int {
	if id.Name == "_" || depth >= maxFlowDepth {
		return flowReject
	}
	if _, ok := g.decl.(*ast.FuncDecl); !ok {
		if sinkName(id.Name) {
			return flowSink
		}
		return flowReject
	}
	if g.names == nil {
		g.names = g.nameIndex()
	}
	info := g.names[id.Name]
	if info == nil || info.bad || info.stores != 1 {
		return flowReject
	}
	// Every use of a name is followed once per depth: without the memo a
	// name used k times feeding the next name (fmt.Sprintf("%x", v, v, ...))
	// costs k^maxFlowDepth.
	key := nameDepth{id.Name, depth}
	if r, ok := g.memo[key]; ok {
		return r
	}
	r := flowNeutral
	if sinkName(id.Name) {
		r = flowSink
	}
	for _, u := range info.uses {
		f := g.flow(u, depth+1)
		if f == flowReject {
			r = flowReject
			break
		}
		if f == flowSink {
			r = flowSink
		}
	}
	if g.memo == nil {
		g.memo = map[nameDepth]int{}
	}
	g.memo[key] = r
	return r
}

// nameIndex classifies every identifier of the current top-level function:
// declarations (x := v, var x), uses, and anything else that binds or
// mutates a name (which disqualifies it).
func (g *goFile) nameIndex() map[string]*nameInfo {
	idx := map[string]*nameInfo{}
	ast.Inspect(g.decl, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		info := idx[id.Name]
		if info == nil {
			info = &nameInfo{}
			idx[id.Name] = info
		}
		switch p := g.parents[id].(type) {
		case *ast.SelectorExpr:
			if p.Sel == id {
				return true
			}
		case *ast.AssignStmt:
			for i, l := range p.Lhs {
				if l == ast.Expr(id) {
					if p.Tok == token.DEFINE {
						info.stores++
					} else {
						info.bad = true
					}
					if info.def == nil && len(p.Rhs) > 0 {
						info.def = p.Rhs[min(i, len(p.Rhs)-1)]
					}
					return true
				}
			}
		case *ast.ValueSpec:
			for i, nm := range p.Names {
				if nm == id {
					info.stores++
					if info.def == nil && len(p.Values) > 0 {
						info.def = p.Values[min(i, len(p.Values)-1)]
					}
					return true
				}
			}
		case *ast.UnaryExpr:
			if p.Op == token.AND {
				info.bad = true
				return true
			}
		case *ast.KeyValueExpr:
			if p.Key == ast.Expr(id) {
				info.bad = true
				return true
			}
		case *ast.Field, *ast.FuncDecl, *ast.TypeSpec, *ast.RangeStmt, *ast.IncDecStmt,
			*ast.LabeledStmt, *ast.BranchStmt, *ast.ImportSpec:
			info.bad = true
			return true
		}
		info.uses = append(info.uses, id)
		return true
	})
	return idx
}
