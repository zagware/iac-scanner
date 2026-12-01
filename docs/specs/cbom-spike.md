# CBOM Phase 0 spike: findings

| | |
|---|---|
| Spec | `cbom.md` §3 (Phase 0) |
| Date | 2026-12-01 |
| Scanner base | `34614a3` (v3.5.0) |
| Verdict | **GO for Phase 1**, with the spec changes in §7 below |

All measurements are from a macOS x86_64 host (theia built for darwin and linux/amd64 with
`GOTOOLCHAIN=go1.26.10`), plus Docker runs on the pinned `wolfi-base` digest from the
Dockerfile as uid 1000 with `--network none --read-only`. Timings are wall clock from
`/usr/bin/time`.

---

## 1. CBOMkit-theia

### 1.1 Identity and pin

| Question | Answer |
|---|---|
| Canonical repo | `github.com/cbomkit/cbomkit-theia`. `github.com/PQCA/cbomkit-theia` returns **HTTP 301** to it. Module path is `github.com/cbomkit/cbomkit-theia`. |
| Licence | Apache-2.0 |
| Latest tag | `v1.1.2` → `dcd95ac86d1cbe6e867ff3ee059b9ef77bac6a59` (2026-05-13). **Lightweight tag**, so `git/ref/tags/v1.1.2` resolves straight to the commit. No release assets (source build only, the same as KICS). |
| Main at spike time | `baa055c70e0b0791d6c1711158ba43326d28c446` (2026-11-30). 30 commits after `v1.1.2`. No newer tag. |
| Release cadence | v1.0.3 2025-11 → v1.1.0 2026-01 → v1.1.1 2026-03 → v1.1.2 2026-05. No tag in the 6.5 months since. |
| `go.mod` Go | `v1.1.2`: `go 1.26.1`. main: `go 1.26.8`. Both ≤ our `GO_VERSION=1.26.10`, so no second toolchain pin. |

**SUP-15 equivalent works**, with one correction: query `api.github.com/repos/cbomkit/cbomkit-theia/git/ref/tags/${THEIA_VERSION}`.
The `PQCA/` path 301-redirects, and publish.yml's `curl -sS --fail` (no `-L`) fails on a redirect.

### 1.2 Build

`CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/cbomkit/cbomkit-theia/scanner.Version=<tag>" .`

| | v1.1.2 | main (`baa055c`) |
|---|---|---|
| linux/amd64 binary | 28.0 MB, `ELF … statically linked, stripped` | 28.1 MB, static, stripped |
| Cold build (modules uncached) | ~30 s | ~50 s |
| govulncheck `-mode binary`, as pinned | **57** vulns: x/crypto 17, x/net 15, containerd/v2 11, grpc 4, x/text 2, otel 3, klauspost/compress 2, moby/sys/user 1, brotli 1, net/http 1 | **11** vulns: x/net 7, x/crypto 1, klauspost/compress 1, brotli 1, net/http 1 |
| After KICS-style `go get` overrides | **1** (stdlib) | **1** (stdlib) |

Overrides that clear every module finding (verified with govulncheck on the rebuilt binary):
`golang.org/x/net@v0.62.0 golang.org/x/crypto@v0.59.0 github.com/andybalholm/brotli@v1.2.7
github.com/klauspost/compress@v1.20.2`, plus for `v1.1.2` only `github.com/containerd/containerd/v2@v2.4.2
google.golang.org/grpc@latest golang.org/x/text@latest go.opentelemetry.io/otel@latest github.com/moby/sys/user@latest`.
On `v1.1.2` the containerd bump needs `go mod tidy` (or an explicit
`go get github.com/containerd/containerd/v2/pkg/tracing@v2.4.2`). Without it the build fails
with a missing `go.sum` entry for `containerd/log/otel`. The KICS stage only runs `go get`, so
this stage differs from it there. The bumps raise `v1.1.2`'s `go` directive to 1.26.6, which is still ≤ 1.26.10.

**Later finding, from Phase 1 (Grype on the built image):** Grype attributed one more High to
`cbomkit-theia` that govulncheck does not report: GHSA-hfg8-hc9c-6c3h in
`github.com/moby/go-archive` v0.2.0 (fixed in v0.3.0). The Dockerfile now also raises
`github.com/moby/go-archive@v0.3.0`. After that, promote.yml's gate logic finds 0 critical/high
owned by theia, and only GO-2026-6859 remains, at Medium.

Most of the vendored surface (containerd, moby, grpc, otel, go-containerregistry) comes from
the `image` subcommand, which we never call. Compiling it out would mean forking, so it isn't recommended. The
override list is the price.

The remaining finding is **GO-2026-6859 (`net/http`, fixed in go1.26.11)**. It applies to
every Go binary built at `GO_VERSION=1.26.10`, so it already affects KICS and govulncheck too.
That's out of scope here, but the next `GO_VERSION` bump clears it for all three.

**Pin recommendation:** `v1.1.2` + overrides is the only pin that is SUP-15-verifiable today.
The only fix after `v1.1.2` that matters for untrusted input is the FIFO hang (`ddf1675`, see
§1.6). Git cannot carry FIFOs, so only local mode is exposed to it, and there
`ZAGWARE_CBOM_TIMEOUT` → `ScanFailure` contains it. Ask upstream for a `v1.1.3` tag
(main's pseudo-version is already `v1.1.3-0.2026…`) and move to it when it lands, because it needs
four overrides instead of nine.

### 1.3 CLI and output

- `cbomkit-theia dir <path>`. Running with `cwd=path` and target `.` gives repo-relative
  `evidence.occurrences[].location` (e.g. `p256-cert.pem`). That is what the fingerprint needs.
- Output: the **CycloneDX document on stdout**. Logs (logrus) go to stderr.
- **Spec version emitted is `1.7`** (`"$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json"`),
  not 1.6 as its README says. This is the same on `v1.1.2` and main.
- **Exit code is always 0.** `dir` uses cobra `Run`, not `RunE`, and only logs errors. Verified:
  a nonexistent path gives `rc=0`, **empty stdout**, and `level=error msg="Could not scan dir: …"` on stderr.
- Clean scan: `components` and `dependencies` are **`null`**, not `[]`.
- `bom-ref`s are **random UUIDv4 per run**. Cross-references (`algorithmRef`,
  `signatureAlgorithmRef`, `subjectPublicKeyRef`, `cryptoRefArray`) use them, so they only make
  sense inside one document.
- Config: viper reads `$HOME/.cbomkit-theia/config.yaml` and **creates it on first run**. If
  `$HOME` isn't writable (GitHub Actions injects a uid-1001-owned `HOME`, see Dockerfile
  `XDG_CACHE_HOME` note), theia `fmt.Println`s `could not create application folder …` **to
  stdout, ahead of the JSON**. That corrupts the document. Passing `--config <file>` to an
  existing file avoids it (verified as uid 1000 with an unwritable `HOME`: `rc=0`, clean JSON).
- viper `AutomaticEnv` with prefix `THEIA_`: the `-p` flag beats `THEIA_PLUGINS` (verified), but
  other keys (`THEIA_LOG_LEVEL`, `THEIA_IGNORE`, `THEIA_KEYS.MAX_FILE_SIZE`) can be injected from the
  CI environment.
- Per-file read cap: 1 MiB (`keys.max_file_size`), applied in `certificates` and `secrets`.

### 1.4 Plugins

`GetAllPluginConstructors()` holds exactly five plugins. The README's default list (`…,keys,vex`) is stale.
There is **no `keys` plugin**.

| `-p` name | What it emits in `dir` mode | Keep? |
|---|---|---|
| `certificates` | X.509 (PEM/DER/PKCS#7, plus PEM blocks in any file): `certificate`, signature `algorithm`, hash `algorithm`, public-key `algorithm`, public-key `related-crypto-material` with `size` | **yes** |
| `opensslconf` | a `file` component with `theia:openssl:{MinProtocol,CipherString,Groups}` properties, a `protocol` component (`tls`, version), and `algorithm`s from `Ciphersuites` | **yes** |
| `problematicca` | meant to flag known-compromised CAs, but it **can never fire**: its matcher reads `ibm:cryptography:asset-type` / `ibm:cryptography:certificate:issuer` properties that theia's own certificate plugin never sets | no (dead code) |
| `javasecurity` | **nothing**: logs "Since no BOM is provided as input the java security check is automatically disabled." It's an enrichment plugin (adds confidence levels to an input `--bom`), not an inventory plugin | no-op |
| `secrets` | gitleaks default rules + theia extras. It is the **only** source of standalone private/public key inventory | **no** (see below) |

Selection: `-p certificates,opensslconf`. Leaving a plugin out of `-p`
disables it. The config file's `plugins:` list is overridden by `-p`.

**Disabling `secrets` costs us all key-file inventory.** With it off, a bare private key or
`PUBLIC KEY` PEM produces nothing. Only certificates' public keys are inventoried. There are
two more reasons to keep it off besides the spec's (duplicating betterleaks):

- It is **~95 % of runtime** (§1.7): 22.9 s of 24.8 s on this repo, 92.5 s vs 4.2 s on `GOROOT/src`.
- It emits non-crypto secret findings (API tokens, etc.) as `related-crypto-material` named by
  gitleaks rule ID, with file and line.

### 1.5 What it emits for keys and certificates (§6 redaction list)

Fixture key `TEST-ONLY-rsa-private.key` (RSA-2048, PKCS#1). The whole output and stderr were searched
with a sliding 24-char window over the key's base64 body:

| Plugin set | Private-key component | Private material in output? |
|---|---|---|
| with `secrets` | `RSA-2048`, `relatedCryptoMaterialProperties.type=private-key`, `size=2048`, **no `value`**, plus a derived **public-key** component **with `value`** | **No.** Matches are only at body offsets 12–340, which is exactly the modulus `n`. That region is shared with the SPKI public key in `value`. Nothing from `d`, `p`, `q`, `dP`, `dQ` or `qInv`. |
| without `secrets` | none | No |

Fields that carry key bytes: **`cryptoProperties.relatedCryptoMaterialProperties.value`**
(base64 DER SPKI of a *public* key, for every cert public key and every key the secrets plugin
parsed). No other field carries PEM, base64 or fingerprints. Certificates carry
`subjectName`, `issuerName`, `notValidBefore`, `notValidAfter`, `certificateFormat`,
`certificateExtension`, and refs only. There is no serial number and no cert hash.

Consequences for the spec:

- §6.1 allow-list must drop `value` (it's public, but it's still key bytes and the spec forbids it).
- §7 `test_cbom_no_key_leak.py` must grep for the **private-only** part of the fixture key (base64
  offsets after the modulus, or `d` hex from `openssl rsa -text`). A whole-body grep would also match
  the modulus, which legitimately appears in any public-key output.
- Upstream disclaimer (README "Security Disclaimer"): theia "may print the contents of these files
  to the stderr console. Do not use this tool on untrusted input." Never observed with our
  plugin set at `--log-level warn`, but it makes §6.2 mandatory: send stderr to a file in `tmp_dir`
  and never log it.

### 1.6 Behaviour over hostile or odd trees

| Case | v1.1.2 | main | Required scanner.py handling |
|---|---|---|---|
| `.cbomkitignore` containing `**` in scan root | **0 components**, rc 0 | same | **Evasion vector.** It's read unconditionally from the scanned root and there's no flag to disable it. In PR mode the clones are ours (`tempfile.TemporaryDirectory` → `clone_branch`), so delete `<root>/.cbomkitignore` before running theia. In local mode, warn and record it in `summary.json` (or fail closed, see D9). Upstream: request a `--no-ignore-file` flag. |
| File symlink → `/etc/ssl/cert.pem` (outside root) | **followed**: 768 components from the host bundle | same | §6.4: pre-walk with `os.walk(followlinks=False)`. Delete escaping file symlinks from our own clones and post-filter occurrences. Do **not** use ignore patterns: v1.1.2 ignores a leading `/` (so `/outside.pem` matched nothing in a re-test), and the bare name `outside.pem` matches that name at any depth. Directory symlinks are not followed (upstream README). |
| FIFO `p.pem` | **hangs** (killed at 60 s) | fine (`ddf1675`) | Unreachable via git clone. Local mode relies on `ZAGWARE_CBOM_TIMEOUT` → `ScanFailure`. |
| `server.pem` holding only a private key | warning `x509: malformed certificate`, other files still scanned | same | none |
| Nonexistent path | rc **0**, stdout empty | same | `ScanFailure` on rc≠0 **or** empty stdout **or** non-JSON **or** `bomFormat != "CycloneDX"` |
| Unwritable `$HOME`, no `--config` | stdout starts `could not create application folder …` | same | always pass `--config` to a pre-written file in `tmp_dir` |
| Ed25519 `PUBLIC KEY` PEM (secrets on) | dropped | generic `pem-public-key`, no algorithm ("key block uses unknown algorithm") | moot with secrets off |

`--ignore` semantics (both versions): `tests/fixtures` does **not** exclude the directory's
contents, but `tests/fixtures/` and `tests/fixtures/**` do. `_exclude_globs()` output must be mapped
to the trailing-slash form. Put the patterns in the generated config file rather than argv, so a
long symlink list can't hit `ARG_MAX`.

### 1.7 Performance

Plugin set `certificates,opensslconf,problematicca` unless noted (`problematicca` adds nothing measurable).

| Tree | Files | Wall | Peak RSS |
|---|---|---|---|
| `certs-and-config/` (main) | 7 | 0.07 s (0.16 s with `secrets`; 1.25 s very first cold run) | 21 MB (41 MB with `secrets`) |
| `certs-and-config/` (v1.1.2) | 7 | 1.06 s with `secrets` (first run of that binary) | 40 MB |
| `python-app/` | 1 | 0.10 s with `secrets` | 42 MB |
| `go-app/` | 2 | 0.10 s with `secrets` | 41 MB |
| this repo incl. `.venv` (certifi bundle) | 2,619 | 0.61 s (certificates only); **24.8 s with `secrets`** | 32 MB / 63 MB |
| Go 1.27 `GOROOT/src` (heavy cert/key testdata) | 11,964 | **4.2 s**; 92.5 s with `secrets` | 39 MB / 79 MB |

Go/no-go threshold (< 10 s on `certs-and-config`) is met by roughly 100×.

Volume warning: vendored CA bundles dominate the inventory. This repo's `.venv` certifi bundle
alone gave 242 certificates / 1,452 components. The README should recommend excluding
`node_modules/`, `vendor/`, `.venv/`, and our default excludes should stay as they are (§6.5).

### 1.8 Output quality gaps the normaliser must cover

- **No ECDSA curve.** A P-256 cert gives `ECDSA` with no `curve` and no `size` on the public key.
  The family is enough for quantum classification, but the `parameter` will be `""`.
- **RSA size only on the public-key `related-crypto-material`** (`name: "RSA-1024"`,
  `size: 1024`). The `algorithm` components carry no size. Join through the cert's
  `subjectPublicKeyRef` → component → `size`.
- SHA-1 hash component has `parameterSetIdentifier: "1"` (noise). Signature names are Go-style
  (`SHA1-RSA`, `SHA256-RSA`, `ECDSA-SHA256`) and OIDs are present. Normalise by OID first.
- `MinProtocol = TLSv1` → `protocol` `{type: tls, version: "1"}`. `CipherString` is recorded verbatim
  but not expanded. `Groups` (incl. `X25519MLKEM768`) is only a `file` property, not a component,
  so hybrid-KEM groups need parsing from that property.
- **No cert fingerprint, no serial.** §4's "cert SHA-256 public fingerprint" isn't available.
  Substitute: the normaliser computes `sha256(base64decode(subject public key value))` (an SPKI
  fingerprint), uses it in the fingerprint key, then discards `value`. Add `notValidAfter` so a
  re-issued cert on the same key stays distinct.
- `bom-ref` is random, so it must never be used in a fingerprint or carried into our document.

Captured raw outputs for `test_cbom_normalise.py` (v1.1.2, `--log-level error`) are in
`tests/fixtures/cbom/theia-output/`:
`certs-and-config.json` (recommended plugins, 24 components),
`certs-and-config.with-secrets-plugin.json` (26 components, incl. private-key + `value` fields, to
exercise the allow-list), and `empty.json` (`components: null`).

---

## 2. cdxgen CBOM (Phase 3, D4 input)

`@cdxgen/cdxgen` **v13.9.0** (2026-11-27, Apache-2.0). The standalone `cbom-linux-amd64` release asset,
with sha256 `3df863eb…56ecf9` matching the published `.sha256`.

| Question | Answer |
|---|---|
| Needs a JDK? | **No.** Ran with no `java` or `node` on `PATH`. The `--version` banner reports embedded Node 26.12.1. |
| Runs on Wolfi as uid 1000, no network? | **Only after adding `libatomic` + `libstdc++`.** The binary is a caxa bundle that self-extracts Node into `$TMPDIR/caxa/…` (needs a writable, **exec** tmp), then fails with `libatomic.so.1: cannot open shared object file`, then `libstdc++.so.6`. `wolfi-base` has neither, and Wolfi's `nodejs` package doesn't pull `libatomic`. With both added: works with `--network none --read-only --tmpfs /tmp:exec`. |
| Size / cost | 76 MB binary. ~2.5 s and **~245 MB RSS** on a two-file sample. |
| Output | CycloneDX **1.7**. Deterministic `bom-ref`s: `crypto/algorithm/<name>@<oid>[-<param>]`. |

JS/TS sample (`createHash`, `createCipheriv`, `generateKeyPairSync`, `createHmac`, WebCrypto
`subtle.generateKey`). It found all 8 assets with file and line:

```
md5              oid 1.2.840.113549.2.5     primitive hash, family MD5          crypto.js:2
sha-1            oid 1.3.14.3.2.26          primitive hash, family SHA-1        crypto.js:3
aes128-ECB       oid 2.16.840.1.101.3.4.1.1 family AES                          crypto.js:4
des-EDE3-CBC     oid 1.2.840.113549.3.7     family 3DES                         crypto.js:5
rsa              oid 2.5.8.1.1              parameterSetIdentifier 1024         crypto.js:6
sha-256          oid 2.16.840.1.101.3.4.2.1 family SHA-2   (from createHmac)    crypto.js:7
ecPublicKey      oid 1.2.840.10045.2.1      ellipticCurve nist/P-256            subtle.ts:2
aes256-GCM       oid 2.16.840.1.101.3.4.1.46 family AES                         subtle.ts:5
```

HMAC is reported as the bare hash, not as a MAC. `primitive` is often missing. ECB mode is
encoded only in the name.

Java keystores (`.jks` RSA-1024/SHA1withRSA, `.p12` EC P-256, store password `changeit`) gave two
opaque components, `related-crypto-material`, `type: other`, `format: JKS|PKCS12`,
location `/test.jks` (leading slash). **No algorithms, sizes or certificates from inside the
stores.**

**Implication for D4:** Option A is technically viable (no JDK), but it adds a 76 MB Node-in-a-binary,
two shared libraries and ~250 MB RSS to `:reachability`, and its keystore output is close to
worthless. JS/TS signal comes from string literals that Option B's tokenizer matcher can catch.
**Recommendation B stands.** Keep cdxgen as a cross-check oracle for B's JS/TS rules during Phase 3.

---

## 3. sonar-cryptography / CBOMkit-hyperion

- **Not embeddable.** It's a SonarQube plugin. The README requires "a running SonarQube instance",
  installed as a JAR in `$SONARQUBE_HOME/extensions/plugins` and driven by `sonar-scanner`. No
  standalone mode is documented. CBOMkit (hyperion) wraps it as a JVM service plus Postgres
  (Compose or Helm), and its README says it does not build repos before scanning.
  Sources: <https://github.com/cbomkit/sonar-cryptography>, <https://github.com/cbomkit/cbomkit>
- Licence Apache-2.0. Latest release `1.7.0` (2026-09-01). Release notes include "CBOM generation
  disabled" (PR #532, meaning not investigated) and first C# rules.
  <https://github.com/cbomkit/sonar-cryptography/releases/tag/1.7.0>
- **Reference corpus for Phase 2–3 rules** (README coverage table):
  - Java: JCA 100 %, BouncyCastle lightweight API 100 %.
    Rules at `java/src/main/java/com/ibm/plugin/rules/detection/{jca,bc,ssl,auth,random,…}/`
  - Python: pyca/cryptography 100 %.
    Rules at `python/src/main/java/com/ibm/plugin/rules/detection/{aead,asymmetric,fernet,hash,kdf,keyagreement,mac,padding,symmetric,wrapping}/`
  - Go: stdlib `crypto/*` 100 % except `crypto/x509`, plus partial `golang.org/x/crypto` (hkdf, pbkdf2, sha3).
    Rules at `go/…/rules/detection/gocrypto/`
  - C#: in development
  - Shared `mapper/` (jca, bc, pyca, gocrypto, ssl) holds the symbol → asset mapping worth porting.
  - **Not covered:** hashlib, pycryptodome, `ssl`, `nacl`, `jwt`, `paramiko`. Phase 2's Python list
    is wider than this corpus, so those rules are ours to write.

## 4. Trivy (competitive only)

- Latest **v0.77.0** (2026-12-01). The crypto scanner arrived in **v0.75.0** (2026-10-01) and is
  **experimental, image-only** (`trivy image --scanners crypto --format cyclonedx`), not
  `fs` or `repo`. <https://github.com/aquasecurity/trivy/discussions/11333>,
  <https://trivy.dev/docs/latest/guide/scanner/crypto/>
- It covers X.509 certs (PEM, DER, PKCS#12, JKS), private keys (PKCS#1/8, SEC1), PKIX public keys,
  encrypted keys, and `cacerts`. It does no source-code or dependency crypto detection. v0.76.0 added
  `classicalSecurityLevel` / `nistQuantumSecurityLevel`.
  <https://github.com/aquasecurity/trivy/discussions/11409>
- Findings `CRYPTO-0001…0005` (SHA-1 cert sig, RSA < 2048, weak EC, expired cert, small EC key)
  appear only in JSON/table output. CycloneDX output is inventory only.
- Positioning: Trivy covers roughly our Phase 1 scope, but only for built images and with no PR diff,
  suppression, or gate. That's still the gap §1 claims.

---

## 5. Fixtures added

`tests/fixtures/cbom/` (see its `README.md`):

- `certs-and-config/`: RSA-2048 and P-256 certs, **RSA-1024/SHA-1 cert** (added for the
  Phase 1 acceptance case "PR adds an RSA-1024 cert"), an Ed25519 public key, `TEST-ONLY-rsa-private.key`,
  `openssl.cnf` (`MinProtocol = TLSv1`, `@SECLEVEL=1`, `X25519MLKEM768` group), and `java.security`
  (`jdk.tls.disabledAlgorithms`). Certs are valid for 100 years so tests never expire.
- `python-app/app.py`: hashlib md5/sha1/sha256, pyca RSA (2048 and 1024)/ECDSA/Ed25519/AES-GCM/Fernet,
  pycryptodome DES3, `ssl.PROTOCOL_TLSv1`. Byte-compiles.
- `go-app/`: `crypto/rsa`, `crypto/ecdsa`, `crypto/md5`, `tls.VersionTLS10`, `crypto/mlkem`
  (`go 1.24`). `go vet` clean.
- `theia-output/`: raw theia captures (§1.8).

There is no repo-level betterleaks allowlist. The private key is "allowlisted" only through
`ZAGWARE_EXCLUDE_PATHS`, which is documented in the fixture README. No workflow self-scans this
repo today. If one is added, it needs `tests/fixtures` excluded.

---

## 6. Go/no-go

| Criterion | Result |
|---|---|
| Builds static from a verifiable commit | ✅ `v1.1.2` (`dcd95ac`), `CGO_ENABLED=0`, Go 1.26.10, statically linked ELF, tag→commit resolvable via the GitHub API (canonical org `cbomkit`) |
| Emits no private key material once configured | ✅ No private-key bytes in any configuration. Public SPKI bytes in `…relatedCryptoMaterialProperties.value` are dropped by the allow-list. |
| `certs-and-config` < 10 s | ✅ 0.07–0.16 s (1.25 s cold) |
| Stop conditions from spec §10 (unstrippable key material, CGO, Go > `GO_VERSION`) | none hit |

**GO.**

---

## 7. Spec changes to make before Phase 1

1. **Phase 1 scope:** certificates (and their public keys) + `openssl.cnf`. **Drop "public/private keys
   (as material)" and "java.security" from Phase 1.** Keys would need the `secrets` plugin (slow,
   duplicates betterleaks). `javasecurity` does nothing without `--bom`. Move key-file and
   `java.security` inventory to the Phase 2 Go detector (`encoding/pem` + `crypto/x509`, stdlib only).
   `tests/fixtures/cbom/certs-and-config` stays the same.
2. **Repo / pin:** `cbomkit/cbomkit-theia`, `THEIA_VERSION=v1.1.2`,
   `THEIA_COMMIT=dcd95ac86d1cbe6e867ff3ee059b9ef77bac6a59`, ldflag
   `-X github.com/cbomkit/cbomkit-theia/scanner.Version=${THEIA_VERSION}`, plus the module overrides in §1.2.
   Track the upstream `v1.1.3` request.
3. **Invocation contract for `_run_theia`:**
   `cbomkit-theia dir . -p certificates,opensslconf --config <tmp>/theia.yaml --log-level warn`
   with `cwd=path`, stdout to a file in `tmp_dir`, stderr to a file (never logged), `THEIA_*` scrubbed
   from the env, and a config file that carries `plugins:` and `ignore:` (excludes mapped to `dir/` form). Escaping symlinks are deleted from our clones and filtered from results.
4. **Failure detection:** `ScanFailure` on non-zero rc, timeout, empty stdout, non-JSON, or
   `bomFormat != "CycloneDX"`. Not on `components: null`, which means clean (`[]`).
5. **`.cbomkitignore`:** delete it from our own clones before scanning. Add a test proving a PR
   that adds `**` to `.cbomkitignore` still reports its new crypto.
6. **CycloneDX version (new D7):** both upstream tools emit **1.7**. Our document is rebuilt anyway.
   Either keep 1.6 (spec as written; widest consumer support) or move to 1.7 to match upstream. The
   schema test pins whichever we choose. Recommendation: **1.6** for Phase 1. None of the
   fields we emit need 1.7.
7. **§4 fingerprint for certs:** use the SPKI SHA-256 (from `value`, computed then discarded) + `notValidAfter`
   in place of the unavailable cert fingerprint.
8. **§7 no-key-leak test:** assert on private-only key bytes (see §1.5), not the whole PEM body.
9. **publish.yml SUP-15 step:** use `api.github.com/repos/cbomkit/cbomkit-theia/...`. A 301 from
   `PQCA/` fails closed with `curl --fail`.
10. **README:** recommend excluding vendored CA bundles (`node_modules/`, `vendor/`, `.venv/`).
    Otherwise they swamp the inventory (§1.7).
11. **New decisions:** D7 (CycloneDX 1.6 vs 1.7, above). D8: pin `v1.1.2`+overrides now vs wait for
    `v1.1.3`. D9: local-mode handling of a pre-existing `.cbomkitignore` (warn vs fail closed).
