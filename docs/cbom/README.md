# CBOM: the cryptography inventory

The CBOM engine builds a **Cryptography Bill of Materials**: an inventory of the algorithms,
protocols, certificates and keys a repository uses. It classifies each one for classical and
quantum risk, and comments on the **risky cryptography a pull request adds**. It is the starting
point that post-quantum migration guidance (NIST IR 8547, CNSA 2.0, NCSC) asks for.

> **Beta, opt-in.** Nothing on this page happens unless `ZAGWARE_CBOM_ENABLED=true`. With it
> unset, the scanner's comment, artifacts and exit code are exactly what they were before.

To see the engine on real pull requests before enabling it, browse
[zagware/cbom-demo](https://github.com/zagware/cbom-demo/pulls). It has over 50 open PRs, one per
scenario, and each shows the actual comment and check result. Its README lists what each PR
should report.

This directory goes deeper than the [main README's CBOM section](../../README.md#cryptography-inventory-cbom):

| Page | What it covers |
|---|---|
| This page | How a scan works, assets versus findings, diffing, gating, suppressions, failure handling and safety |
| [language-support.md](language-support.md) | Per language and file type: what is detected, how names are resolved, which values are read, assumed defaults, and known gaps |
| [classification.md](classification.md) | How every asset is classified (classical and quantum), severities, and asset naming |
| [rules.md](rules.md) | The full rule catalogue, generated from the rules files |
| [validation.md](validation.md) | Accuracy on 27 real repositories: precision, noise, the remaining false positives and known misses |
| [zagware/cbom-demo](https://github.com/zagware/cbom-demo) | Live demo: one open pull request per scenario, with the expected result for each |
| [../specs/cbom.md](../specs/cbom.md) | The design spec: phases, decisions and their reasons |

## Coverage at a glance

| Source | Detector | Implementation |
|---|---|---|
| X.509 certificates (PEM, DER, PKCS#7) | `theia:certificates` | [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) v1.1.2, built from source in the image |
| `openssl.cnf` | `theia:opensslconf` | CBOMkit-theia |
| Python | `zagware:python` | `src/zagware_cbom/python_detector.py`: stdlib `ast`, in-process |
| Go | `zagware:go` | `tools/cryptoscan-go`: a stdlib-only Go program (`zagware-cryptoscan-go`) |
| Key files (PEM, OpenSSH), in any file | `zagware:keys` | The same Go program |
| Java, Kotlin | `zagware:jvm` | `src/zagware_cbom/jvm_detector.py`: tokenizer, in-process |
| `java.security` policy files | `zagware:jvm` | The same module, as a properties parser |
| JavaScript, TypeScript | `zagware:js` | `src/zagware_cbom/js_detector.py`: tokenizer, in-process |
| C#, .NET | `zagware:csharp` | `src/zagware_cbom/csharp_detector.py`: tokenizer, in-process |
| Rust | `zagware:rust` | `src/zagware_cbom/rust_detector.py`: tokenizer, in-process |
| C, C++, Objective-C | `zagware:c` | `src/zagware_cbom/c_detector.py`: tokenizer, in-process |
| PHP | `zagware:php` | `src/zagware_cbom/php_detector.py`: tokenizer, in-process |
| Ruby | `zagware:ruby` | `src/zagware_cbom/ruby_detector.py`: tokenizer, in-process |
| Terraform, CloudFormation, ARM | `zagware:iac` | `src/zagware_cbom/iac_detector.py`: HCL/JSON/YAML-subset reader, in-process |
| Crypto libraries in dependencies | `zagware:deps` | `src/zagware_cbom/deps_detector.py`: joins the SCA engine's SBOM with a curated package map |

Not covered yet: Swift, Kotlin Multiplatform's non-JVM targets, Bicep, and crypto chosen by a
framework's configuration (Spring, ASP.NET) rather than code.

## How a scan works

```mermaid
flowchart LR
  subgraph tree["Base and PR trees (each scanned separately)"]
    prep["Tree hygiene: drop .cbomkitignore, escaping symlinks"]
  end
  prep --> theia["cbomkit-theia: certificates, openssl.cnf"]
  prep --> go["zagware-cryptoscan-go: zagware:go + zagware:keys"]
  prep --> src["In-process: python, jvm, js, csharp, rust, c, php, ruby, iac"]
  sbom["SCA's Syft SBOM"] --> deps["zagware:deps"]
  theia --> norm["Normalise and validate (allow-list)"]
  go --> norm
  src --> norm
  deps --> norm
  norm --> cls["Classify: classical + quantum status, severity"]
  cls --> merge["Merge: one asset per (asset, file)"]
  merge --> diff["Diff base vs PR by fingerprint"]
  diff --> out["PR comment, artifacts, gate"]
```

1. **Tree hygiene.** In the scanner's own CI clones, a `.cbomkitignore` is deleted (otherwise a
   PR could hide its own crypto from theia), and symlinks that point outside the tree are deleted.
   In local mode the tree is yours: nothing is deleted, `.cbomkitignore` is honoured and reported
   in `engines.cbom`, and findings under escaping symlinks are filtered out instead.
2. **Detection.** Every detector reads the same tree and honours `ZAGWARE_EXCLUDE_PATHS`. None of
   them executes, imports, compiles or type-checks scanned code.
3. **Normalisation.** Theia's CycloneDX output and the Zagware detectors' detections are turned
   into one finding shape. Zagware detections pass through an allow-list adapter
   (`scanner._cbom_from_detection`) that re-validates every field. Unknown asset types, absolute or
   `..` paths and missing families are dropped, and text fields are length-capped.
4. **Classification.** Each asset gets a classical status, a quantum status and a severity from
   one table in `scanner.py` and the `ZAGWARE_CBOM_POLICY` profile. See
   [classification.md](classification.md).
5. **Merge.** Each asset counts once per file: the same algorithm with the same parameters called
   five times in one file is one asset, reported at its first line.
6. **Policy.** The context heuristic lowers non-security MD5/SHA-1 uses to INFO, then the PR's
   `.zagware/cbom-policy.yaml` overrides, if any, set family severities (the same policy is
   applied to base and PR). See [classification.md](classification.md#per-repository-overrides).
7. **Diff.** Base and PR assets are compared by fingerprint (below). Only assets that are new in
   the PR **and** have a severity become findings in the comment.

## Assets and findings

An **asset** is one cryptographic thing in one file. It has:

| Field | Meaning | Example |
|---|---|---|
| `asset_type` | `algorithm`, `protocol`, `certificate`, `related-crypto-material` (a key), or `library` (a crypto library among the dependencies) | `algorithm` |
| `algorithm_family` | The family from a fixed vocabulary | `AES`, `RSA`, `TLS`, `JWT-none` |
| `parameter` | Key size, curve, digest or version, when a literal shows it; otherwise empty | `1024`, `P-256`, `SHA-256`, `1.0` |
| `mode` | The cipher mode, when known | `ecb`, `gcm` |
| `primitive` | CycloneDX primitive | `block-cipher`, `signature`, `kdf` |
| `detector`, `rule_id`, `evidence` | Who found it, which rule, and the API symbol that matched (never source text) | `zagware:jvm`, `ZCB-JV-0001`, `Cipher.getInstance` |
| `classical_status`, `quantum_status`, `severity` | See [classification.md](classification.md) | `broken`, `not-applicable`, `HIGH` |

A **finding** is an asset with a severity. Acceptable and quantum-resistant assets (AES-256-GCM,
SHA-384, ML-KEM-768, a CSPRNG) have no severity: they are **inventory only**. They are counted in
the comment's summary table and listed in the CycloneDX documents, but never reported as findings.
`library` assets are always inventory only: depending on a crypto library says nothing about which
algorithms the code uses.

### Identity and diffing

Each asset is fingerprinted as

```text
sha256("cbom:" + asset_type + ":" + algorithm_family + ":" + parameter + ":" + file_path [+ ":" + extra])
```

where `extra` is `spki_sha256:not_after` for certificates, plus the mode and the key material type
(`private-key` or `public-key`) when present. Consequences:

- **The line number is not part of the identity.** Moving code, or adding a second identical call
  in the same file, does not create a new finding.
- **The mode is.** `AES-256-GCM` and `AES-256-ECB` in one file are two assets.
- **The file path is.** Moving `md5` usage to another file shows up as new in that file.
- A certificate's identity includes its public key and expiry, so a re-issued certificate with a
  new key is new.

## Comment, artifacts and gate

The PR comment gets a **🔐 Zagware CBOM** section with a base / PR / new count table (broken,
deprecated, quantum-vulnerable, quantum-weakened, quantum-resistant) and a table of the new
findings (severity, asset, type, file, line, status). Each finding's suppression id is in the
"📋 Suppress findings" block. When the PR adds files the detectors could not inspect (see
[Failure handling](#failure-handling)), the section lists them with the reason, so a reviewer
knows the inventory has a gap there.

| Artifact | Contents |
|---|---|
| `cbom-base.cdx.json`, `cbom-head.cdx.json` | CycloneDX 1.6 CBOM of each branch: every asset, risky or not, with `cryptoProperties` (algorithm primitive, parameter set, curve, mode, protocol version, certificate details) |
| `cbom-new.json` | The net-new findings, with `similarity_id` |
| `cbom-not-inspected.json` | Files the detectors could not inspect, as `base`, `head` and `new` lists of `{file_path, reason, detector}` |
| `summary.json` | Adds `cbom_base_findings`, `cbom_head_findings`, `cbom_new_findings`, `cbom_assets_head`, `cbom_quantum_vulnerable_head`, `cbom_not_inspected_head` and `cbom_not_inspected_new` when CBOM ran |

In local mode the result gains `engines.cbom`, `counts.cbom`, `findings.cbom` and
`not_inspected.cbom`, and `ZAGWARE_LOCAL_OUTPUT` gains `cbom.json` and `cbom.cdx.json`. An
invalid `ZAGWARE_CBOM_FAIL_ON` or `ZAGWARE_CBOM_POLICY` is reported as `engines.cbom: "error: …"`
in local mode, and stops a CI run.

**Gating.** CBOM findings never count toward `ZAGWARE_FAIL_ON_NEW` while CBOM is in beta.
`ZAGWARE_CBOM_FAIL_ON` is CBOM's own gate:

| Value | The run fails when the PR adds… |
|---|---|
| `none` (default) | nothing: report only |
| `broken` | any classically broken asset (HIGH) |
| `vulnerable` | any broken asset, or any quantum-vulnerable one |

`ZAGWARE_MIN_SEVERITY` applies to CBOM findings as it does to IaC findings: a finding below it is
neither shown nor gated. The full settings list is in the
[main README](../../README.md#configuration).

## Suppressions

CBOM findings are suppressed like the other engines: add the `similarity_id` to
`.zagware/suppressions.yaml`, or comment `/zagware suppress <id> <reason>` on the PR where the
integration supports it. Because the id has no line number, a suppression survives edits to the
file but not a change of algorithm, parameter or file.

## Failure handling

A detector failure is **never** reported as "no crypto found". When CBOM is enabled, each of these
fails the run like any other engine failure:

- theia or `zagware-cryptoscan-go` exits non-zero, times out (`ZAGWARE_CBOM_TIMEOUT`, default 300 s
  per run per branch), is missing, or writes output that is not the expected JSON;
- an in-process detector runs past `ZAGWARE_CBOM_TIMEOUT` in total;
- the in-process detector package (`zagware_cbom`) cannot be imported.

A single file that cannot be inspected is skipped, not fatal, and recorded as **not inspected**
with the reason:

| Reason | When |
|---|---|
| `too-large` | The file is over 1 MiB (for the Go detector: a `.go` file over 1 MiB). |
| `parse-error` | A Python or Go file that does not parse. The tokenizer-based detectors (JVM, JS/TS, C#, Rust, C, PHP, Ruby, IaC) read any input. |
| `time-budget` | An in-process detector spent more than `ZAGWARE_CBOM_FILE_TIMEOUT` (default 10 s) on the file. Normal files take milliseconds; this stops a hostile file from hanging the scan. |
| `unreadable` | The file could not be read. |

The comment lists the files the PR adds to this set, and `cbom-not-inspected.json` lists them all.
Symlinks and other non-regular files are never read, and are only counted.

## Safety properties

Scanned trees are attacker-authored, so every Zagware detector:

- reads only regular files up to 1 MiB, never follows symlinks (files are opened with
  `O_NOFOLLOW|O_NONBLOCK`, so a FIFO swapped in cannot hang the scan), and skips `.git`;
- spends at most `ZAGWARE_CBOM_FILE_TIMEOUT` on one file (in-process detectors) and keeps at most
  one detection per asset for a file that repeats the same call thousands of times, so neither a
  slow nor a huge file can exhaust the runner;
- reports file names that are not valid UTF-8 with U+FFFD in place of the bad bytes, so they can
  be fingerprinted, rendered and uploaded;
- never executes, imports, compiles or type-checks scanned code;
- emits no source text: `evidence` is always a rule symbol or format name, and parameters come
  from rule tables or small integer literals;
- emits **no key material**: key files report algorithm, size or curve and private/public only.
  Encrypted PEM keys are skipped, never decrypted. A passphrase-protected OpenSSH key is still
  identified, from its unencrypted public-key header.

CBOMkit-theia runs on the tree after the hygiene step, with a timeout, and its output passes the
same normalisation. Only its `certificates` and `opensslconf` plugins run; its `secrets` plugin
does not, so it never reports key material either. Everything runs as the image's unprivileged
user.

Telemetry, if enabled, carries only bucketed counts (`cbom_new_findings_bucket`) and never
algorithm names, file paths or certificate details.

## Limits

This is an inventory, not proof of absence:

- **Runtime choices are invisible.** An algorithm name read from configuration, an environment
  variable or a database is not reported. Neither is crypto behind reflection, dependency
  injection, or native libraries.
- **Values come from literals.** A key size or curve held in a variable is reported at family
  level (`RSA` with no size). An algorithm *name* held in a non-constant variable, or built by
  string interpolation, is not reported at all. Simple same-file constants are followed by every
  detector except Python's.
- **Dependencies are not scanned as code.** Crypto inside your libraries is theirs; only your tree
  is read. The dependency inventory lists crypto libraries you depend on (from the SCA SBOM), not
  what they do. Committed bundles and vendored code *are* your tree, so exclude them with
  `ZAGWARE_EXCLUDE_PATHS` if they are noise.
- **Name-based detection has false positives.** In Go, a local variable that shadows a crypto
  package name is still matched. Usage in tests, fixtures and comments-as-strings counts like any
  other code; suppress it or exclude the directory.

Per-language limits are listed in [language-support.md](language-support.md).

## Extending the rules

Rules are data. Adding coverage means adding entries to a rules file, not code:

| Detector | Rules file | Rule ids |
|---|---|---|
| `zagware:python` | `src/zagware_cbom/rules/python.json` | `ZCB-PY-NNNN` |
| `zagware:go`, `zagware:keys` | `tools/cryptoscan-go/rules.json` (embedded in the binary) | `ZCB-GO-NNNN`, `ZCB-KEY-NNNN` |
| `zagware:jvm` | `src/zagware_cbom/rules/jvm.json` | `ZCB-JV-NNNN` |
| `zagware:js` | `src/zagware_cbom/rules/js.json` | `ZCB-JS-NNNN` |
| `zagware:csharp` | `src/zagware_cbom/rules/csharp.json` | `ZCB-CS-NNNN` |
| `zagware:rust` | `src/zagware_cbom/rules/rust.json` | `ZCB-RS-NNNN` |
| `zagware:c` | `src/zagware_cbom/rules/c.json` | `ZCB-CC-NNNN` |
| `zagware:php` | `src/zagware_cbom/rules/php.json` | `ZCB-PHP-NNNN` |
| `zagware:ruby` | `src/zagware_cbom/rules/ruby.json` | `ZCB-RB-NNNN` |
| `zagware:iac` | `src/zagware_cbom/rules/iac.json` | `ZCB-IAC-NNNN` |
| `zagware:deps` | `src/zagware_cbom/rules/libraries.json` (packages, not rules) | `ZCB-DEP-0001` |

Each file carries an `about` (or `header`) block that documents its schema. The constraints are:

- **Families come from the fixed vocabulary** (`zagware_cbom.common.FAMILIES`, mirrored by the
  classification table). Each loader rejects an unknown family, primitive or asset type, and a
  duplicate id, when it loads, so a bad rule fails every test rather than silently matching nothing.
- **Every rule id needs a positive test.** Each detector's test suite has a coverage guard that
  fails when a rule has none, and the tokenizer-based suites also check that every family and
  parameter a rule can emit is classified.
- **Ids are stable.** Never renumber or reuse one. Retire a rule by deleting it.
- **Regenerate the catalogue.** Run `python3 tools/gen_cbom_rules_doc.py`; a test fails while
  [rules.md](rules.md) is stale.
- **A new family** also needs a row in `scanner._CBOM_ALGO_CLASS`, a classification test, and a
  line in [classification.md](classification.md).

Run one detector's tests with, for example,
`.venv/bin/python -m pytest -q tests/test_cbom_jvm_detector.py`, and the Go detector's with
`go test ./...` in `tools/cryptoscan-go`.
