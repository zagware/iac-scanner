# CBOM real-world validation

The fixture tests show that each rule matches the code it was written for. This corpus shows
what the CBOM engine does on real repositories: every asset it reports has been read
at its file and line and labelled by hand. The labels are what you show a customer.

## Running it

```sh
# local: the binaries come from the env vars (the defaults are the image paths)
export _ZAGWARE_THEIA_BIN=/path/to/cbomkit-theia
export _ZAGWARE_CRYPTOSCAN_GO_BIN=/path/to/zagware-cryptoscan-go
python3 tools/cbom_realworld.py                      # every repo in corpus.json
python3 tools/cbom_realworld.py --repos pyjwt,age    # a subset
python3 tools/cbom_realworld.py --check --json report.json
```

| option | meaning |
|---|---|
| `--src DIR` | where `scanner.py` and `zagware_cbom/` are imported from (default `src/` of this repo) |
| `--cache DIR` | checkouts, reused across runs (default `~/.cache/zagware-cbom-realworld`) |
| `--repos a,b` | only these corpus entries |
| `--check` | exit 1 on any unlabelled asset, missing `must_find`, labelled `tp` that is no longer reported, or an overall fp rate above `max_fp_rate` |
| `--json OUT` | per-repo results and totals as JSON |
| `--stub-unlabelled` | add every unlabelled asset to the labels file with label `"?"` (still counts as unlabelled) |

Each repository is fetched shallowly at its pinned commit (`git fetch --depth 1 origin <sha>`)
and scanned in its own child process with `ZAGWARE_CBOM_ENABLED=true` and
`ZAGWARE_EXCLUDE_PATHS` set from the entry's `exclude`. When `sbom` is true and `syft` is on
`PATH`, a Syft SBOM is generated first so the dependency detector runs as it does in a real scan.
Without syft, library assets disappear and `--check` reports them as vanished `tp`s.

The weekly workflow `.github/workflows/cbom-realworld.yml` builds the scanner image from the
commit, runs the tool inside it against the mounted checkout, and uploads the JSON report.

## Output

Per repository: unique assets, findings (merged scanner findings with a severity),
`tp` / `tp-nonsecurity` / `fp` / unlabelled counts, missing `must_find`, precision, noise and scan
seconds, followed by the findings by severity (`inventory` = no severity), the files not inspected
(when the scanner exposes them), and every fp, missing, vanished and unlabelled key.

Totals: precision = (tp + tp-nonsecurity) / labelled, fp rate = fp / labelled,
noise rate = tp-nonsecurity / labelled.

## Labels

`labels/<name>.json`:

```json
{
  "repo": "pyjwt",
  "commit": "<the pinned sha>",
  "assets": {
    "jwt/algorithms.py|algorithm|HMAC": {"label": "tp"},
    "paramiko/config.py|algorithm|SHA-1": {"label": "tp-nonsecurity", "note": "why"}
  },
  "must_find": ["jwt/algorithms.py|algorithm|ECDSA"],
  "known_misses": [{"where": "file:line", "what": "...", "why": "..."}]
}
```

An asset key is `file_path|asset_type|asset_name`, so every location of the same asset in one
file shares one label. Chain files that hold several certificates of the same key type share one
key too.

| label | meaning |
|---|---|
| `tp` | the code really uses that algorithm, protocol or key, with those parameters, at that place, and the severity and status are right for it |
| `tp-nonsecurity` | a real use that is clearly not security-relevant (MD5 for a cache key, random test input). It counts as a correct detection but it is noise. A `note` is required |
| `fp` | wrong: not cryptography, or the wrong family, parameter, mode or version, or the wrong severity. A `note` is required and says what is wrong |

- `must_find`: usages found by reading or grepping the code that the scan must report. This is the
  false-negative guard.
- `known_misses`: real usages the scan does not report, with the reason (a documented gap or a bug).
  They are not checked; they record recall, which precision alone hides.

Label strictly. Read the code at the reported line, not the rule name. When a detector is fixed,
an fp turns into a missing asset or a `tp` with a new name. Update the label in the same change.

## Adding a repository

1. Pick a repository where cryptography is really used and that gives 20 to 300 assets.
   Use `exclude` only for vendored or generated subtrees, and say why in `why`. Tests stay in:
   excluding them would hide real-world noise.
2. Pin the current default-branch commit:
   `git ls-remote https://github.com/<org>/<repo> HEAD`.
3. Add the entry to `corpus.json`:
   `{"name", "url", "commit", "languages", "exclude": [], "sbom": true, "why": "one line"}`.
4. Run `python3 tools/cbom_realworld.py --repos <name> --stub-unlabelled`, then replace every
   `"?"` with a real label after reading the code.
5. Grep the repository for crypto APIs and key material. Add what the scan must report to
   `must_find`, and what it does not report to `known_misses`.
6. Run `python3 tools/cbom_realworld.py --repos <name> --check`.

Negative controls (repositories with no cryptography) have empty `assets`. Any asset they
report fails `--check` until it is labelled.
