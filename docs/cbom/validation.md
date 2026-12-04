# CBOM real-world validation

How accurate is the CBOM engine on code it was not written against? This page answers that with
27 public repositories, pinned to a commit, in which **every** asset the scanner reports has been
read at its file and line and labelled by hand. The labels, the corpus and the tool that checks
them are in the repository, so the numbers below can be reproduced and are re-checked weekly.

This page measures accuracy on other people's code. For the scanner's behaviour on pull requests
(the comment, the diff, the gate, suppressions), see the open PRs in
[zagware/cbom-demo](https://github.com/zagware/cbom-demo/pulls), one per scenario, each with its
expected result.

## Results (3.9.1)

| | |
|---|---|
| Repositories | 27 (24 with cryptography, 3 negative controls) |
| Assets reported | 1,286 (1,202 findings, the rest inventory only) |
| Correct | 1,282: 1,175 security-relevant and 107 real but not security-relevant |
| Wrong (false positives) | **4 (0.3%)** |
| Precision | **99.7%** |
| Noise (correct, but not security-relevant) | 8.3%, two thirds of it in WordPress |
| Known misses (real cryptography not reported) | 47, listed per repository in the labels files |

| Repository | Language / format | Assets | Correct | Not security-relevant | Wrong | Scan time |
|---|---|---:|---:|---:|---:|---:|
| [pyjwt](https://github.com/jpadilla/pyjwt) | Python | 28 | 28 | 0 | 0 | 0.3 s |
| [paramiko](https://github.com/paramiko/paramiko) | Python | 85 | 81 | 3 | 1 | 0.6 s |
| [golang-jwt](https://github.com/golang-jwt/jwt) | Go | 22 | 22 | 0 | 0 | 0.2 s |
| [age](https://github.com/FiloSottile/age) | Go | 51 | 47 | 4 | 0 | 0.2 s |
| [java-jwt](https://github.com/auth0/java-jwt) | Java | 17 | 15 | 2 | 0 | 0.3 s |
| [jjwt](https://github.com/jwtk/jjwt) | Java | 36 | 36 | 0 | 0 | 0.7 s |
| [node-jsonwebtoken](https://github.com/auth0/node-jsonwebtoken) | JavaScript | 20 | 20 | 0 | 0 | 0.3 s |
| [jose](https://github.com/panva/jose) | TypeScript | 49 | 47 | 2 | 0 | 0.6 s |
| [badssl.com](https://github.com/chromium/badssl.com) | certificates, keys | 54 | 54 | 0 | 0 | 0.4 s |
| [jwt-dotnet](https://github.com/jwt-dotnet/jwt) | C# | 30 | 30 | 0 | 0 | 0.3 s |
| [jellyfin](https://github.com/jellyfin/jellyfin) | C# | 14 | 8 | 6 | 0 | 1.9 s |
| [rustls](https://github.com/rustls/rustls) | Rust | 240 | 240 | 0 | 0 | 1.8 s |
| [jsonwebtoken](https://github.com/Keats/jsonwebtoken) | Rust | 70 | 70 | 0 | 0 | 0.4 s |
| [haproxy](https://github.com/haproxy/haproxy) | C | 189 | 184 | 2 | 3 | 4.3 s |
| [minisign](https://github.com/jedisct1/minisign) | C | 6 | 6 | 0 | 0 | 0.2 s |
| [WordPress](https://github.com/WordPress/WordPress) | PHP | 133 | 56 | 77 | 0 | 11.9 s |
| [php-jwt](https://github.com/firebase/php-jwt) | PHP | 32 | 31 | 1 | 0 | 0.2 s |
| [pterodactyl](https://github.com/pterodactyl/panel) | PHP | 24 | 18 | 6 | 0 | 1.7 s |
| [ruby-jwt](https://github.com/jwt/ruby-jwt) | Ruby | 59 | 58 | 1 | 0 | 0.4 s |
| [lobsters](https://github.com/lobsters/lobsters) | Ruby | 10 | 7 | 3 | 0 | 0.6 s |
| [aws-cloudformation-templates](https://github.com/aws-cloudformation/aws-cloudformation-templates) | CloudFormation | 43 | 43 | 0 | 0 | 0.6 s |
| [Azure/terraform](https://github.com/Azure/terraform) | Terraform | 9 | 9 | 0 | 0 | 0.8 s |
| [terragoat](https://github.com/bridgecrewio/terragoat) | Terraform | 3 | 3 | 0 | 0 | 0.2 s |
| [azure-quickstart-templates](https://github.com/Azure/azure-quickstart-templates) | ARM | 62 | 62 | 0 | 0 | 9.5 s |
| [markupsafe](https://github.com/pallets/markupsafe), [chalk](https://github.com/chalk/chalk), [cobra](https://github.com/spf13/cobra) | negative controls | 0 | – | – | – | 0.2 s each |

Times are for the CBOM detectors on a developer laptop, including theia and the Go detector.
Library assets come from a real Syft SBOM where the repository has a lock file.

## What the labels mean

- **Correct:** the code really uses that algorithm, protocol, key or library, with those
  parameters, at that place, and the status and severity are right for it.
- **Not security-relevant:** a real use, correctly reported, that a reviewer would not act on:
  WordPress's `md5()` cache keys and checksums (77 of the 107), test fixtures, ETags. These are the
  engine's main noise. The [non-security heuristic](classification.md#non-security-hashing-heuristic)
  lowers some of them to INFO in Python and Go; PHP has no such heuristic yet, which is why
  WordPress dominates.
- **Wrong:** not cryptography, or the wrong family, parameter, mode, version or severity.
- **Known miss:** real cryptography the scanner does not report, found by reading the code and
  searching it. Recorded so a fix shows up as a change.

## The remaining false positives

| Repository | Asset | Why it is wrong |
|---|---|---|
| haproxy (3) | `ECDSA` in `src/jwe.c`, `src/ssl_gencert.c`, `src/ssl_sock.c` | `EC_KEY_new_by_curve_name` builds an EC key that these files use for ECDH (JWE ECDH-ES, `SSL_CTX_set_tmp_ecdh`). The C detector cannot tell which, and reports EC keys as ECDSA. Both families classify identically (acceptable, quantum-vulnerable), so the severity is right and only the family name is not. |
| paramiko (1) | `SHA-1` in `tests/test_packetizer.py` | `sha1` is passed to `set_outbound_cipher` as the MAC digest, so the real use is HMAC-SHA-1-96 (deprecated) rather than a bare SHA-1 hash (broken). The detector cannot know what an unknown function does with a hash. |

## What validation changed in 3.9.1

The first run found 6 false positives (precision 98.4% on the first 12 repositories). The fixes:

- **Python:** paramiko's SSH MAC table (`{"hmac-sha1": {"class": sha1}}`) is reported as HMAC-SHA-1
  rather than a broken SHA-1, and a hash object only asked for its `digest_size` is not a use. A
  first attempt, reporting no bare hash reference at all, lost 15 correct findings (pyjwt's
  `SHA256 = hashlib.sha256`, paramiko's `hash_algo = sha256`): the harness caught the regression.
- **Dependencies:** a library's own repository no longer lists itself (jjwt's Maven modules, jose's
  npm root package).
- **Key files:** a truncated OpenSSH line in a test fixture (ruby-jwt) is not a key, while one
  continued over a line break in a string literal (paramiko) still is.
- **Coverage gaps it surfaced, now closed:** cryptography's ML-KEM, the `jws`, `filippo.io/hpke`,
  `nistec`, `edwards25519` and `rotp` libraries, and CloudFront's TLS 1.0 default in
  CloudFormation (12 real templates in aws-cloudformation-templates use the default
  `*.cloudfront.net` certificate, which accepts TLS 1.0).

## What it misses

The 47 known misses fall into a few groups, all documented in
[language-support.md](language-support.md):

- **Algorithm names that are not literals at the call.** The largest group: JWT libraries keep
  their algorithm tables in constants and pass them through (java-jwt, jjwt, jose, php-jwt,
  jwt-dotnet). Only their dependency asset shows them. Following values across functions is
  Phase 5 work.
- **Signature padding and key-agreement calls** without an algorithm name of their own (RSA
  `sign` with `PKCS1v15`/`PSS`, `deriveBits`, `EVP_PKEY_derive`).
- **Types rather than calls** (`crypto/mlkem.EncapsulationKey768` as a parameter type, Go
  `crypto.SHA256` constants in struct literals).
- **Configuration outside the supported formats:** nginx `ssl_protocols`, `DH PARAMETERS` files,
  Bicep, Terraform's `tls_private_key`, ARM resources nested in deployments, Laravel's `cipher`
  setting.

## Reproducing it

```bash
_ZAGWARE_THEIA_BIN=… _ZAGWARE_CRYPTOSCAN_GO_BIN=… python3 tools/cbom_realworld.py --check
```

The tool fetches each repository at its pinned commit, scans it with the scanner from the
checkout, and fails if any asset is unlabelled, a labelled correct finding disappears, a
must-find usage is not reported, or the false-positive rate passes 5%. The
`cbom-realworld.yml` workflow runs it weekly inside the built image. How to add a repository and
label it is in [tests/realworld/README.md](../../tests/realworld/README.md).
