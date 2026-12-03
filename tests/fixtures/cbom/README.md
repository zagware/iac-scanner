# CBOM fixtures

Inputs for the CBOM engine tests (spec: `docs/specs/cbom-spike.md`).

- `certs-and-config/`: certificates, keys and TLS policy files (CBOMkit-theia's scope).
  - `rsa2048-cert.pem`: self-signed RSA-2048, sha256WithRSAEncryption.
  - `p256-cert.pem`: self-signed ECDSA P-256, ecdsa-with-SHA256.
  - `legacy-rsa1024-sha1-cert.crt`: self-signed RSA-1024, sha1WithRSAEncryption (classically broken).
  - `ed25519-public.pem`: Ed25519 public key (PKIX).
  - `TEST-ONLY-rsa-private.key`: **test-only** RSA-2048 private key, generated for these
    fixtures and never used anywhere else. The no-key-leak test asserts its base64 body never
    appears in any scanner output. Secret scanners will flag it; scope them out with
    `ZAGWARE_EXCLUDE_PATHS=tests/fixtures`.
  - `openssl.cnf`: `MinProtocol = TLSv1`, `@SECLEVEL=1`, hybrid `X25519MLKEM768` group.
  - `java.security`: `jdk.tls.disabledAlgorithms` / `jdk.tls.legacyAlgorithms`.
- `python-app/`: Python source-level crypto (Phase 2 detector input).
- `go-app/`: Go source-level crypto, including `crypto/mlkem` as a quantum-resistant positive
  (Phase 2 detector input).
- `jvm-app/`, `js-app/`: Java/Kotlin and JavaScript/TypeScript source (Phase 3).
- `csharp-app/`, `rust-app/`, `c-app/`, `php-app/`, `ruby-app/`: source for the Phase 4 language
  detectors. Each has a `README.md` listing the detections its test pins.
- `iac-app/`: Terraform, CloudFormation (YAML and JSON) and ARM templates (Phase 4 IaC detector).
- `sbom/syft-sample.json`: real Syft JSON output for a `requirements.txt`, `package-lock.json` and
  `go.mod` (Phase 4 dependency inventory).

None of this is real key material for any system.
