# CBOM fixture: infrastructure as code (Phase 4 `zagware:iac` detector input)

`tests/test_cbom_iac_detector.py::test_fixture_iac_app_full_set` pins these detections.

`terraform/aws.tf`

| Line | Rule | Finding |
|---|---|---|
| 6 | ZCB-IAC-0001 | RSA `2048` (`customer_master_key_spec = "RSA_2048"`) |
| 10 | ZCB-IAC-0001 | AES `256`, mode `gcm`: a KMS key without a spec is `SYMMETRIC_DEFAULT` (assumed default) |
| 22 | ZCB-IAC-0005 | TLS `1.0` (`ELBSecurityPolicy-2016-08`) |
| 28 | ZCB-IAC-0005 | TLS `1.2`, plus Hybrid-KEM `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` (`ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`) |
| 40 | ZCB-IAC-0009 | TLS `1.0` and TLS `1.2` (CloudFront `origin_ssl_protocols`) |
| 46 | ZCB-IAC-0008 | TLS `1.2` (`minimum_protocol_version = "TLSv1.2_2021"`) |
| 52 | ZCB-IAC-0002 | ECDSA `P-256` (ACM `key_algorithm = "EC_prime256v1"`) |

Not reported: the commented-out `customer_master_key_spec`, `key_spec = "${var.kms_spec}"` (an
interpolation), and `ssl_policy` on `aws_lb_target_group` (no rule covers that resource type).

`terraform/azure_gcp.tf`

| Line | Rule | Finding |
|---|---|---|
| 4 | ZCB-IAC-0012 | ECDSA `P-384` (Key Vault `key_type = "EC"`, `curve = "P-384"`) |
| 11 | ZCB-IAC-0014 | TLS `1.0` (storage account `min_tls_version = "TLS1_0"`) |
| 17 | ZCB-IAC-0014 | TLS `1.2` (`site_config.minimum_tls_version`) |
| 26 | ZCB-IAC-0018 | ECDSA `P-256` and SHA-2 `256` (`EC_SIGN_P256_SHA256`) |
| 34 | ZCB-IAC-0018 | ML-DSA `65` (`PQ_SIGN_ML_DSA_65`, quantum-resistant positive) |
| 38 | ZCB-IAC-0019 | TLS `1.0`: an SSL policy without `min_tls_version` defaults to `TLS_1_0` |

`terraform/legacy.tf.json`

| Line | Rule | Finding |
|---|---|---|
| 6 | ZCB-IAC-0010 | TLS `1.0` (API Gateway `security_policy = "TLS_1_0"`) |

Not reported: `"key_spec": "${var.spec}"`.

`cloudformation/stack.yaml`

| Line | Rule | Finding |
|---|---|---|
| 10 | ZCB-IAC-0001 | ECDSA `P-384` (`KeySpec: ECC_NIST_P384`) |
| 21 | ZCB-IAC-0005 | TLS `1.3` (`ELBSecurityPolicy-TLS13-1-3-2021-06`) |
| 30 | ZCB-IAC-0006 | TLS `1.1` (Classic ELB `Reference-Security-Policy`) |
| 38 | ZCB-IAC-0008 | TLS `1.1` (`MinimumProtocolVersion: TLSv1.1_2016`) |

Not reported: `KeySpec: !Ref Spec`.

`cloudformation/stack.json`

| Line | Rule | Finding |
|---|---|---|
| 7 | ZCB-IAC-0001 | ML-DSA `65` (`KeySpec: ML_DSA_65`) |
| 24 | ZCB-IAC-0010 | TLS `1.2` (`SecurityPolicy: TLS_1_2`) |

Not reported: the OpenSearch `TLSSecurityPolicy` chosen by `Fn::If` (not a literal).

`arm/azuredeploy.json`

| Line | Rule | Finding |
|---|---|---|
| 14 | ZCB-IAC-0013 | RSA `4096` (a `keys` child resource of a vault, `kty: RSA-HSM`) |
| 26 | ZCB-IAC-0014 | TLS `1.1` (Redis `minimumTlsVersion`) |

Not reported: `minimalTlsVersion: "[parameters('tls')]"` (an ARM expression).

`k8s/deployment.yaml` names `AWS::KMS::Key` and `RSA_2048` but is not a CloudFormation template:
parsed (it passes the prefilter), nothing reported. `package.json` is pre-filtered.
