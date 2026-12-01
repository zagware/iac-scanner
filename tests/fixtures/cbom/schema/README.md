# Vendored CycloneDX JSON schemas

Copied verbatim from https://github.com/CycloneDX/specification, tag `1.6.2`, directory
`schema/`, for `tests/test_cbom_cyclonedx.py`. The test resolves the `$ref`s between them
locally (by `$id`), so validation needs no network.

| File | sha256 |
|---|---|
| `bom-1.6.schema.json` | `18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d` |
| `spdx.schema.json` | `c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6` |
| `jsf-0.82.schema.json` | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |

Licence: Apache-2.0 (CycloneDX specification). Bump the tag here and in the table together.
