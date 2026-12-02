resource "azurerm_key_vault_key" "sign" {
  name         = "sign"
  key_vault_id = azurerm_key_vault.kv.id
  key_type     = "EC"
  curve        = "P-384"
  key_opts     = ["sign", "verify"]
}

resource "azurerm_storage_account" "logs" {
  name            = "logs"
  min_tls_version = "TLS1_0"
}

resource "azurerm_linux_web_app" "app" {
  name = "app"
  site_config {
    minimum_tls_version = "1.2"
  }
}

resource "google_kms_crypto_key" "signer" {
  name     = "signer"
  key_ring = google_kms_key_ring.ring.id
  purpose  = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "EC_SIGN_P256_SHA256"
  }
}

resource "google_kms_crypto_key" "pq" {
  name    = "pq"
  purpose = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_65"
  }
}

resource "google_compute_ssl_policy" "default_min" {
  name    = "compat"
  profile = "COMPATIBLE"
}
