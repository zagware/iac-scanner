# ruby-app: Ruby CBOM detector fixture

Input for `tests/test_cbom_ruby_detector.py` (Phase 4 detector, `zagware:ruby`). No real key material.

Expected detections (file, line, rule, family/parameter/mode):

| File | Line | Rule | Detection |
|---|---|---|---|
| `app/models/user.rb` | 2 | ZCB-RB-0020 | bcrypt (`has_secure_password`) |
| `app/models/user.rb` | 4 | ZCB-RB-0018 | CSPRNG (`SecureRandom.hex`) |
| `app/services/legacy_crypto.rb` | 11 | ZCB-RB-0001 | MD5 (`Digest::MD5.hexdigest` inside a string interpolation) |
| `app/services/legacy_crypto.rb` | 15 | ZCB-RB-0006 | 3DES ecb (`OpenSSL::Cipher.new(CIPHER)`, `CIPHER = 'des-ede3'.freeze`) |
| `app/services/legacy_crypto.rb` | 22 | ZCB-RB-0007 | AES 256 gcm (`OpenSSL::Cipher::AES.new(256, :GCM)`) |
| `app/services/legacy_crypto.rb` | 32 | ZCB-RB-0008 | RSA 1024 (`OpenSSL::PKey::RSA.new 1024`, no parentheses) |
| `app/services/legacy_crypto.rb` | 36 | ZCB-RB-0005 | HMAC SHA-1 (`OpenSSL::HMAC.hexdigest(OpenSSL::Digest.new('SHA1'), …)`; the digest object is not reported again) |
| `app/services/tls_client.rb` | 7 | ZCB-RB-0031 | TLS 1.0 (`http.ssl_version = :TLSv1`) |
| `app/services/tls_client.rb` | 8 | ZCB-RB-0031 | TLS 1.2 (`http.min_version = OpenSSL::SSL::TLS1_2_VERSION`) |
| `app/services/tls_client.rb` | 10 | ZCB-RB-0031 | TLS 1.3 (`ctx.max_version = :TLS1_3`) |
| `app/services/tls_client.rb` | 15 | ZCB-RB-0029 | HMAC SHA-256 (`JWT.encode` with the HS256 default) |
| `app/services/tls_client.rb` | 19 | ZCB-RB-0030 | RSA and JWT-none (`JWT.decode` `algorithms: %w[RS256 none]`) |
| `config/initializers/security.rb` | 1 | ZCB-RB-0037 | SHA-1 (`active_support.hash_digest_class = OpenSSL::Digest::SHA1`) |
| `config/initializers/security.rb` | 2 | ZCB-RB-0038 | PBKDF2 SHA-256 (`key_generator_hash_digest_class`) |
| `lib/tasks/keys.rake` | 3 | ZCB-RB-0011 | ECDSA P-256 (`OpenSSL::PKey::EC.generate('prime256v1')`) |
| `lib/tasks/keys.rake` | 4 | ZCB-RB-0012 | EdDSA Ed25519 (`OpenSSL::PKey.generate_key('ED25519')`) |
| `lib/tasks/keys.rake` | 5 | ZCB-RB-0013 | PBKDF2 SHA-256 (`OpenSSL::PKCS5.pbkdf2_hmac(…, 'sha256')`) |

Not detected on purpose: the comment and the `=begin`/`=end` block in `legacy_crypto.rb`, the
interpolated cipher name `"aes-#{bits}-cbc"`, `'Digest::SHA1.hexdigest'` as a string, the user
class `MyDigest::MD5` in `security.rb`, the `Digest::MD5` text inside the heredoc in `keys.rake`,
and `Gemfile` (no crypto API, so it is pre-filtered and never tokenized).
