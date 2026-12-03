#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/ssl.h>

namespace app {

static constexpr int ITERATIONS = 600'000;

void modern(SSL_CTX *ctx, const char *pw, unsigned char *out) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), nullptr, key, iv);
    EVP_PKEY_CTX *kem = EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    PKCS5_PBKDF2_HMAC(pw, -1, salt, 16, ITERATIONS, EVP_sha256(), 32, out);
    const char *doc = R"doc(EVP_md5() and RSA_generate_key_ex(rsa, 512, e, NULL))doc";
    log(u8"EVP_sha1()");
}

}  // namespace app
