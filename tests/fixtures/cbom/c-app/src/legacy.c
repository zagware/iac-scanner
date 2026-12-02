// Legacy code: OpenSSL is reached only through "app/crypto_util.h".
#include "app/crypto_util.h"

#define LEGACY_BITS 1024

const EVP_MD *app_digest(void) {
    return EVP_md5();
}

void legacy_setup(SSL_CTX *ctx, RSA *rsa, BIGNUM *e) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c, EVP_des_ede3_cbc(), NULL, key, iv);
    RSA_generate_key_ex(rsa, LEGACY_BITS, e, NULL);
    SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);
    // SSL_CTX_set_min_proto_version(ctx, SSL3_VERSION); \
       EVP_rc4();
    app_md5(buf, n, out); /* our own function, not OpenSSL's MD5() */
}
