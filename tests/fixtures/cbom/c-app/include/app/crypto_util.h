/* Project wrapper header: files that include it reach OpenSSL through it. */
#ifndef APP_CRYPTO_UTIL_H
#define APP_CRYPTO_UTIL_H

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>

const EVP_MD *app_digest(void);
int app_md5(const unsigned char *in, size_t len, unsigned char *out);

#endif
