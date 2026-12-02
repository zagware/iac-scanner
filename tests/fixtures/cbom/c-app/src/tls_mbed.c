#include "mbedtls/md5.h"
#include "mbedtls/rsa.h"
#include "mbedtls/ssl.h"

void mbed(mbedtls_rsa_context *rsa, mbedtls_ssl_config *conf, mbedtls_md5_context *md) {
    mbedtls_md5_starts(md);
    mbedtls_rsa_gen_key(rsa, mbedtls_ctr_drbg_random, &drbg, 1024, 65537);
    mbedtls_ssl_conf_min_tls_version(conf, MBEDTLS_SSL_VERSION_TLS1_2);
}
