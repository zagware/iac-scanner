/* No crypto header: EVP_md5 here is not OpenSSL's. */
const void *EVP_md5(void);
void f(void) { EVP_md5(); MD5(buf, n, out); }
