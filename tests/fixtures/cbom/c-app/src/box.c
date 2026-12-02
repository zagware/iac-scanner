#include <sodium.h>

int seal(unsigned char *c, const unsigned char *m, unsigned long long mlen,
         const unsigned char *n, const unsigned char *k) {
    randombytes_buf((void *)n, crypto_secretbox_NONCEBYTES);
    return crypto_secretbox_easy(c, m, mlen, n, k);
}

int sign(unsigned char *pk, unsigned char *sk) {
    crypto_sign_keypair(pk, sk);
    return crypto_pwhash_str(out, pw, pwlen, crypto_pwhash_OPSLIMIT_MODERATE,
                             crypto_pwhash_MEMLIMIT_MODERATE);
}
