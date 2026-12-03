#include <windows.h>
#include <bcrypt.h>

void win(void) {
    BCRYPT_ALG_HANDLE h;
    BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA1_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    CryptDeriveKey(prov, CALG_RC4, hash, 0, &key);
}
