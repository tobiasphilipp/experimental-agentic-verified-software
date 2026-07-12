#include <openssl/evp.h>
#include <stdio.h>

int main() {
    printf("%d\n", EVP_PKEY_ED25519);
    return 0;
}
