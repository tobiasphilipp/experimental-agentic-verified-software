#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

int main() {
    unsigned char priv[32] = {0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8d, 0x37, 
                              0x05, 0x33, 0xe3, 0xd7, 0xe6, 0x7f, 0x96, 0xe6, 
                              0xd4, 0x00, 0x25, 0x68, 0x12, 0x2f, 0x78, 0x35, 
                              0x94, 0x21, 0x4e, 0x33, 0xa4, 0x36, 0xf7, 0x31};
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, priv, 32);
    unsigned char hash[32];
    memset(hash, 0xCC, 32);
    unsigned char sig[64];
    size_t sig_len = 64;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey);
    EVP_DigestSign(ctx, sig, &sig_len, hash, 32);
    for(int i=0; i<64; i++) printf("0x%02x, ", sig[i]);
    printf("\n");
    return 0;
}
