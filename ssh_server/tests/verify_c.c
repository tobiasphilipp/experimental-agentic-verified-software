#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdio.h>
#include <string.h>

int main() {
    // Generate Key
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_keygen(ctx, &pkey);
    EVP_PKEY_CTX_free(ctx);

    unsigned char pub[32];
    size_t pub_len = 32;
    EVP_PKEY_get_raw_public_key(pkey, pub, &pub_len);

    // Sign
    unsigned char data[] = "hello";
    size_t data_len = 5;
    unsigned char sig[64];
    size_t sig_len = 64;

    EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();
    EVP_DigestSignInit(md_ctx, NULL, NULL, NULL, pkey);
    EVP_DigestSign(md_ctx, sig, &sig_len, data, data_len);
    EVP_MD_CTX_free(md_ctx);

    // Verify
    EVP_PKEY *pub_key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, pub_len);
    EVP_MD_CTX *verify_ctx = EVP_MD_CTX_new();
    int res = EVP_DigestVerifyInit(verify_ctx, NULL, NULL, NULL, pub_key);
    printf("Init res: %d\n", res);
    res = EVP_DigestVerify(verify_ctx, sig, sig_len, data, data_len);
    printf("Verify res: %d\n", res);

    EVP_MD_CTX_free(verify_ctx);
    EVP_PKEY_free(pub_key);
    EVP_PKEY_free(pkey);

    return (res == 1) ? 0 : 1;
}
