#include <openssl/evp.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>

void print_hex(const char* label, unsigned char* data, int len) {
    printf("%s: ", label);
    for(int i = 0; i < len; i++) printf("%02x ", data[i]);
    printf("\n");
}

int main() {
    EVP_CIPHER_CTX *ctx_enc = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX *ctx_dec = EVP_CIPHER_CTX_new();
    unsigned char key[32] = {0xAA};
    unsigned char iv[16] = {0x00};
    
    // Encrypt
    EVP_EncryptInit_ex(ctx_enc, EVP_aes_256_ctr(), NULL, key, iv);
    unsigned char input[32] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
                               0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20};
    unsigned char encrypted[32];
    int outlen;
    
    EVP_EncryptUpdate(ctx_enc, encrypted, &outlen, input, 32);
    print_hex("Encrypted", encrypted, 32);
    
    // Decrypt - splitting to mirror SSH packet reading
    EVP_DecryptInit_ex(ctx_dec, EVP_aes_256_ctr(), NULL, key, iv);
    
    unsigned char decrypted[32];
    int dec_outlen;
    
    // Decrypt Header (first 16)
    EVP_DecryptUpdate(ctx_dec, decrypted, &dec_outlen, encrypted, 16);
    print_hex("Decrypted Header", decrypted, 16);
    
    // Decrypt Payload (next 16)
    EVP_DecryptUpdate(ctx_dec, decrypted + 16, &dec_outlen, encrypted + 16, 16);
    print_hex("Decrypted Payload", decrypted + 16, 16);
    
    print_hex("Full Decrypted", decrypted, 32);
    
    EVP_CIPHER_CTX_free(ctx_enc);
    EVP_CIPHER_CTX_free(ctx_dec);
    return 0;
}
