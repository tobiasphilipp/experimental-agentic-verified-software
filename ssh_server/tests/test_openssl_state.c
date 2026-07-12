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
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char key[32] = {0xAA};
    unsigned char iv[16] = {0x00};
    
    EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key, iv);
    
    unsigned char input[16] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10};
    unsigned char output[16];
    int outlen;
    
    // First call (header)
    EVP_EncryptUpdate(ctx, output, &outlen, input, 16);
    print_hex("Encrypted header block", output, 16);
    
    // Second call (payload)
    unsigned char input2[16] = {0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20};
    EVP_EncryptUpdate(ctx, output, &outlen, input2, 16);
    print_hex("Encrypted payload block", output, 16);
    
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}
