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
    EVP_CIPHER_CTX *ctx_dec = EVP_CIPHER_CTX_new();
    unsigned char key[32] = {0xAA};
    unsigned char iv[16] = {0x00};
    
    // Decrypt - splitting to mirror SSH packet reading
    EVP_DecryptInit_ex(ctx_dec, EVP_aes_256_ctr(), NULL, key, iv);
    
    // Header block (16 bytes)
    unsigned char encrypted_header[16] = {0xd8, 0xe8, 0xbf, 0x8f, 0x20, 0x00, 0x80, 0x59, 0xfd, 0xa5, 0xcd, 0x23, 0xe1, 0x69, 0xf6, 0x1e};
    unsigned char decrypted_header[16];
    int dec_outlen;
    
    EVP_DecryptUpdate(ctx_dec, decrypted_header, &dec_outlen, encrypted_header, 16);
    print_hex("Decrypted Header", decrypted_header, 16);
    
    // Verify counter state (CTR mode)
    // The counter mode automatically increments the IV.
    // If we call DecryptUpdate again, it should use the updated counter.
    unsigned char encrypted_payload[16] = {0x3b, 0x47, 0xa8, 0x31, 0x3b, 0x35, 0x99, 0x12, 0x43, 0x66, 0xb4, 0x57, 0xad, 0x9e, 0x83, 0x81};
    unsigned char decrypted_payload[16];
    
    EVP_DecryptUpdate(ctx_dec, decrypted_payload, &dec_outlen, encrypted_payload, 16);
    print_hex("Decrypted Payload", decrypted_payload, 16);
    
    EVP_CIPHER_CTX_free(ctx_dec);
    return 0;
}
