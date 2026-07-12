#include <openssl/evp.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>

// Mock KDF to match SSH protocol
void derive_key(const unsigned char *k, int k_len, const unsigned char *h, int h_len, 
                unsigned char c, const unsigned char *sid, int sid_len, unsigned char *out) {
    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    SHA256_Update(&sha256, k, k_len);
    SHA256_Update(&sha256, h, h_len);
    SHA256_Update(&sha256, &c, 1);
    SHA256_Update(&sha256, sid, sid_len);
    SHA256_Final(out, &sha256);
}

int main() {
    // These values should be replaced with the exact values captured from the Ada server logs
    unsigned char K[] = { /* ... captured K ... */ };
    unsigned char H[] = { /* ... captured H ... */ };
    unsigned char Session_ID[] = { /* ... captured Session ID ... */ };
    
    unsigned char key_s2c[32];
    unsigned char iv_s2c[16];
    
    derive_key(K, sizeof(K), H, sizeof(H), 'B', Session_ID, sizeof(Session_ID), key_s2c);
    derive_key(K, sizeof(K), H, sizeof(H), 'D', Session_ID, sizeof(Session_ID), iv_s2c);

    printf("C Derived Key: ");
    for(int i=0; i<8; i++) printf("%02x ", key_s2c[i]);
    printf("\nC Derived IV: ");
    for(int i=0; i<8; i++) printf("%02x ", iv_s2c[i]);
    printf("\n");
    
    return 0;
}
