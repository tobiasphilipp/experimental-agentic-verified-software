/*
 * Cross-check harness around the cisco/hash-sigs reference (RFC 8554 LMS/HSS).
 * Two modes, hex on argv / stdout:
 *   gen <L> <lm1> <w1> [<lm2> <w2> ...]   prints three lines: <pk_hex> / <msg_hex> / <sig_hex>
 *   verify <pk_hex> <msg_hex> <sig_hex>   exit 0 if the signature verifies, 1 otherwise
 * lm/w are the small numbers: lm in {5,10,15,20,25} (LMS height), w in {1,2,4,8}.
 *
 * Built by `make xcheck` against the cloned hash-sigs library.  Not part of the
 * verified SPARK library.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include "hss.h"
#include "hss_common.h"
#include "hss_verify.h"
#include "common_defs.h"

static unsigned char priv[HSS_MAX_PRIVATE_KEY_LEN];

/* Deterministic "randomness" so harvested vectors are reproducible. */
static bool det_rng(void *output, size_t length) {
    unsigned char *p = output;
    for (size_t i = 0; i < length; i++) p[i] = (unsigned char)(0x5a + (i & 0xff));
    return true;
}
static bool upd_priv(unsigned char *p, size_t len, void *ctx) {
    (void) ctx;
    if (len > sizeof priv) return false;
    memcpy(priv, p, len);
    return true;
}

static param_set_t lm_of(int h) {
    switch (h) { case 5: return LMS_SHA256_N32_H5; case 10: return LMS_SHA256_N32_H10;
                 case 15: return LMS_SHA256_N32_H15; case 20: return LMS_SHA256_N32_H20;
                 default: return LMS_SHA256_N32_H25; }
}
static param_set_t ots_of(int w) {
    switch (w) { case 1: return LMOTS_SHA256_N32_W1; case 2: return LMOTS_SHA256_N32_W2;
                 case 4: return LMOTS_SHA256_N32_W4; default: return LMOTS_SHA256_N32_W8; }
}

static size_t from_hex(const char *h, unsigned char *o, size_t max) {
    size_t n = strlen(h) / 2;
    if (n > max) n = max;
    for (size_t i = 0; i < n; i++) sscanf(h + 2 * i, "%2hhx", &o[i]);
    return n;
}
static void put_hex(const unsigned char *b, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "gen") == 0) {
        unsigned levels = (unsigned) atoi(argv[2]);
        param_set_t lm[8], ots[8];
        for (unsigned i = 0; i < levels; i++) {
            lm[i]  = lm_of(atoi(argv[3 + 2 * i]));
            ots[i] = ots_of(atoi(argv[4 + 2 * i]));
        }
        size_t pk_len  = hss_get_public_key_len(levels, lm, ots);
        size_t sig_len = hss_get_signature_len(levels, lm, ots);
        unsigned char pk[HSS_MAX_PUBLIC_KEY_LEN];
        unsigned char *sig = malloc(sig_len);
        if (!pk_len || !sig_len || !sig) return 2;

        if (!hss_generate_private_key(det_rng, levels, lm, ots,
                                      upd_priv, NULL, pk, pk_len, NULL, 0, NULL))
            return 2;
        struct hss_working_key *w =
            hss_load_private_key(NULL, priv, 0, NULL, 0, NULL);
        if (!w) return 2;

        const unsigned char msg[] = "cross-check message";
        size_t msg_len = sizeof msg - 1;
        if (!hss_generate_signature(w, upd_priv, NULL, msg, msg_len,
                                    sig, sig_len, NULL))
            return 2;

        put_hex(pk, pk_len);
        put_hex(msg, msg_len);
        put_hex(sig, sig_len);
        return 0;
    }

    if (argc == 5 && strcmp(argv[1], "verify") == 0) {
        static unsigned char pk[HSS_MAX_PUBLIC_KEY_LEN], msg[4096], sig[200000];
        size_t pk_len  = from_hex(argv[2], pk,  sizeof pk);
        size_t msg_len = from_hex(argv[3], msg, sizeof msg);
        size_t sig_len = from_hex(argv[4], sig, sizeof sig);
        bool ok = hss_validate_signature(pk, msg, msg_len, sig, sig_len, NULL);
        return ok ? 0 : 1;
    }

    fprintf(stderr, "usage: lms_ref gen <L> <lm1> <w1> ... | verify <pk> <msg> <sig>\n");
    return 2;
}
