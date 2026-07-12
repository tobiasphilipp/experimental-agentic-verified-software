/*
 * Cross-check harness around the XMSS/xmss-reference (RFC 8391).  Hex on
 * argv / stdout, mirroring interop/lms_ref.c:
 *   gen    xmss|mt <oid>                 prints <pk_hex> / <msg_hex> / <sig_hex>
 *   verify xmss|mt <pk> <msg> <sig>      exit 0 if it verifies, 1 otherwise
 * The reference signed message is signature||message; we emit/consume the bare
 * signature (the first sig_bytes) and reattach the message for sign_open.
 *
 * Built by `make xcheck`; not part of the verified SPARK library.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "xmss.h"
#include "params.h"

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
    if (argc < 3) goto usage;
    int is_mt = (strcmp(argv[2], "mt") == 0);

    if (strcmp(argv[1], "gen") == 0 && argc == 4) {
        uint32_t oid = (uint32_t) strtoul(argv[3], NULL, 0);
        xmss_params p;
        if (is_mt ? xmssmt_parse_oid(&p, oid) : xmss_parse_oid(&p, oid)) return 2;

        unsigned char *pk = malloc(XMSS_OID_LEN + p.pk_bytes);
        unsigned char *sk = malloc(XMSS_OID_LEN + p.sk_bytes);
        const unsigned char msg[] = "cross-check message";
        unsigned long long mlen = sizeof msg - 1;
        unsigned char *sm = malloc(p.sig_bytes + mlen);
        unsigned long long smlen = 0;
        if (!pk || !sk || !sm) return 2;

        if (is_mt ? xmssmt_keypair(pk, sk, oid) : xmss_keypair(pk, sk, oid)) return 2;
        if (is_mt ? xmssmt_sign(sk, sm, &smlen, msg, mlen)
                  : xmss_sign(sk, sm, &smlen, msg, mlen)) return 2;

        put_hex(pk, XMSS_OID_LEN + p.pk_bytes);
        put_hex(msg, mlen);
        put_hex(sm, p.sig_bytes);            /* bare signature (drop appended msg) */
        return 0;
    }

    if (strcmp(argv[1], "verify") == 0 && argc == 6) {
        static unsigned char pk[4096], msg[4096], sig[200000], sm[204096], mout[204096];
        size_t pk_len  = from_hex(argv[3], pk,  sizeof pk);
        size_t msg_len = from_hex(argv[4], msg, sizeof msg);
        size_t sig_len = from_hex(argv[5], sig, sizeof sig);
        (void) pk_len;
        memcpy(sm, sig, sig_len);
        memcpy(sm + sig_len, msg, msg_len);  /* reattach message */
        unsigned long long mout_len = 0;
        int r = is_mt
            ? xmssmt_sign_open(mout, &mout_len, sm, sig_len + msg_len, pk)
            : xmss_sign_open(mout, &mout_len, sm, sig_len + msg_len, pk);
        return r == 0 ? 0 : 1;
    }

usage:
    fprintf(stderr, "usage: xmss_ref gen xmss|mt <oid> | verify xmss|mt <pk> <msg> <sig>\n");
    return 2;
}
