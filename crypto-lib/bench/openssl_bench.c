/*
 * Matched OpenSSL micro-benchmark — the baseline for `make bench`.
 *
 * BENCHMARK-ONLY: this file is NOT part of the verified SPARK.Crypto library
 * (which is pure Ada and links no -lcrypto).  It exists solely so `make bench`
 * can compare the native primitives against OpenSSL on identical methodology.
 *
 * Mirrors tools/crypto_bench.adb exactly: same algorithms, same input sizes,
 * monotonic clock, warm-up, iteration auto-scaling to >= ~0.5 s, K repeats with
 * the minimum time reported (plus median), an accumulator that defeats dead-code
 * elimination, and one timed "operation" = process the whole S-byte buffer.
 *
 * Output: one "key=value" line per (algorithm, size), with impl=openssl.
 */
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>

enum alg {
    A_SHA256, A_SHA512, A_SHA3_256, A_SHA3_512,
    A_SHAKE128, A_SHAKE256, A_AES128, A_AES256, A_COUNT
};
static const char *alg_name[A_COUNT] = {
    "SHA256", "SHA512", "SHA3-256", "SHA3-512",
    "SHAKE128", "SHAKE256", "AES-128-ECB", "AES-256-ECB"
};

static const size_t sizes[] = {64, 256, 1024, 8192, 16384, 1048576};
#define N_SIZES (sizeof(sizes) / sizeof(sizes[0]))
#define MAX_SIZE 1048576u

static unsigned char input[MAX_SIZE];
static unsigned char outbuf[MAX_SIZE + 16];
static unsigned char key16[16], key32[32];
static unsigned char acc = 0;

static EVP_MD_CTX *md_ctx;
static EVP_CIPHER_CTX *c_ctx;

static double now_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double) ts.tv_sec + (double) ts.tv_nsec * 1e-9;
}

static void digest_op(const EVP_MD *md, size_t s) {
    unsigned char out[64];
    unsigned int len = 0;
    EVP_Digest(input, s, out, &len, md, NULL);
    acc ^= out[0];
}

static void xof_op(const EVP_MD *md, size_t s) {
    unsigned char out[32];
    EVP_DigestInit_ex(md_ctx, md, NULL);
    EVP_DigestUpdate(md_ctx, input, s);
    EVP_DigestFinalXOF(md_ctx, out, sizeof(out));
    acc ^= out[0];
}

static void aes_op(const EVP_CIPHER *c, const unsigned char *key, size_t s) {
    int outl = 0;
    EVP_EncryptInit_ex(c_ctx, c, NULL, key, NULL);
    EVP_CIPHER_CTX_set_padding(c_ctx, 0);
    EVP_EncryptUpdate(c_ctx, outbuf, &outl, input, (int) s);
    acc ^= outbuf[0];
}

static void one_op(enum alg a, size_t s) {
    switch (a) {
        case A_SHA256:   digest_op(EVP_sha256(), s); break;
        case A_SHA512:   digest_op(EVP_sha512(), s); break;
        case A_SHA3_256: digest_op(EVP_sha3_256(), s); break;
        case A_SHA3_512: digest_op(EVP_sha3_512(), s); break;
        case A_SHAKE128: xof_op(EVP_shake128(), s); break;
        case A_SHAKE256: xof_op(EVP_shake256(), s); break;
        case A_AES128:   aes_op(EVP_aes_128_ecb(), key16, s); break;
        case A_AES256:   aes_op(EVP_aes_256_ecb(), key32, s); break;
        default: break;
    }
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *) a, y = *(const double *) b;
    return (x > y) - (x < y);
}

static void bench(enum alg a, size_t s) {
    const int warm = 3, reps = 5;
    long long iters = 1;
    double t0, elapsed = 0.0, times[5];
    int i, r;

    for (i = 0; i < warm; i++) one_op(a, s);

    /* Calibrate: grow iters until a batch takes >= 0.1 s. */
    for (;;) {
        t0 = now_seconds();
        for (long long k = 0; k < iters; k++) one_op(a, s);
        elapsed = now_seconds() - t0;
        if (elapsed >= 0.1 || iters > (1LL << 34)) break;
        iters *= 2;
    }
    if (elapsed > 0.0) {
        long long scaled = (long long) ((double) iters * (0.5 / elapsed));
        iters = scaled > 1 ? scaled : 1;
    }

    for (r = 0; r < reps; r++) {
        t0 = now_seconds();
        for (long long k = 0; k < iters; k++) one_op(a, s);
        times[r] = now_seconds() - t0;
    }
    qsort(times, reps, sizeof(double), cmp_double);

    double min_s = times[0] > 1e-12 ? times[0] : 1e-12;
    double med_s = times[reps / 2] > 1e-12 ? times[reps / 2] : 1e-12;
    double bytes = (double) s * (double) iters;
    double ns_op = min_s / (double) iters * 1e9;
    double mbps = bytes / min_s / 1e6;
    double mbps_med = bytes / med_s / 1e6;

    printf("impl=openssl alg=%s size=%zu iters=%lld ns_per_op=%.2f "
           "mbps=%.2f mbps_median=%.2f\n",
           alg_name[a], s, iters, ns_op, mbps, mbps_med);
    fflush(stdout);
}

#include <stdlib.h>

int main(void) {
    size_t i;
    enum alg a;

    for (i = 0; i < MAX_SIZE; i++) input[i] = (unsigned char) ((i * 7 + 1) & 0xff);
    for (i = 0; i < 16; i++) key16[i] = (unsigned char) ((i * 5 + 3) & 0xff);
    for (i = 0; i < 32; i++) key32[i] = (unsigned char) ((i * 5 + 3) & 0xff);

    md_ctx = EVP_MD_CTX_new();
    c_ctx = EVP_CIPHER_CTX_new();
    if (md_ctx == NULL || c_ctx == NULL) return 1;

    for (a = 0; a < A_COUNT; a++)
        for (i = 0; i < N_SIZES; i++)
            bench(a, sizes[i]);

    printf("acc=%u\n", (unsigned) acc);
    EVP_MD_CTX_free(md_ctx);
    EVP_CIPHER_CTX_free(c_ctx);
    return 0;
}
