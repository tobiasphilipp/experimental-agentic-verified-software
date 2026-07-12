/*
 * dudect_c.c — dudect statistical-timing harness for the constant-time
 * primitives.  Two input classes (fixed-zero vs random secret); dudect times
 * many executions of each and runs Welch's t-test.  |t| staying small (< ~10)
 * across a large measurement budget is evidence of data-independent timing —
 * the empirical complement to the analytic TIMECOP check.
 *
 * run_dudect() is called from the Ada main (ct_dudect.adb) so the GNAT runtime
 * is elaborated before the exported Ada ops run.
 */
#define DUDECT_IMPLEMENTATION
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "dudect.h"

/* Exported by CT_Ops (Ada). */
extern void ct_aes_op(const uint8_t *in, uint8_t *out);
extern void ct_x25519_op(const uint8_t *in, uint8_t *out);
extern void ct_ed25519_op(const uint8_t *in, uint8_t *out);
extern void ct_aesctr_op(const uint8_t *in, uint8_t *out);
extern void ct_aesbs_op(const uint8_t *in, uint8_t *out);
extern void ct_hmac_op(const uint8_t *in, uint8_t *out);
extern void ct_sha512_op(const uint8_t *in, uint8_t *out);

#define SECRET_LEN 32
#define OUT_LEN    64

static void (*g_op)(const uint8_t *, uint8_t *) = 0;

uint8_t do_one_computation(uint8_t *data)
{
   uint8_t out[OUT_LEN];
   g_op(data, out);
   return out[0];
}

void prepare_inputs(dudect_config_t *c, uint8_t *input_data, uint8_t *classes)
{
   randombytes(input_data, c->number_measurements * c->chunk_size);
   for (size_t i = 0; i < c->number_measurements; i++) {
      classes[i] = randombit();
      if (classes[i] == 0)
         /* class 0: fixed secret (all zero); class 1: random (left as is). */
         memset(input_data + i * c->chunk_size, 0x00, c->chunk_size);
   }
}

/* which: 0=aes 1=x25519 2=ed25519 ; returns 1 if dudect concluded leakage. */
int run_dudect(int which, int batches, int measurements)
{
   if      (which == 0) g_op = ct_aes_op;
   else if (which == 1) g_op = ct_x25519_op;
   else if (which == 2) g_op = ct_ed25519_op;
   else if (which == 3) g_op = ct_aesctr_op;
   else if (which == 4) g_op = ct_aesbs_op;
   else if (which == 5) g_op = ct_hmac_op;
   else if (which == 6) g_op = ct_sha512_op;
   else return 2;

   dudect_config_t config = {
      .chunk_size = SECRET_LEN,
      .number_measurements = (size_t) (measurements > 0 ? measurements : 100000),
   };
   dudect_ctx_t ctx;
   dudect_init(&ctx, &config);

   dudect_state_t state = DUDECT_NO_LEAKAGE_EVIDENCE_YET;
   for (int i = 0; i < batches && state == DUDECT_NO_LEAKAGE_EVIDENCE_YET; i++)
      state = dudect_main(&ctx);

   dudect_free(&ctx);
   return state == DUDECT_LEAKAGE_FOUND ? 1 : 0;
}
