/*
 * ct_poison.c — Valgrind/TIMECOP client-request shim.
 *
 * Poisoning a secret buffer marks it "undefined" for Memcheck; any conditional
 * branch or memory address subsequently derived from it raises a Memcheck
 * "Conditional jump or move depends on uninitialised value(s)" — that is the
 * constant-time violation, reported with the originating source line.
 */
#include <valgrind/memcheck.h>

void ct_poison(void *p, unsigned long n)
{
   (void) VALGRIND_MAKE_MEM_UNDEFINED(p, n);
}

void ct_unpoison(void *p, unsigned long n)
{
   (void) VALGRIND_MAKE_MEM_DEFINED(p, n);
}
