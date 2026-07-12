# hash_maps

A formally verified, open-addressing hash map (SPARK). Lookup/insert hash the
key to an index `Hash_Index` into the `Refs` array, then probe linearly to the
right (wrapping at the bounds) to the first free slot. `Refs` holds *references*
into a separate `Tups` pool that owns the actual `(Key, Value)` records; the pool
(`Pools`) is itself a verified allocator (a free-list over a fixed cell array).
Deletion uses Knuth's Algorithm R (backward-shift) to keep the probe runs gap-free.

Everything is proved with no residual axioms: `gnatprove -P hashmap.gpr` reports
**0 unproved VCs** for the two real instantiations (`Main.Hash_Map`,
`Main.Interner.Maps`). The single justified check is an unrelated heap-init flow
artifact in the `SPARK_Mode => Off` driver.

## Sizing constraint — read before instantiating

`Hash_Size` **must be strictly greater than `Map_Size`** (enforced by a
`Compile_Time_Error`). This is not just a load-factor preference, it is required
for *correctness*:

- `Max_Size = Map_Size` is the capacity, so `Size <= Map_Size < Hash_Size` ⇒ the
  table always has at least one empty slot. Open addressing needs that empty slot
  as a probe-run terminator.
- A 100%-full table would make the no-gap invariant (below) *vacuously true* for
  every arrangement, which in turn would admit tables that are not reachable by
  insertion and on which backward-shift deletion silently corrupts reachability.
  (A machine-checked counterexample lives in `scratch/scratch_ce`.)

So pick `Hash_Size` a good margin above `Map_Size` — e.g. the production
instances use `Map_Size = 2**20`, `Hash_Size = 2**24`.

## How correctness is specified

The map refines `SPARK.Containers.Functional.Maps`: `Model (Map)` is the
abstract key→value map, and every public operation's postcondition is stated
against it (`Insert` adds, `Remove` removes, `Include` upserts, …). Two ghost
properties carry the proof internally:

- **`Keys_Consecutive`** — the no-gap invariant: for every occupied slot `I`
  holding a key with home `Hash_Index`, all slots cyclically between the home and
  `I` are occupied. This is what makes a key reachable from its home, and it is
  re-established after every operation (the hard case being `Remove`'s shift).
- **`Tups_Ok`** — pool consistency (`Valid` pool, every live `Refs` entry points
  to a used cell). Threaded through the internal lemmas because a type invariant
  is *not* assumed for body-internal subprograms.

`Remove` maintains a *hole-adjusted* form of the no-gap invariant during the
backward shift and collapses it back to `Keys_Consecutive` at the empty slot the
walk is guaranteed to reach (it cannot wrap a full table — see the sizing
constraint). `not Is_Full` at the pool `Store` sites is discharged from a type
invariant that bounds the pool free-list length below by `Max_Size - Size`.

## Building, proving, testing

```sh
# Build the demo driver (reads add/rm commands on stdin):
gprbuild -P hashmap.gpr

# Prove (the canonical flags; ~minutes):
gnatprove -P hashmap.gpr -j4 --no-inlining --no-loop-unrolling \
          --level=3 --report=all --output=oneline

# Spec/proof test harness — proves the published contracts are usable, and
# intentionally leaves exactly two checks unproved (Vacuity_Check, a deliberately
# false assertion; Neg_Pre_Violation, a deliberate precondition violation):
gnatprove -P proof_tests.gpr -j4 --no-inlining --no-loop-unrolling --level=3
```

`proof_tests.adb` is a *separate* generic instance with its own project so the
main project's VC count tracks only the production instances. The `scratch/`
directory holds throwaway standalone models used to prototype the trickier lemmas
(cyclic-`Between` ordering, the exit collapse, the free-slot counting argument).

## Notes for maintainers

`NEXT_STEPS.md` records how the two research-grade obstacles were closed (the
backward-shift restoration and `not Is_Full`); `LEARNINGS.md` distills the
reusable SPARK techniques (slot-quantified invariants, totalized ghost models,
maintained inequalities instead of cardinality pigeonholes, and the discipline of
disproving a stuck obligation with a concrete counterexample).
