# Summary of SPARK Concepts (learn.adacore.com)

Key takeaways for writing high-assurance SPARK code.

## 1. The 5 Levels of Assurance

- **Stone**: Ada code with SPARK_Mode, but only using the SPARK subset syntax.
- **Bronze**: Flow analysis (no uninitialized variables, correct data flow).
- **Silver**: Absence of Run-Time Errors (AoRTE) - proven no overflows, index-out-of-bounds, etc.
- **Gold**: Functional correctness - code matches its formal specification (contracts).
- **Platinum**: Full formal verification including specialized properties (security, safety).

## 2. Flow Analysis

Checks that:
- Variables are initialized before use.
- Information flow matches the `Depends` and `Global` contracts.
- No hidden state is being modified.

## 3. Loop Invariants

Crucial for "Silver" and above. A `Loop_Invariant` must hold:
1. Before the loop starts.
2. After each iteration of the loop.
It "carries" the information the prover needs to reason about the loop's effect.

## 4. Ghost Code

Code marked with `with Ghost` or `pragma Ghost`.
- Used only for verification (contracts, lemmas).
- Removed by the compiler in the final binary.
- Allows defining complex properties without affecting production performance.

## 5. Formal Container Library

Standard Ada containers are hard to prove. Use the `Ada.Containers.Functional_Vectors` or `Ada.Containers.Formal_Indefinite_Vectors` which are designed for SPARK analysis.

## 6. Type Invariants

Define properties that must always hold for a type (e.g., "The balance must never be negative").
```ada
type Account is private
  with Type_Invariant => Balance (Account) >= 0;
```
