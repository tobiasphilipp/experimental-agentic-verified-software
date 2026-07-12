# SPARK Language Subset Basics

SPARK is a formally defined subset of Ada designed for formal verification. The "Silver" level and above require following specific rules to allow `gnatprove` to reason about the code.

## Core Restrictions

- **No Access Types**: Pointers (access types) are generally forbidden in traditional SPARK (though "SPARK 2014" allows limited ownership models).
- **No Side Effects in Functions**: Functions must be "pure" (no global state modification) unless marked otherwise.
- **Controlled Aliasing**: Multiple names for the same memory location are restricted.
- **No Goto**: `goto` statements are prohibited.
- **Exception Handling**: SPARK code is usually designed to be "exception-free" (proven to not raise exceptions).

## Key Aspects and Pragmas

- `SPARK_Mode => On`: Activates SPARK analysis for a package or subprogram.
- `Pre => ...`: Preconditions (what must be true before calling).
- `Post => ...`: Postconditions (what is guaranteed after calling).
- `Contract_Cases => ...`: Specifies behavior for different input ranges.
- `Depends => ...`: Flow dependency (which inputs affect which outputs).
- `Global => ...`: Specifies which global variables are accessed.

## Example

```ada
package Math_Utils is
   pragma SPARK_Mode (On);

   procedure Swap (X, Y : in out Integer)
     with
       Post => X = Y'Old and Y = X'Old;

end Math_Utils;
```
