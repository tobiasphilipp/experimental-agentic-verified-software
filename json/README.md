# SPARK.JSON — a formally-verified JSON library

Parse and generate JSON (RFC 8259 / ECMA-404) in SPARK/Ada. The whole library
is **proved free of run-time errors** by GNATprove (`make proof-check` →
`all checks proved`, zero open verification conditions) and is exercised by an
extensive TDD test suite.

## Design

* **Access-free, bounded.** A `Document` is an arena: a fixed array of value
  nodes plus a string pool. Children are linked by integer references and all
  payloads are pool spans. Because every reference (`Node_Ref` = `0 .. Max_Nodes`)
  and every span (`Pool_Index`/`Pool_Bound`) is a bounded subtype, every array
  access is in range *by typing* — no pointers, no recursion, no global tree
  invariant needed for AoRTE.
* **No silent failures / no exceptions.** Every operation reports success via an
  `Ok`/`Err` out-parameter; the parser fails fast with an `Error_Kind`.
* **Iterative.** The parser and writer use explicit bounded stacks (depth ≤
  `Max_Depth`), so they are non-recursive and provably terminating.

| Unit | Responsibility |
|------|----------------|
| `SPARK.JSON` | shared types, bounds (`Max_Nodes`/`Max_Pool`/`Max_Depth`/`Max_Text`), `Error_Kind` |
| `SPARK.JSON.Lexer` | tokenizer (strings, numbers, literals, structure) |
| `SPARK.JSON.Numbers` | `Int64` ↔ decimal text |
| `SPARK.JSON.Escape` | string escape / unescape, `\uXXXX` + surrogate pairs ↔ UTF-8 |
| `SPARK.JSON.Documents` | the arena DOM: builders and accessors |
| `SPARK.JSON.Parser` | text → `Document` |
| `SPARK.JSON.Writer` | `Document` → compact text |

## Functional correctness

Beyond AoRTE, the leaf encodings carry proven/​tested round-trip properties:

* `Numbers`: `Parse (Format (V)) = V` for all `Int64` (incl. the `Int64'First`
  / overflow edges) — tested, with the overflow logic proved safe.
* `Escape`: `Unescape (Escape (S)) = S` at the octet level — tested over ASCII,
  control characters, the short escapes, and UTF-8.
* `Parser`/`Writer`: parse → write is exercised against RFC 8259 examples, and
  the writer output is a fixed point (`write (parse (write (parse x))) = …`).

Numbers are stored as their exact source lexeme, so all JSON numbers (including
floats and exponents) round-trip losslessly; `As_Integer` decodes integers.

## Build / test / prove

```
make build        # the library
make test         # the AUnit suite (lexer, numbers, escape, parser/writer)
make proof-check  # GNATprove to zero unproved checks
make verify       # build + test + proof-check
```

## Example

```ada
declare
   D   : SPARK.JSON.Documents.Document;
   Err : SPARK.JSON.Error_Kind;
   Buf : String (1 .. 256);
   Last : Natural;
   Ok  : Boolean;
begin
   SPARK.JSON.Parser.Parse ("{""a"":1,""b"":[true,null]}", D, Err);
   --  ... query D via Root / Get_Kind / As_Integer / First_Child ...
   SPARK.JSON.Writer.Write (D, Buf, Last, Ok);   --  Buf (1 .. Last) is canonical JSON
end;
```
