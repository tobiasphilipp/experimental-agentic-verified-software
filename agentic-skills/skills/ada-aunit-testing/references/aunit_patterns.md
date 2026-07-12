# AUnit Code Patterns

Copy-ready, syntactically valid Ada for an AUnit suite. The layout below avoids dynamic
allocation, so it works on both full and restricted run-times (ZFP, Ravenscar). Read
`restricted_runtimes.md` alongside this file when targeting a restricted profile.

## Contents

1. Architectural components (what each type is for)
2. Unit under test (with Ada 2012 contracts)
3. Simple test case (spec + body)
4. Static suite composition (no heap)
5. Main driver / runner
6. Fixtures with Set_Up / Tear_Down
7. Testing generics
8. Testing OOP / Liskov substitution
9. Reporters and report output

---

## 1. Architectural components

| Component | Namespace | Role |
| :-- | :-- | :-- |
| `Simple_Test_Case` | `AUnit.Simple_Test_Cases` | Basic stateless test unit (≈ CppUnit TestCase). |
| `Test_Fixture` | `AUnit.Test_Fixtures` | Adds `Set_Up`/`Tear_Down` for stateful tests (≈ TestFixture). |
| `Test_Caller` | `AUnit.Test_Caller` | Generic wrapper binding fixture methods into a suite (≈ TestCaller). |
| `Test_Suite` | `AUnit.Test_Suites` | Composite aggregating cases/suites into a tree. |
| `Test_Runner` | `AUnit.Run` | Instantiated generic procedure that drives a suite into a reporter. |
| `Reporter` | `AUnit.Reporter.*` | Formats/serializes outcomes (Text, JUnit, XML). |

Override `Name` to identify a test and `Register_Tests` to bind routines to the framework.
Use `Simple_Test_Case` for stateless utilities; use a fixture when tests need shared,
isolated setup state (DB wrappers, sockets, hardware interfaces). `Set_Up` runs immediately
before each routine, `Tear_Down` immediately after — guaranteeing isolation.

---

## 2. Unit under test (with active contracts)

```ada
--  file: math_operations.ads
package Math_Operations is
   pragma Preelaborate;

   function Add (X, Y : Integer) return Integer
     with Pre  => (Y >= 0 and then X <= Integer'Last  - Y) or else
                  (Y <  0 and then X >= Integer'First - Y),
          Post => Add'Result = X + Y;

   function Subtract (X, Y : Integer) return Integer
     with Pre  => (Y >= 0 and then X >= Integer'First + Y) or else
                  (Y <  0 and then X <= Integer'Last  + Y),
          Post => Subtract'Result = X - Y;

end Math_Operations;
```

```ada
--  file: math_operations.adb
package body Math_Operations is
   function Add (X, Y : Integer) return Integer is
   begin
      return X + Y;
   end Add;

   function Subtract (X, Y : Integer) return Integer is
   begin
      return X - Y;
   end Subtract;
end Math_Operations;
```

---

## 3. Simple test case

```ada
--  file: math_test_cases.ads
with AUnit.Simple_Test_Cases;
with AUnit;

package Math_Test_Cases is

   type Math_Test is new AUnit.Simple_Test_Cases.Test_Case with null record;

   procedure Register_Tests (T : in out Math_Test);
   function Name (T : Math_Test) return AUnit.Message_String;

private
   procedure Test_Addition    (T : in out AUnit.Simple_Test_Cases.Test_Case'Class);
   procedure Test_Subtraction (T : in out AUnit.Simple_Test_Cases.Test_Case'Class);

end Math_Test_Cases;
```

```ada
--  file: math_test_cases.adb
with AUnit.Assertions; use AUnit.Assertions;
with Math_Operations;

package body Math_Test_Cases is

   procedure Register_Tests (T : in out Math_Test) is
      use AUnit.Simple_Test_Cases.Registration;
   begin
      Register_Routine (T, Test_Addition'Access,    "Verify Addition Operations");
      Register_Routine (T, Test_Subtraction'Access, "Verify Subtraction Operations");
   end Register_Tests;

   function Name (T : Math_Test) return AUnit.Message_String is
   begin
      return AUnit.Format ("Math_Operations Test Suite");
   end Name;

   procedure Test_Addition (T : in out AUnit.Simple_Test_Cases.Test_Case'Class) is
   begin
      Assert (Math_Operations.Add (10, 15) = 25, "Basic addition failed");
      Assert (Math_Operations.Add (-5, 5)  = 0,  "Addition with negative operand failed");
      --  Boundary cases:
      Assert (Math_Operations.Add (Integer'Last, 0) = Integer'Last, "Upper boundary failed");
   end Test_Addition;

   procedure Test_Subtraction (T : in out AUnit.Simple_Test_Cases.Test_Case'Class) is
   begin
      Assert (Math_Operations.Subtract (50, 20) = 30,  "Basic subtraction failed");
      Assert (Math_Operations.Subtract (0, 10)  = -10, "Subtraction to negative failed");
   end Test_Subtraction;

end Math_Test_Cases;
```

---

## 4. Static suite composition (no heap)

Declare components as `aliased` package-level variables so everything is allocated during
elaboration. This satisfies Ravenscar/ZFP constraints.

```ada
--  file: math_suite.ads
with AUnit.Test_Suites;

package Math_Suite is
   function Suite return AUnit.Test_Suites.Access_Test_Suite;
end Math_Suite;
```

```ada
--  file: math_suite.adb
with Math_Test_Cases;

package body Math_Suite is

   Suite_Instance : aliased AUnit.Test_Suites.Test_Suite;
   Math_Test_Case : aliased Math_Test_Cases.Math_Test;

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      Result : constant AUnit.Test_Suites.Access_Test_Suite := Suite_Instance'Access;
   begin
      AUnit.Test_Suites.Add_Test (Result, Math_Test_Case'Access);
      return Result;
   end Suite;

end Math_Suite;
```

---

## 5. Main driver / runner

```ada
--  file: run_math_tests.adb
with AUnit.Run;
with AUnit.Reporter.Text;
with Math_Suite;

procedure Run_Math_Tests is
   procedure Run_Suite is new AUnit.Run.Test_Runner (Math_Suite.Suite);
   Reporter : AUnit.Reporter.Text.Text_Reporter;
begin
   Run_Suite (Reporter);
end Run_Math_Tests;
```

Build & run:

```bash
gprbuild -P test_driver.gpr -cargs -gnata
./bin/run_math_tests
```

---

## 6. Fixtures with Set_Up / Tear_Down

Use when tests share state that must be reset between routines. `Test_Caller` binds the
fixture's primitive operations into the suite.

```ada
--  file: db_fixture.ads
with AUnit.Test_Fixtures;

package DB_Fixture is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with record
      Handle : Integer := 0;   --  stand-in for a connection/resource
   end record;

   overriding procedure Set_Up    (T : in out Fixture);
   overriding procedure Tear_Down (T : in out Fixture);

   procedure Test_Insert (T : in out Fixture);   --  a test routine on the fixture
end DB_Fixture;
```

```ada
--  file: db_fixture.adb
with AUnit.Assertions; use AUnit.Assertions;

package body DB_Fixture is
   procedure Set_Up    (T : in out Fixture) is begin T.Handle := 1; end Set_Up;
   procedure Tear_Down (T : in out Fixture) is begin T.Handle := 0; end Tear_Down;

   procedure Test_Insert (T : in out Fixture) is
   begin
      Assert (T.Handle = 1, "fixture was not set up before the test");
   end Test_Insert;
end DB_Fixture;
```

```ada
--  file: db_suite.adb (excerpt) — bind fixture methods with Test_Caller
with AUnit.Test_Caller;
with DB_Fixture;

package body DB_Suite is
   package Caller is new AUnit.Test_Caller (DB_Fixture.Fixture);

   Suite_Instance : aliased AUnit.Test_Suites.Test_Suite;

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      Result : constant AUnit.Test_Suites.Access_Test_Suite := Suite_Instance'Access;
   begin
      Result.Add_Test
        (Caller.Create ("DB : insert sets state", DB_Fixture.Test_Insert'Access));
      return Result;
   end Suite;
end DB_Suite;
```

---

## 7. Testing generics

Generic units can't run until instantiated. Instantiate the target inside the test package
body, then exercise the instance — keeps the harness independent of the generic declaration.

```ada
--  file: stack_tests.adb (excerpt)
with Generic_Stack;          --  the generic unit under test
with AUnit.Assertions; use AUnit.Assertions;

package body Stack_Tests is
   --  Instantiate the generic for a concrete type, inside the test:
   package Int_Stack is new Generic_Stack (Element_Type => Integer);

   procedure Test_Push_Pop (T : in out AUnit.Simple_Test_Cases.Test_Case'Class) is
      S : Int_Stack.Stack;
   begin
      Int_Stack.Push (S, 42);
      Assert (Int_Stack.Pop (S) = 42, "push/pop round-trip failed");
   end Test_Push_Pop;
end Stack_Tests;
```

---

## 8. Testing OOP / Liskov substitution

When a tagged type derives from a base, the derived type's test suite can inherit the
parent's assertions, verifying that the subtype doesn't break the parent's contracts under
dynamic dispatch. AUnit ships a `liskov` example demonstrating this. Structure the derived
suite to call the parent's registered routines against an object of the derived type, then
add routines for the new/overridden behavior.

---

## 9. Reporters and report output

Pass a reporter instance to the instantiated runner (Section 5). Built-in reporters:

- `AUnit.Reporter.Text.Text_Reporter` — human-readable stdout, grouped by pass/fail.
- `AUnit.Reporter.JUnit.JUnit_Reporter` — JUnit XML schema for CI pipelines.
- `AUnit.Reporter.XML.XML_Reporter` — detailed AUnit-specific XML.

Filtering: pass an `AUnit.Test_Filters.Test_Filter` instance to select/report specific tests
— useful for isolating failures in large suites.

The XML report is hierarchical: `<TestRun>` → `<Statistics>` (Tests/Failures/Errors) →
`<SuccessfulTests>` / `<FailedTests>` → `<Test>` with `<Location>` (`<File>`, `<Line>`) and
`<Exception>` (`<Type>`, `<Message>`). Parse `<Location>` and `<Exception>` in the
self-correction loop to find and diagnose failures.

```xml
<TestRun>
  <Statistics>
    <Tests>2</Tests>
    <Failures>1</Failures>
    <Errors>0</Errors>
  </Statistics>
  <FailedTests>
    <Test>
      <Name>Verify Subtraction Operations</Name>
      <Location><File>math_test_cases.adb</File><Line>38</Line></Location>
      <Exception><Type>Assertion_Error</Type><Message>Basic subtraction failed</Message></Exception>
    </Test>
  </FailedTests>
</TestRun>
```
