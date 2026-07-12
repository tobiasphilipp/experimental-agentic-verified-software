with AUnit.Test_Suites;

--  Aggregates the three per-algorithm AUnit suites into one.
package Combined_Suite is
   function Suite return AUnit.Test_Suites.Access_Test_Suite;
end Combined_Suite;
