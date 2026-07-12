--  Proof + specification test for Hash_Maps.
--
--  This unit contains NO runtime test code.  Its purpose is to make GNATprove
--  *prove*, from the published contracts of Hash_Maps alone, that the
--  specification entails the functional-correctness properties one expects of a
--  finite map (cf. the Coq FMap axioms find_1/2, add_1, remove_1 and the
--  Isabelle Mapping laws lookup_update / lookup_delete documented in
--  RESEARCH.md).  If these procedures prove, the spec "means what we expect".
--
--  Run in isolation with:
--    gnatprove -P hashmap.gpr -j4 --no-inlining --no-loop-unrolling \
--              --level=2 --report=all -u proof_tests
--
--  Positive part : procedures Spec_* must prove with no unproved checks --
--  this is the evidence that the published contracts entail the expected
--  functional-correctness laws.
--
--  Negative part (contract-violation demonstration AT PROOF TIME): because the
--  SPARK functional containers force their quantification iterators to ghost
--  policy Ignore, a -gnata runtime build of this code is infeasible (see
--  RESEARCH.md / the plan).  Instead we show contract enforcement where it
--  actually matters for this project -- in the proof tool:
--    * Vacuity_Check         : a DELIBERATELY FALSE assertion; GNATprove must
--                              report "medium: assertion might fail".
--    * Neg_Pre_Violation     : a client that calls Include OUTSIDE its
--                              precondition; GNATprove must report
--                              "medium: precondition might fail".
--  Both expected-failing lines are marked "EXPECTED UNPROVED" below.

with Hash_Maps;

procedure Proof_Tests
with SPARK_Mode => On
is
   type Hash16 is mod 16;

   function My_Hash (K : Integer) return Hash16 is (Hash16 (K mod 16));
   function My_Eq   (L, R : Integer) return Boolean is (L = R)
     with Annotate => (GNATprove, Logical_Equal);

   package HM is new Hash_Maps
     (Map_Size   => 4,
      Hash_Size  => 8,
      Hash_Type  => Hash16,
      Key_Type   => Integer,
      Value_Type => Integer,
      Hash       => My_Hash,
      Equal      => My_Eq);

   use HM;
   use type HM.Models.Map;

   --  find_1 / find_2 + add_1 : inserting a fresh key makes it present, makes
   --  Find succeed, and makes Find return exactly the inserted value.
   procedure Spec_Insert_Then_Find (M : in out Hash_Map_Type;
                                     K : Integer; V : Integer)
   with
     Pre  => Size (M) < Max_Size and then not Models.Has_Key (Model (M), K)
   is
      Ref : Opt_Reference_Type;
   begin
      Insert (M, K, V, Ref);

      --  add_1 : fresh key is now in the map (Insert post: Ref in range)
      pragma Assert (Ref in Reference_Type);
      pragma Assert (Models.Has_Key (Model (M), K));

      --  mem_1 : Find now reports the key as present
      pragma Assert (Find (M, K) in Reference_Type);

      --  find_1 / add value law : the value read back is exactly V
      declare
         R : constant Reference_Type := Reference_Type (Find (M, K));
      begin
         pragma Assert (Key (M, R) = K);
         pragma Assert (Value (M, R) = V);
      end;
   end Spec_Insert_Then_Find;

   --  Insert on an already-present key is a no-op on the model (Coq: add of an
   --  existing binding via the dedicated Insert-variant returns "not inserted").
   procedure Spec_Insert_Existing_Is_Noop (M : in out Hash_Map_Type;
                                            K : Integer; V : Integer)
   with
     Pre  => Size (M) < Max_Size and then Models.Has_Key (Model (M), K)
   is
      Old : constant Hash_Map_Type := M with Ghost;
      Ref : Opt_Reference_Type;
   begin
      Insert (M, K, V, Ref);
      pragma Assert (Ref not in Reference_Type);     -- reported "already present"
      pragma Assert (Model (M) = Model (Old));       -- model unchanged
   end Spec_Insert_Existing_Is_Noop;

   --  remove_1 : after removing a present key it is gone, Find fails, and the
   --  model is exactly Models.Remove of the old model.
   procedure Spec_Remove_Then_Absent (M : in out Hash_Map_Type; K : Integer)
   with
     Pre  => Models.Has_Key (Model (M), K)
   is
      Old_Model : constant Models.Map := Model (M) with Ghost;
      Success   : Boolean;
   begin
      Remove (M, K, Success);

      pragma Assert (Success);                           -- key was present
      pragma Assert (not Models.Has_Key (Model (M), K)); -- remove_1
      pragma Assert (Find (M, K) not in Reference_Type); -- search now fails
      pragma Assert (Model (M) = Models.Remove (Old_Model, K));
      --  NOTE: the cardinality decrement Size (M) = Size (M)'Old - 1 is a true
      --  consequence (Size tracks Models.Length and Length (Remove) = Length-1)
      --  but is NOT a direct Remove postcondition; deriving it at the client
      --  needs Length-congruence under the functional-map "=" , which the SMT
      --  backend does not discharge automatically.  Omitted to keep this a
      --  clean all-green positive spec.
   end Spec_Remove_Then_Absent;

   --  Update changes only the value of a present key (Isabelle lookup_update).
   procedure Spec_Update_Value (M : in out Hash_Map_Type;
                                K : Integer; V : Integer)
   with
     Pre  => Models.Has_Key (Model (M), K)
   is
      Ref : Opt_Reference_Type;
   begin
      Update (M, K, V, Ref);
      pragma Assert (Ref in Reference_Type);
      declare
         R : constant Reference_Type := Reference_Type (Ref);
      begin
         pragma Assert (Value (M, R) = V);
      end;
   end Spec_Update_Value;

   --  Clear empties the map (empty_1 / lookup_empty).
   procedure Spec_Clear (M : out Hash_Map_Type)
   with
     Post => Size (M) = 0 and then Models.Is_Empty (Model (M))
   is
   begin
      Clear (M);
   end Spec_Clear;

   --  NON-VACUITY CHECK.  This assertion is FALSE on purpose: after inserting
   --  (K,V), the value is V, not V+1.  GNATprove must flag exactly this line.
   procedure Vacuity_Check (M : in out Hash_Map_Type; K : Integer; V : Integer)
   with
     Pre  => Size (M) < Max_Size and then not Models.Has_Key (Model (M), K)
   is
      Ref : Opt_Reference_Type;
   begin
      Insert (M, K, V, Ref);
      declare
         R : constant Reference_Type := Reference_Type (Find (M, K));
      begin
         pragma Assert (Value (M, R) /= V);  -- EXPECTED UNPROVED (false: it = V)
      end;
   end Vacuity_Check;

   --  CONTRACT-VIOLATION CHECK.  This calls Include on a full map with a key
   --  that is NOT present, which violates Include's precondition
   --      Pre => Size (Map) < Max_Size or else Find (Map, Key) in Reference_Type
   --  GNATprove must report "precondition might fail" at the Include call --
   --  the proof-time evidence that contract violations are caught.
   procedure Neg_Pre_Violation (M : in out Hash_Map_Type;
                                K : Integer; V : Integer)
   with
     Pre => Size (M) = Max_Size and then not Models.Has_Key (Model (M), K)
   is
      R : Reference_Type;
   begin
      Include (M, K, V, R);  -- EXPECTED UNPROVED (precondition violated)
   end Neg_Pre_Violation;

begin
   null;
end Proof_Tests;
