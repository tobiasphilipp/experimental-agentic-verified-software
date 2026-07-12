with Certificates_Test_Support; use Certificates_Test_Support;
--  RFC 5280 §6.1.3-6.1.6 policy-tree processing.  Certificates carrying real
--  certificatePolicies / policyConstraints are hand-built (Validate only parses;
--  it does not check signatures) and run through SPARK.Certificates.Policy_Tree.Validate.

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Writer;       use SPARK.Certificates.Writer;
with SPARK.Certificates.OID;
with SPARK.Certificates.Chain;
with SPARK.Certificates.Policy_Tree;

package body Policy_Tree_Tests is

   package CH renames SPARK.Certificates.Chain;
   package PT renames SPARK.Certificates.Policy_Tree;

   CN_OID   : constant Byte_Array := (16#55#, 16#04#, 16#03#);
   Comp_OID : Byte_Array renames OID.Composite_MLDSA65_Ed25519;
   P_A : constant Byte_Array := (16#2A#, 16#03#, 16#04#);
   P_B : constant Byte_Array := (16#2A#, 16#03#, 16#05#);

   function Str (S : String) return Byte_Array is
      V : Byte_Array (1 .. S'Length);
   begin
      for K in 0 .. S'Length - 1 loop
         V (1 + K) := Byte (Character'Pos (S (S'First + K)));
      end loop;
      return V;
   end Str;

   function PS (S : String) return Builder is (Wrap (16#13#, Raw (Str (S))));
   function Name (CN : String) return Builder is
     (Seq (Set_TLV (Seq (OID_V (CN_OID) & PS (CN)))));

   --  Extensions.
   function BC_Ext return Builder is
     (Seq (OID_V (OID.Basic_Constraints) & Oct (Seq (Bool (True)))));
   function CP_Ext (P : Byte_Array) return Builder is
     (Seq (OID_V (OID.Cert_Policies) & Oct (Seq (Seq (OID_V (P))))));
   --  policyConstraints { requireExplicitPolicy [0] R }.
   function REP_Ext (R : Natural) return Builder is
     (Seq (OID_V (OID.Policy_Constraints) & Bool (True)
           & Oct (Seq (Wrap (16#80#, Raw ((1 => Byte (R))))))));

   --  A structurally-parseable certificate carrying Exts.
   function Make_Cert (Issuer, Subject : String; Exts : Builder) return Byte_Array is
      Dummy : constant Byte_Array (1 .. 4) := (others => 0);
      TBS : constant Builder :=
        Seq (Explicit (16#A0#, Int_V ((1 => 2)))
             & Int_V ((1 => 1))
             & Seq (OID_V (Comp_OID))
             & Name (Issuer)
             & Seq (UTCTime ("250101000000Z") & UTCTime ("350101000000Z"))
             & Name (Subject)
             & Seq (Seq (OID_V (Comp_OID)) & Bits (Dummy))
             & Explicit (16#A3#, Seq (Exts)));
      TBSb : constant Byte_Array := To_Bytes (TBS);
   begin
      return To_Bytes (Seq (Raw (TBSb) & Seq (OID_V (Comp_OID)) & Bits (Dummy)));
   end Make_Cert;

   function One (Oid : Byte_Array) return PT.User_Policy_Set is
      R : PT.User_Policy_Set;
   begin
      R.Count := 1;
      R.Items (1) := PT.To_OID (Oid);
      return R;
   end One;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  No policies anywhere: acceptable unless explicit policy is required.
   procedure Test_No_Policy (T : in out Fixture) is
      pragma Unreferenced (T);
      Arr : constant CH.Chain_Array (1 .. 2) :=
        (1 => CH.To_Cert (Make_Cert ("Root", "Leaf", BC_Ext)),
         2 => CH.To_Cert (Make_Cert ("Root", "Root", BC_Ext)));
   begin
      Assert (PT.Validate (Arr) = Valid, "no policies, explicit not required => Valid");
      Assert (PT.Validate (Arr, Require_Explicit => True) = Policy_Violation,
              "no policies, explicit required => Policy_Violation");
   end Test_No_Policy;

   --  A consistent policy P_A down the chain.
   procedure Test_Consistent (T : in out Fixture) is
      pragma Unreferenced (T);
      Arr : constant CH.Chain_Array (1 .. 3) :=
        (1 => CH.To_Cert (Make_Cert ("Inter", "Leaf",  CP_Ext (P_A))),
         2 => CH.To_Cert (Make_Cert ("Root",  "Inter", CP_Ext (P_A))),
         3 => CH.To_Cert (Make_Cert ("Root",  "Root",  BC_Ext)));
   begin
      Assert (PT.Validate (Arr, One (P_A), Require_Explicit => True) = Valid,
              "consistent policy P_A satisfies user {P_A}");
      Assert (PT.Validate (Arr, One (P_B), Require_Explicit => True) = Policy_Violation,
              "user {P_B} not in the path => Policy_Violation");
   end Test_Consistent;

   --  Disjoint policies: the leaf's P_A does not chain through the P_B issuer.
   procedure Test_Disjoint (T : in out Fixture) is
      pragma Unreferenced (T);
      Arr : constant CH.Chain_Array (1 .. 3) :=
        (1 => CH.To_Cert (Make_Cert ("Inter", "Leaf",  CP_Ext (P_A))),
         2 => CH.To_Cert (Make_Cert ("Root",  "Inter", CP_Ext (P_B))),
         3 => CH.To_Cert (Make_Cert ("Root",  "Root",  BC_Ext)));
   begin
      Assert (PT.Validate (Arr, One (P_A), Require_Explicit => True) = Policy_Violation,
              "disjoint policies => Policy_Violation");
   end Test_Disjoint;

   --  requireExplicitPolicy asserted via the intermediate's policyConstraints.
   procedure Test_Require_Explicit_Ext (T : in out Fixture) is
      pragma Unreferenced (T);
      Arr : constant CH.Chain_Array (1 .. 3) :=
        (1 => CH.To_Cert (Make_Cert ("Inter", "Leaf",  CP_Ext (P_A))),
         2 => CH.To_Cert (Make_Cert ("Root",  "Inter", CP_Ext (P_A) & REP_Ext (0))),
         3 => CH.To_Cert (Make_Cert ("Root",  "Root",  BC_Ext)));
   begin
      Assert (PT.Validate (Arr, One (P_A)) = Valid,
              "requireExplicitPolicy ext + matching policy => Valid");
      Assert (PT.Validate (Arr, One (P_B)) = Policy_Violation,
              "requireExplicitPolicy ext + non-matching user => Policy_Violation");
   end Test_Require_Explicit_Ext;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("PolicyTree: no policies / explicit", Test_No_Policy'Access));
      S.Add_Test (Caller.Create ("PolicyTree: consistent policy", Test_Consistent'Access));
      S.Add_Test (Caller.Create ("PolicyTree: disjoint policies", Test_Disjoint'Access));
      S.Add_Test (Caller.Create ("PolicyTree: requireExplicitPolicy ext", Test_Require_Explicit_Ext'Access));
      return S;
   end Suite;

end Policy_Tree_Tests;
