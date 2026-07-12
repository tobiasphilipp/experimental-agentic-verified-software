with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.DER;
with SPARK.Certificates.X509;
with SPARK.Certificates.OID;

package body SPARK.Certificates.Policy_Tree
  with SPARK_Mode => On
is
   package D renames SPARK.Certificates.DER;
   package X renames SPARK.Certificates.X509;
   package CH renames SPARK.Certificates.Chain;

   Any_Holder : constant OID_Holder :=
     (Len => 4, Data => (1 => 16#55#, 2 => 16#1D#, 3 => 16#20#, 4 => 16#00#,
                         others => 0));

   ----------------------------------------------------------------- OID values

   function To_OID (B : Byte_Array) return OID_Holder is
      R : OID_Holder;
      L : constant Natural := Natural'Min (B'Length, Max_OID);
   begin
      for K in 0 .. L - 1 loop
         R.Data (K + 1) := B (B'First + K);
      end loop;
      R.Len := L;
      return R;
   end To_OID;

   function H_Eq (A, B : OID_Holder) return Boolean is
     (A.Len = B.Len
      and then (for all K in 1 .. A.Len => A.Data (K) = B.Data (K)));

   function Is_Any (H : OID_Holder) return Boolean is (H_Eq (H, Any_Holder));

   ---------------------------------------------------------------- policy sets

   Max_Set : constant := 16;
   type Set_Items is array (1 .. Max_Set) of OID_Holder;
   type OID_Set is record
      Count : Natural range 0 .. Max_Set := 0;
      Any   : Boolean := False;
      Items : Set_Items;
   end record;

   function Set_Contains (S : OID_Set; H : OID_Holder) return Boolean is
     (for some K in 1 .. S.Count => H_Eq (S.Items (K), H));

   procedure Set_Add (S : in out OID_Set; H : OID_Holder) is
   begin
      if Set_Contains (S, H) then
         return;
      end if;
      if S.Count < Max_Set then
         S.Count := S.Count + 1;
         S.Items (S.Count) := H;
      end if;
   end Set_Add;

   function Single (H : OID_Holder) return OID_Set is
      S : OID_Set;
   begin
      S.Count := 1;
      S.Items (1) := H;
      return S;
   end Single;

   function Any_Set return OID_Set is (Count => 0, Any => True, others => <>);

   --------------------------------------------------------------- policy tree

   Max_Nodes : constant := 96;
   type P_Node is record
      Used      : Boolean := False;
      Depth     : Natural := 0;
      Parent    : Natural := 0;
      Valid     : OID_Holder;
      Valid_Any : Boolean := False;
      Exp       : OID_Set;
   end record;
   type Nodes_T is array (1 .. Max_Nodes) of P_Node;
   type Tree is record
      N        : Natural range 0 .. Max_Nodes := 0;
      Is_Null  : Boolean := False;
      Overflow : Boolean := False;
      Nodes    : Nodes_T;
   end record;

   procedure Init_Tree (T : out Tree) is
   begin
      T := (N => 1, Is_Null => False, Overflow => False, others => <>);
      T.Nodes (1) := (Used => True, Depth => 0, Parent => 0,
                      Valid => Any_Holder, Valid_Any => True,
                      Exp => Any_Set);
   end Init_Tree;

   procedure Add_Node
     (T : in out Tree; Depth : Natural; Parent : Natural;
      Valid : OID_Holder; Valid_Any : Boolean; Exp : OID_Set) is
   begin
      if T.N >= Max_Nodes then
         T.Overflow := True;
         return;
      end if;
      T.N := T.N + 1;
      T.Nodes (T.N) := (Used => True, Depth => Depth, Parent => Parent,
                        Valid => Valid, Valid_Any => Valid_Any, Exp => Exp);
   end Add_Node;

   function Has_Child (T : Tree; Idx : Natural) return Boolean is
     (for some C in 1 .. T.N => T.Nodes (C).Used and then T.Nodes (C).Parent = Idx);

   function Child_Has_Valid
     (T : Tree; Parent, Depth : Natural; Q : OID_Holder) return Boolean is
     (for some C in 1 .. T.N =>
        T.Nodes (C).Used and then T.Nodes (C).Parent = Parent
        and then T.Nodes (C).Depth = Depth
        and then not T.Nodes (C).Valid_Any and then H_Eq (T.Nodes (C).Valid, Q));

   function Child_Has_Any (T : Tree; Parent, Depth : Natural) return Boolean is
     (for some C in 1 .. T.N =>
        T.Nodes (C).Used and then T.Nodes (C).Parent = Parent
        and then T.Nodes (C).Depth = Depth and then T.Nodes (C).Valid_Any);

   function Node_Depth_Valid (T : Tree; Depth : Natural; V : OID_Holder) return Boolean is
     (for some M in 1 .. T.N =>
        T.Nodes (M).Used and then T.Nodes (M).Depth = Depth
        and then not T.Nodes (M).Valid_Any and then H_Eq (T.Nodes (M).Valid, V));

   --  Delete depth-d nodes (d from Upto downto 1) that have no children.
   procedure Prune (T : in out Tree; Upto : Natural) is
   begin
      for D in reverse 1 .. Upto loop
         for M in 1 .. T.N loop
            if T.Nodes (M).Used and then T.Nodes (M).Depth = D
              and then not Has_Child (T, M)
            then
               T.Nodes (M).Used := False;
            end if;
         end loop;
      end loop;
   end Prune;

   ------------------------------------------------------ DER extraction helpers

   procedure Step
     (Buf : Byte_Array; Cur : D.Buf_Pos; Limit : D.Buf_Pos;
      E : out D.Element; Ok : out Boolean)
     with Pre  => Valid_Buffer (Buf),
          Post => (if Ok then D.In_Bounds (Buf, E)
                              and then E.Content_First > Cur
                              and then E.Next <= Limit)
   is
   begin
      if Cur >= Limit or else Cur > Buf'Last then
         E := (others => <>); Ok := False; return;
      end if;
      E := D.Read (Buf, Cur);
      Ok := D.Is_OK (E) and then E.Next <= Limit;
      if not Ok then
         E := (others => <>);
      end if;
   end Step;

   function Decode_Small (Buf : Byte_Array; E : D.Element) return Natural
     with Pre => Valid_Buffer (Buf)
                 and then D.In_Bounds (Buf, E) and then E.Length >= 1
   is
   begin
      if E.Length = 1 then
         return Natural (Buf (E.Content_First));
      elsif E.Length = 2 and then Buf (E.Content_First) = 0 then
         return Natural (Buf (E.Content_First + 1));
      else
         return 255;
      end if;
   end Decode_Small;

   function Span_Eq (Buf : Byte_Array; A, B : X.Span) return Boolean is
     (A.Length = B.Length
      and then (for all K in 0 .. A.Length - 1 =>
                  Buf (A.First + K) = Buf (B.First + K)))
     with Pre => Valid_Buffer (Buf)
                 and then X.In_Buf (A, Buf) and then X.In_Buf (B, Buf);

   ---------------------------------------------------------- per-cert policy data

   Max_Map : constant := 16;
   type Mapping is record
      Idp : OID_Holder;
      Sdp : OID_Holder;
   end record;
   type Map_Items is array (1 .. Max_Map) of Mapping;

   type Cert_Pol is record
      Ok          : Boolean := False;
      Self_Issued : Boolean := False;
      Has_CP      : Boolean := False;
      CP_Any      : Boolean := False;
      CP          : OID_Set;
      Has_Map     : Boolean := False;
      Map_N       : Natural range 0 .. Max_Map := 0;
      Maps        : Map_Items;
      REP_P       : Boolean := False;  REP : Natural := 0;
      IPM_P       : Boolean := False;  IPM : Natural := 0;
      IAP_P       : Boolean := False;  IAP : Natural := 0;
   end record;

   procedure Parse_Policies (Buf : Byte_Array; S : X.Span; CP : in out Cert_Pol)
     with Pre => Valid_Buffer (Buf)
                 and then X.In_Buf (S, Buf) and then S.Length > 0
   is
      Seq : constant D.Element := D.Read (Buf, S.First);
      Cur : D.Buf_Pos;
      PI, O : D.Element;
      Ok, Ok2 : Boolean;
   begin
      if not D.Is_OK (Seq) or else Seq.Tag /= D.Tag_Sequence then return; end if;
      Cur := Seq.Content_First;
      while Cur < Seq.Next loop
         pragma Loop_Invariant (Cur <= Seq.Next);
         pragma Loop_Variant (Decreases => Seq.Next - Cur);
         Step (Buf, Cur, Seq.Next, PI, Ok);
         exit when not Ok;
         if PI.Tag = D.Tag_Sequence and then PI.Length > 0 then
            Step (Buf, PI.Content_First, PI.Next, O, Ok2);
            if Ok2 and then O.Tag = D.Tag_OID and then O.Length > 0 then
               declare
                  V : constant Byte_Array :=
                    Buf (O.Content_First .. O.Content_First + O.Length - 1);
               begin
                  if OID.Equals (V, OID.Any_Policy) then
                     CP.CP_Any := True;
                  else
                     Set_Add (CP.CP, To_OID (V));
                  end if;
               end;
            end if;
         end if;
         Cur := PI.Next;
      end loop;
   end Parse_Policies;

   procedure Parse_Mappings (Buf : Byte_Array; S : X.Span; CP : in out Cert_Pol)
     with Pre => Valid_Buffer (Buf)
                 and then X.In_Buf (S, Buf) and then S.Length > 0
   is
      Seq : constant D.Element := D.Read (Buf, S.First);
      Cur : D.Buf_Pos;
      PI, A, B : D.Element;
      Ok, Ok2, Ok3 : Boolean;
   begin
      if not D.Is_OK (Seq) or else Seq.Tag /= D.Tag_Sequence then return; end if;
      Cur := Seq.Content_First;
      while Cur < Seq.Next loop
         pragma Loop_Invariant (Cur <= Seq.Next);
         pragma Loop_Variant (Decreases => Seq.Next - Cur);
         Step (Buf, Cur, Seq.Next, PI, Ok);
         exit when not Ok;
         if PI.Tag = D.Tag_Sequence and then PI.Length > 0 then
            Step (Buf, PI.Content_First, PI.Next, A, Ok2);
            if Ok2 and then A.Tag = D.Tag_OID and then A.Length > 0 then
               Step (Buf, A.Next, PI.Next, B, Ok3);
               if Ok3 and then B.Tag = D.Tag_OID and then B.Length > 0
                 and then CP.Map_N < Max_Map
               then
                  CP.Map_N := CP.Map_N + 1;
                  CP.Maps (CP.Map_N) :=
                    (Idp => To_OID
                              (Buf (A.Content_First .. A.Content_First + A.Length - 1)),
                     Sdp => To_OID
                              (Buf (B.Content_First .. B.Content_First + B.Length - 1)));
               end if;
            end if;
         end if;
         Cur := PI.Next;
      end loop;
   end Parse_Mappings;

   procedure Parse_Constraints (Buf : Byte_Array; S : X.Span; CP : in out Cert_Pol)
     with Pre => Valid_Buffer (Buf)
                 and then X.In_Buf (S, Buf) and then S.Length > 0
   is
      Seq : constant D.Element := D.Read (Buf, S.First);
      Cur : D.Buf_Pos;
      E   : D.Element;
      Ok  : Boolean;
   begin
      if not D.Is_OK (Seq) or else Seq.Tag /= D.Tag_Sequence then return; end if;
      Cur := Seq.Content_First;
      while Cur < Seq.Next loop
         pragma Loop_Invariant (Cur <= Seq.Next);
         pragma Loop_Variant (Decreases => Seq.Next - Cur);
         Step (Buf, Cur, Seq.Next, E, Ok);
         exit when not Ok;
         if E.Tag = 16#80# and then E.Length >= 1 then
            CP.REP_P := True; CP.REP := Decode_Small (Buf, E);
         elsif E.Tag = 16#81# and then E.Length >= 1 then
            CP.IPM_P := True; CP.IPM := Decode_Small (Buf, E);
         end if;
         Cur := E.Next;
      end loop;
   end Parse_Constraints;

   procedure Parse_Inhibit (Buf : Byte_Array; S : X.Span; CP : in out Cert_Pol)
     with Pre => Valid_Buffer (Buf)
                 and then X.In_Buf (S, Buf) and then S.Length > 0
   is
      E : constant D.Element := D.Read (Buf, S.First);
   begin
      if D.Is_OK (E) and then E.Tag = D.Tag_Integer and then E.Length >= 1
        and then E.Content_First + E.Length - 1 <= Buf'Last
      then
         CP.IAP_P := True; CP.IAP := Decode_Small (Buf, E);
      end if;
   end Parse_Inhibit;

   procedure Extract (Buf : Byte_Array; CP : out Cert_Pol)
     with Pre => Buf'First = 1 and then Buf'Last in 1 .. CH.Max_Cert
   is
      CI : X.Cert_Info;
   begin
      CP := (others => <>);
      X.Parse (Buf, CI);
      if CI.Status /= Parse_OK then
         return;
      end if;
      CP.Ok := True;
      CP.Self_Issued := Span_Eq (Buf, CI.Subject, CI.Issuer);
      if CI.Has_CP then
         CP.Has_CP := True;
         if CI.Cert_Policies.Length > 0 then
            Parse_Policies (Buf, CI.Cert_Policies, CP);
         end if;
      end if;
      if CI.Has_Pol_Map and then CI.Pol_Map.Length > 0 then
         CP.Has_Map := True;
         Parse_Mappings (Buf, CI.Pol_Map, CP);
      end if;
      if CI.Has_Pol_Con and then CI.Pol_Con.Length > 0 then
         Parse_Constraints (Buf, CI.Pol_Con, CP);
      end if;
      if CI.Has_Inhibit_Any and then CI.Inhibit_Any.Length > 0 then
         Parse_Inhibit (Buf, CI.Inhibit_Any, CP);
      end if;
   end Extract;

   ------------------------------------------------------- §6.1.3 (d) processing

   procedure Process_D
     (T : in out Tree; CP : Cert_Pol; I, N : Natural; Inh_Any : Natural)
   is
      Old_N : constant Natural := T.N;
   begin
      --  (d)(1) explicit policies.
      for P in 1 .. CP.CP.Count loop
         declare
            Matched : Boolean := False;
         begin
            for M in 1 .. Old_N loop
               if T.Nodes (M).Used and then T.Nodes (M).Depth = I - 1
                 and then Set_Contains (T.Nodes (M).Exp, CP.CP.Items (P))
               then
                  Add_Node (T, I, M, CP.CP.Items (P), False,
                            Single (CP.CP.Items (P)));
                  Matched := True;
               end if;
            end loop;
            if not Matched then
               for M in 1 .. Old_N loop
                  if T.Nodes (M).Used and then T.Nodes (M).Depth = I - 1
                    and then T.Nodes (M).Exp.Any
                  then
                     Add_Node (T, I, M, CP.CP.Items (P), False,
                               Single (CP.CP.Items (P)));
                     exit;
                  end if;
               end loop;
            end if;
         end;
      end loop;

      --  (d)(2) anyPolicy expansion.
      if CP.CP_Any
        and then (Inh_Any > 0 or else (I < N and then CP.Self_Issued))
      then
         for M in 1 .. Old_N loop
            if T.Nodes (M).Used and then T.Nodes (M).Depth = I - 1 then
               for Q in 1 .. T.Nodes (M).Exp.Count loop
                  declare
                     QO : constant OID_Holder := T.Nodes (M).Exp.Items (Q);
                  begin
                     if not Child_Has_Valid (T, M, I, QO) then
                        Add_Node (T, I, M, QO, False, Single (QO));
                     end if;
                  end;
               end loop;
               if T.Nodes (M).Exp.Any and then not Child_Has_Any (T, M, I) then
                  Add_Node (T, I, M, Any_Holder, True, Any_Set);
               end if;
            end if;
         end loop;
      end if;
   end Process_D;

   --------------------------------------------------------- §6.1.4 (b) mapping

   procedure Map_Cert (T : in out Tree; CP : Cert_Pol; I : Natural; Pol_Map : Natural)
   is
      Old_N : constant Natural := T.N;
   begin
      if Pol_Map > 0 then
         --  Re-map: replace expected_policy_set of depth-I nodes whose
         --  valid_policy is a mapped issuerDomainPolicy with the subjectDomainPolicies.
         for M in 1 .. Old_N loop
            if T.Nodes (M).Used and then T.Nodes (M).Depth = I
              and then not T.Nodes (M).Valid_Any
            then
               declare
                  New_Exp : OID_Set;
                  Found   : Boolean := False;
               begin
                  for K in 1 .. CP.Map_N loop
                     if H_Eq (CP.Maps (K).Idp, T.Nodes (M).Valid) then
                        Found := True;
                        Set_Add (New_Exp, CP.Maps (K).Sdp);
                     end if;
                  end loop;
                  if Found then
                     T.Nodes (M).Exp := New_Exp;
                  end if;
               end;
            end if;
         end loop;
         --  For a mapped idp with no depth-I node, graft under an anyPolicy node.
         for K in 1 .. CP.Map_N loop
            if not Node_Depth_Valid (T, I, CP.Maps (K).Idp) then
               for M in 1 .. Old_N loop
                  if T.Nodes (M).Used and then T.Nodes (M).Depth = I
                    and then T.Nodes (M).Valid_Any
                  then
                     Add_Node (T, I, T.Nodes (M).Parent, CP.Maps (K).Idp, False,
                               Single (CP.Maps (K).Sdp));
                     exit;
                  end if;
               end loop;
            end if;
         end loop;
      else
         --  policy_mapping = 0: delete depth-I nodes for each mapped idp.
         for K in 1 .. CP.Map_N loop
            for M in 1 .. T.N loop
               if T.Nodes (M).Used and then T.Nodes (M).Depth = I
                 and then not T.Nodes (M).Valid_Any
                 and then H_Eq (T.Nodes (M).Valid, CP.Maps (K).Idp)
               then
                  T.Nodes (M).Used := False;
               end if;
            end loop;
         end loop;
         Prune (T, I);
      end if;
   end Map_Cert;

   --------------------------------------------------------------------- driver

   function Validate
     (Certs            : SPARK.Certificates.Chain.Chain_Array;
      User             : User_Policy_Set := Empty_User;
      Require_Explicit : Boolean := False;
      Inhibit_Mapping  : Boolean := False;
      Inhibit_Any      : Boolean := False) return Verify_Status
   is
      N    : constant Natural := Certs'Length;
      Last : constant Natural := N - 1;             --  RFC's n
      T    : Tree;
      Exp_Pol, Pol_Map, Inh_Any : Natural;
   begin
      Init_Tree (T);
      Exp_Pol := (if Require_Explicit then 0 else Last + 1);
      Pol_Map := (if Inhibit_Mapping then 0 else Last + 1);
      Inh_Any := (if Inhibit_Any then 0 else Last + 1);

      for I in 1 .. Last loop
         declare
            B  : constant Byte_Array :=
              Certs (N - I).Data (1 .. Certs (N - I).Len);
            CP : Cert_Pol;
         begin
            Extract (B, CP);
            if not CP.Ok then
               return Bad_Encoding;
            end if;

            if CP.Has_CP then
               Process_D (T, CP, I, Last, Inh_Any);
               Prune (T, I - 1);
            else
               T.Is_Null := True;
            end if;

            if Exp_Pol = 0 and then T.Is_Null then
               return Policy_Violation;
            end if;

            if I < Last then
               if CP.Has_Map then
                  Map_Cert (T, CP, I, Pol_Map);
               end if;
               if not CP.Self_Issued then
                  if Exp_Pol > 0 then Exp_Pol := Exp_Pol - 1; end if;
                  if Pol_Map > 0 then Pol_Map := Pol_Map - 1; end if;
                  if Inh_Any > 0 then Inh_Any := Inh_Any - 1; end if;
               end if;
               if CP.REP_P and then CP.REP < Exp_Pol then Exp_Pol := CP.REP; end if;
               if CP.IPM_P and then CP.IPM < Pol_Map then Pol_Map := CP.IPM; end if;
               if CP.IAP_P and then CP.IAP < Inh_Any then Inh_Any := CP.IAP; end if;
            else
               if not CP.Self_Issued and then Exp_Pol > 0 then
                  Exp_Pol := Exp_Pol - 1;
               end if;
               if CP.REP_P and then CP.REP = 0 then Exp_Pol := 0; end if;
            end if;

            if T.Overflow then
               return Policy_Violation;
            end if;
         end;
      end loop;

      --  §6.1.5 decision.
      if Exp_Pol > 0 then
         return Valid;                       --  explicit policy not required
      end if;
      if T.Is_Null then
         return Policy_Violation;
      end if;
      if User.Count = 0 then
         return Valid;                       --  user-initial-policy-set = any
      end if;
      for M in 1 .. T.N loop
         if T.Nodes (M).Used and then T.Nodes (M).Depth = Last then
            if T.Nodes (M).Valid_Any then
               return Valid;
            end if;
            for U in 1 .. User.Count loop
               if H_Eq (T.Nodes (M).Valid, User.Items (U)) then
                  return Valid;
               end if;
            end loop;
         end if;
      end loop;
      return Policy_Violation;
   end Validate;

end SPARK.Certificates.Policy_Tree;
