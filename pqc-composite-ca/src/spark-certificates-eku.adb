with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.DER;
with SPARK.Certificates.OID;

package body SPARK.Certificates.EKU
  with SPARK_Mode => On
is
   package D renames SPARK.Certificates.DER;

   --  Element fully inside Buf (mirrors the DER reader's success postcondition).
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

   --  Iterate the OIDs of a SEQUENCE OF KeyPurposeId.  When Match_Any, return
   --  True if any OID is anyExtendedKeyUsage; otherwise return True if any OID
   --  equals Target.
   function Scan
     (Buf : Byte_Array; Seq : D.Element; Target : Byte_Array; Match_Any : Boolean)
      return Boolean
     with Pre => Valid_Buffer (Buf)
                 and then D.In_Bounds (Buf, Seq)
                 and then Target'Last <= Max_Object
   is
      Cur : D.Buf_Pos := Seq.Content_First;
      O   : D.Element;
      Ok  : Boolean;
   begin
      while Cur < Seq.Next loop
         pragma Loop_Invariant (Cur <= Seq.Next);
         pragma Loop_Variant (Decreases => Seq.Next - Cur);
         Step (Buf, Cur, Seq.Next, O, Ok);
         exit when not Ok;
         if O.Tag = D.Tag_OID and then O.Length > 0 then
            declare
               V : constant Byte_Array :=
                 Buf (O.Content_First .. O.Content_First + O.Length - 1);
            begin
               if Match_Any then
                  if OID.Equals (V, OID.Any_Ext_Key_Usage) then
                     return True;
                  end if;
               elsif OID.Equals (V, Target) then
                  return True;
               end if;
            end;
         end if;
         Cur := O.Next;
      end loop;
      return False;
   end Scan;

   No_Target : constant Byte_Array (1 .. 0) := (others => 0);

   --  Both inputs are 1-based EKU SEQUENCE-OF-OID DER.
   function Permits_1based (Issuer, Child : Byte_Array) return Boolean
     with Pre => Valid_Buffer (Issuer)
                 and then Valid_Buffer (Child)
   is
      ISeq : constant D.Element := D.Read (Issuer, 1);
      CSeq : constant D.Element := D.Read (Child, 1);
   begin
      --  Unparseable EKU: do not constrain (the structural parser already
      --  vetted these spans; this is a belt-and-braces guard).
      if not D.Is_OK (ISeq) or else ISeq.Tag /= D.Tag_Sequence
        or else not D.Is_OK (CSeq) or else CSeq.Tag /= D.Tag_Sequence
      then
         return True;
      end if;

      --  anyExtendedKeyUsage in the issuer ⇒ no constraint.
      if Scan (Issuer, ISeq, No_Target, Match_Any => True) then
         return True;
      end if;

      --  Every KeyPurposeId in the child must be present in the issuer.
      declare
         Cur : D.Buf_Pos := CSeq.Content_First;
         O   : D.Element;
         Ok  : Boolean;
      begin
         while Cur < CSeq.Next loop
            pragma Loop_Invariant (Cur <= CSeq.Next);
            pragma Loop_Invariant (D.In_Bounds (Issuer, ISeq));
            pragma Loop_Variant (Decreases => CSeq.Next - Cur);
            Step (Child, Cur, CSeq.Next, O, Ok);
            exit when not Ok;
            if O.Tag = D.Tag_OID and then O.Length > 0 then
               declare
                  V : constant Byte_Array :=
                    Child (O.Content_First .. O.Content_First + O.Length - 1);
               begin
                  if not Scan (Issuer, ISeq, V, Match_Any => False) then
                     return False;
                  end if;
               end;
            end if;
            Cur := O.Next;
         end loop;
      end;

      return True;
   end Permits_1based;

   function Permits (Issuer_EKU : Byte_Array; Child_EKU : Byte_Array) return Boolean is
      IB : Byte_Array (1 .. Max_Object) := (others => 0);
      CB : Byte_Array (1 .. Max_Object) := (others => 0);
      IL : constant Natural := Issuer_EKU'Length;
      CL : constant Natural := Child_EKU'Length;
   begin
      --  An empty EKU on either side imposes / suffers no constraint.
      if IL = 0 or else CL = 0 then
         return True;
      end if;
      IB (1 .. IL) := Issuer_EKU;
      CB (1 .. CL) := Child_EKU;
      return Permits_1based (IB (1 .. IL), CB (1 .. CL));
   end Permits;

end SPARK.Certificates.EKU;
