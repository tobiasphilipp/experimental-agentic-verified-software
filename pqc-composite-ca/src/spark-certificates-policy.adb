with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.DER;
with SPARK.Certificates.X509;
with SPARK.Certificates.OID;

package body SPARK.Certificates.Policy
  with SPARK_Mode => On
is
   package D renames SPARK.Certificates.DER;
   package X renames SPARK.Certificates.X509;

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

   function Has_Policy (CP : Byte_Array; Wanted : Byte_Array) return Boolean is
      Seq : constant D.Element := D.Read (CP, 1);
   begin
      if not D.Is_OK (Seq) or else Seq.Tag /= D.Tag_Sequence then
         return False;
      end if;
      declare
         Cur : D.Buf_Pos := Seq.Content_First;
         PI  : D.Element;
         OIDe : D.Element;
         Ok, Ok2 : Boolean;
      begin
         while Cur < Seq.Next loop
            pragma Loop_Invariant (Cur <= Seq.Next);
            pragma Loop_Variant (Decreases => Seq.Next - Cur);
            Step (CP, Cur, Seq.Next, PI, Ok);
            exit when not Ok;
            if PI.Tag = D.Tag_Sequence and then PI.Length > 0 then
               Step (CP, PI.Content_First, PI.Next, OIDe, Ok2);
               if Ok2 and then OIDe.Tag = D.Tag_OID and then OIDe.Length > 0 then
                  declare
                     V : constant Byte_Array :=
                       CP (OIDe.Content_First .. OIDe.Content_First + OIDe.Length - 1);
                  begin
                     if OID.Equals (V, Wanted) or else OID.Equals (V, OID.Any_Policy)
                     then
                        return True;
                     end if;
                  end;
               end if;
            end if;
            Cur := PI.Next;
         end loop;
      end;
      return False;
   end Has_Policy;

   function Cert_Satisfies (Cert_Buf : Byte_Array; Required : Byte_Array) return Boolean is
      CI : X.Cert_Info;
   begin
      X.Parse (Cert_Buf, CI);
      if CI.Status /= Parse_OK then
         return False;
      end if;
      if not CI.Has_CP or else CI.Cert_Policies.Length = 0 then
         return True;   --  no asserted policies => unconstrained
      end if;
      declare
         L   : constant Natural := CI.Cert_Policies.Length;
         CPb : Byte_Array (1 .. Max_Object) := (others => 0);
      begin
         CPb (1 .. L) :=
           Cert_Buf (CI.Cert_Policies.First .. CI.Cert_Policies.First + L - 1);
         return Has_Policy (CPb (1 .. L), Required);
      end;
   end Cert_Satisfies;

   function Chain_Satisfies
     (Certs : SPARK.Certificates.Chain.Chain_Array; Required : Byte_Array) return Boolean
   is
   begin
      for K in Certs'Range loop
         if not Cert_Satisfies (Certs (K).Data (1 .. Certs (K).Len), Required) then
            return False;
         end if;
      end loop;
      return True;
   end Chain_Satisfies;

end SPARK.Certificates.Policy;
