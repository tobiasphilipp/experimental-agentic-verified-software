with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.X509;

package body Cert_Mutate is

   package X renames SPARK.Certificates.X509;

   function Span_Of (I : X.Cert_Info; What : Target) return X.Span is
     (case What is
        when Signature    => I.Sig_Value,
        when Public_Key   => I.Pub_Key,
        when Issuer_Name  => I.Issuer,
        when Subject_Name => I.Subject,
        when TBS_Serial   => I.Serial);

   function Flip (Cert : Byte_Array; What : Target) return Byte_Array is
      Info : X.Cert_Info;
      R    : Byte_Array := Cert;
   begin
      X.Parse (Cert, Info);
      if Info.Status = Parse_OK then
         declare
            S : constant X.Span := Span_Of (Info, What);
         begin
            if S.Length > 0 then
               declare
                  Pos : constant Natural := S.First + S.Length / 2;
               begin
                  if Pos in R'Range then
                     R (Pos) := R (Pos) xor 16#FF#;
                  end if;
               end;
            end if;
         end;
      end if;
      return R;
   end Flip;

   function Set_Time (Cert : Byte_Array; T : String; After : Boolean) return Byte_Array is
      Info : X.Cert_Info;
      R    : Byte_Array := Cert;
   begin
      X.Parse (Cert, Info);
      if Info.Status = Parse_OK then
         declare
            S : constant X.Span := (if After then Info.Not_After else Info.Not_Before);
         begin
            if S.Length = 13 and then S.First + 12 in R'Range then
               for K in 0 .. 12 loop
                  R (S.First + K) := Byte (Character'Pos (T (T'First + K)));
               end loop;
            end if;
         end;
      end if;
      return R;
   end Set_Time;

   function Set_Not_After (Cert : Byte_Array; T : String) return Byte_Array is
     (Set_Time (Cert, T, After => True));

   function Set_Not_Before (Cert : Byte_Array; T : String) return Byte_Array is
     (Set_Time (Cert, T, After => False));

end Cert_Mutate;
