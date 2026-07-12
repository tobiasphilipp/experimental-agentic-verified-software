with SPARK.Certificates.OID;
with SPARK.Crypto.ML_DSA;
with SPARK.Crypto.ML_DSA.MLDSA_44;
with SPARK.Crypto.ML_DSA.MLDSA_65;
with SPARK.Crypto.ML_DSA.MLDSA_87;

package body SPARK.Certificates.MLDSA_Issue
  with SPARK_Mode => On
is
   package MD  renames SPARK.Crypto.ML_DSA;
   package M44 renames SPARK.Crypto.ML_DSA.MLDSA_44;
   package M65 renames SPARK.Crypto.ML_DSA.MLDSA_65;
   package M87 renames SPARK.Crypto.ML_DSA.MLDSA_87;
   package W   renames SPARK.Certificates.Writer;

   --  All three pure ML-DSA OIDs are 9 octets; a constrained result subtype
   --  keeps Alg_OID secondary-stack-free.
   subtype OID_MLDSA is Byte_Array (1 .. 9);
   function Alg_OID (V : Variant) return OID_MLDSA is
     (case V is
        when V44 => OID.Pure_MLDSA_44,
        when V65 => OID.Pure_MLDSA_65,
        when V87 => OID.Pure_MLDSA_87);

   procedure Gen
     (V : Variant; Seed : Byte_Array; PK : out Byte_Array; SK : out Byte_Array)
   is
   begin
      PK := (others => 0);
      SK := (others => 0);
      case V is
         when V44 =>
            M44.KeyGen_Internal (MD.Byte_Array (Seed), MD.Byte_Array (PK), MD.Byte_Array (SK));
         when V65 =>
            M65.KeyGen_Internal (MD.Byte_Array (Seed), MD.Byte_Array (PK), MD.Byte_Array (SK));
         when V87 =>
            M87.KeyGen_Internal (MD.Byte_Array (Seed), MD.Byte_Array (PK), MD.Byte_Array (SK));
      end case;
   end Gen;

   procedure Issue
     (V            : Variant;
      Issuer_SK    : Byte_Array;
      Issuer_CN    : String;
      Subject_Name : Writer.Builder;
      Subject_PK   : Byte_Array;
      Serial       : Byte_Array;
      Not_Before   : String;
      Not_After    : String;
      Spec         : SPARK.Certificates.Issue.Cert_Spec;
      SAN_DNS      : String;
      NC_Permit    : String := "";
      NC_Exclude   : String := "";
      Cert         : out Writer.Builder;
      Ok           : out Boolean)
   is
      TBS_B : constant W.Builder :=
        SPARK.Certificates.Issue.Build_TBS
          (Alg_OID (V), Issuer_CN, Subject_Name, Subject_PK, Serial,
           Not_Before, Not_After, Spec, SAN_DNS, NC_Permit, NC_Exclude);
   begin
      Cert := W.Empty;
      Ok   := False;
      if not W.Ok (TBS_B) then
         return;
      end if;
      declare
         TBS_Buf : Byte_Array (1 .. W.Max_Len) := (others => 0);
         TBS_Len : W.Count;
         Rnd       : constant MD.Byte_Array (1 .. 32) := (others => 0);
         Ectx      : constant MD.Byte_Array (1 .. 0)  := (others => 0);
         Sig_Buf   : Byte_Array (1 .. 4627) := (others => 0);  --  max (ML-DSA-87)
         Sign_Ok   : Boolean := False;
      begin
         W.To_Bytes (TBS_B, TBS_Buf, TBS_Len);
       declare
         TBS_Bytes : constant Byte_Array := TBS_Buf (1 .. TBS_Len);
       begin
         case V is
            when V44 =>
               declare
                  S : MD.Byte_Array (1 .. 2420);
               begin
                  M44.Sign (MD.Byte_Array (Issuer_SK), MD.Byte_Array (TBS_Bytes),
                            Ectx, Rnd, S, Sign_Ok);
                  Sig_Buf (1 .. 2420) := Byte_Array (S);
               end;
            when V65 =>
               declare
                  S : MD.Byte_Array (1 .. 3309);
               begin
                  M65.Sign (MD.Byte_Array (Issuer_SK), MD.Byte_Array (TBS_Bytes),
                            Ectx, Rnd, S, Sign_Ok);
                  Sig_Buf (1 .. 3309) := Byte_Array (S);
               end;
            when V87 =>
               declare
                  S : MD.Byte_Array (1 .. 4627);
               begin
                  M87.Sign (MD.Byte_Array (Issuer_SK), MD.Byte_Array (TBS_Bytes),
                            Ectx, Rnd, S, Sign_Ok);
                  Sig_Buf (1 .. 4627) := Byte_Array (S);
               end;
         end case;
         Cert := SPARK.Certificates.Issue.Wrap_Cert
                   (TBS_Bytes, Alg_OID (V), Sig_Buf (1 .. Sig_Length (V)));
         Ok := Sign_Ok and then W.Ok (Cert);
       end;
      end;
   end Issue;

end SPARK.Certificates.MLDSA_Issue;
