--  Fixture generator (thin client of the proven library): issue a composite
--  Root (self-signed CA) <- Intermediate (CA) <- Leaf chain via Keys + Issue,
--  write them as DER, and emit the leaf's Ed25519 component artifacts so the
--  OpenSSL interop script can cross-check the classical half live.

with Ada.Streams.Stream_IO;
with Ada.Streams;            use Ada.Streams;
with SPARK.Certificates;           use SPARK.Certificates;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Writer;    use SPARK.Certificates.Writer;
with SPARK.Certificates.X509;
with SPARK.Crypto.SHA2;

procedure Gen_Chain is
   package CS renames SPARK.Certificates.Composite_Sig;
   package I  renames SPARK.Certificates.Issue;
   package SH renames SPARK.Crypto.SHA2;
   use type SPARK.Certificates.Byte_Array;

   Out_Dir : constant String := "tests/vectors/";
   NB : constant String := "250101000000Z";
   NA : constant String := "350101000000Z";

   Ed_OID : constant Byte_Array := (16#2B#, 16#65#, 16#70#);  --  1.3.101.112

   --  "CompositeAlgorithmSignatures2025" and "COMPSIG-MLDSA65-Ed25519-SHA512".
   Prefix : constant Byte_Array :=
     (16#43#, 16#6F#, 16#6D#, 16#70#, 16#6F#, 16#73#, 16#69#, 16#74#,
      16#65#, 16#41#, 16#6C#, 16#67#, 16#6F#, 16#72#, 16#69#, 16#74#,
      16#68#, 16#6D#, 16#53#, 16#69#, 16#67#, 16#6E#, 16#61#, 16#74#,
      16#75#, 16#72#, 16#65#, 16#73#, 16#32#, 16#30#, 16#32#, 16#35#);
   Label : constant Byte_Array :=
     (16#43#, 16#4F#, 16#4D#, 16#50#, 16#53#, 16#49#, 16#47#, 16#2D#,
      16#4D#, 16#4C#, 16#44#, 16#53#, 16#41#, 16#36#, 16#35#, 16#2D#,
      16#45#, 16#64#, 16#32#, 16#35#, 16#35#, 16#31#, 16#39#, 16#2D#,
      16#53#, 16#48#, 16#41#, 16#35#, 16#31#, 16#32#);

   CA_Spec : constant I.Cert_Spec :=
     (Is_CA => True, Path_Len_Present => True, Path_Len => 1,
      Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, CRL_Sign => True, others => False),
      others => <>);
   Leaf_Spec : constant I.Cert_Spec :=
     (Has_Key_Usage => True, Usage => (Digital_Signature => True, others => False),
      Has_EKU => True, EKU => (Server_Auth => True, others => False), others => <>);

   procedure Write_File (Path : String; Data : Byte_Array) is
      F   : Ada.Streams.Stream_IO.File_Type;
      SEA : Stream_Element_Array (1 .. Stream_Element_Offset (Data'Length));
   begin
      for K in 0 .. Data'Length - 1 loop
         SEA (Stream_Element_Offset (K + 1)) := Stream_Element (Data (Data'First + K));
      end loop;
      Ada.Streams.Stream_IO.Create (F, Ada.Streams.Stream_IO.Out_File, Path);
      Ada.Streams.Stream_IO.Write (F, SEA);
      Ada.Streams.Stream_IO.Close (F);
   end Write_File;

   function Bytes (B : Builder) return Byte_Array is (To_Bytes (B));

   PKr, PKi, PKl : Byte_Array (1 .. CS.Composite_PK_Len);
   SKr, SKi, SKl : Byte_Array (1 .. CS.MLDSA_SK_Len);
   ESr, ESi, ESl : Byte_Array (1 .. CS.Ed_Seed_Len);
   Rb, Ib, Lb    : Builder;
   Ok            : Boolean;
begin
   SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#11#), PKr, SKr, ESr);
   SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#22#), PKi, SKi, ESi);
   SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#33#), PKl, SKl, ESl);

   I.Self_Sign (SKr, ESr, "Root CA", PKr, NB, NA, CA_Spec, Rb, Ok);
   I.Issue (SKr, ESr, "Root CA", "Intermediate CA", PKi, NB, NA, CA_Spec, "", Ib, Ok);
   I.Issue (SKi, ESi, "Intermediate CA", "Leaf", PKl, NB, NA, Leaf_Spec,
            "leaf.example.com", Lb, Ok);

   Write_File (Out_Dir & "root.der", Bytes (Rb));
   Write_File (Out_Dir & "intermediate.der", Bytes (Ib));
   Write_File (Out_Dir & "leaf.der", Bytes (Lb));

   --  Ed25519 interop artifacts from the *issued* leaf certificate: the leaf's
   --  composite signature was made by the intermediate; its Ed25519 component is
   --  the last 64 bytes of the signatureValue, over M' = Prefix||Label||00||
   --  SHA512(leaf TBSCertificate).
   declare
      Leaf : constant Byte_Array := Bytes (Lb);
      Info : SPARK.Certificates.X509.Cert_Info;
   begin
      SPARK.Certificates.X509.Parse (Leaf, Info);
      declare
         TBS : constant Byte_Array :=
           Leaf (Info.TBS.First .. Info.TBS.First + Info.TBS.Length - 1);
         SigV : constant Byte_Array :=
           Leaf (Info.Sig_Value.First .. Info.Sig_Value.First + Info.Sig_Value.Length - 1);
         Ed_Sig : constant Byte_Array := SigV (SigV'Last - 63 .. SigV'Last);
         PH     : Byte_Array (1 .. 64);
         I_Ed_PK : constant Byte_Array := PKi (CS.MLDSA_PK_Len + 1 .. CS.Composite_PK_Len);
         SPKI   : constant Builder :=
           Seq (Seq (OID_V (Ed_OID)) & Bits (I_Ed_PK));
      begin
         SH.SHA512 (TBS, PH);
         Write_File (Out_Dir & "leaf_mprime.bin", Prefix & Label & Byte_Array'(1 => 0) & PH);
         Write_File (Out_Dir & "leaf_ed_sig.bin", Ed_Sig);
         Write_File (Out_Dir & "issuer_ed_pub.der", To_Bytes (SPKI));
      end;
   end;
end Gen_Chain;
