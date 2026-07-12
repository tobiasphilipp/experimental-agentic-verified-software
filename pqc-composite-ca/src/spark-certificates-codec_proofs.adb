package body SPARK.Certificates.Codec_Proofs
  with SPARK_Mode => On
is

   procedure Wrap_Read_Roundtrip (Tag : Byte; Content : W.Builder) is
   begin
      --  Discharged from the Writer's functional Wrap/To_Bytes postconditions and
      --  the DER reader's functional Read postcondition: the byte string emitted
      --  by Wrap is exactly Tag || len || content, and Read decodes that short
      --  form to the same tag, length and content offset.
      null;
   end Wrap_Read_Roundtrip;

end SPARK.Certificates.Codec_Proofs;
