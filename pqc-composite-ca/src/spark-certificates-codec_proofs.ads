--  Machine-checked functional-correctness theorems linking the proven DER
--  encoder (SPARK.Certificates.Writer) and decoder (SPARK.Certificates.DER): writing then
--  reading is the identity at the TLV level.  Everything here is ghost (lemmas);
--  no run-time code depends on it.

with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.Writer;
with SPARK.Certificates.DER;

package SPARK.Certificates.Codec_Proofs
  with SPARK_Mode => On, Ghost
is
   package W renames SPARK.Certificates.Writer;
   package D renames SPARK.Certificates.DER;

   --  THEOREM (encoder/decoder round-trip).  For a non-high tag and short
   --  content, reading the bytes produced by Wrap recovers the tag, the EXACT
   --  length, the content offset, and therefore the content bytes verbatim.
   --  I.e. Read inverts Wrap: the writer emits well-formed DER, and the parser
   --  decodes it back to exactly what was written.
   procedure Wrap_Read_Roundtrip (Tag : Byte; Content : W.Builder)
     with Global => null,
          Pre  => W.Ok (Content) and then W.Length (Content) <= 125
                  and then (Tag and 16#1F#) /= 16#1F#,
          Post =>
            (declare
                B : constant Byte_Array  := W.Bytes (W.Wrap (Tag, Content));
                R : constant D.Element    := D.Read (B, 1);
             begin
                R.Status = Parse_OK
                and then R.Tag = Tag
                and then R.Length = W.Length (Content)
                and then R.Content_First = 3
                and then R.Next = 3 + W.Length (Content)
                and then (for all K in 1 .. W.Length (Content) =>
                            B (2 + K) = W.Bytes (Content) (K)));

end SPARK.Certificates.Codec_Proofs;
