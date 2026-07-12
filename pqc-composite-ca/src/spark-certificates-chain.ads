--  Composite-PQC X.509 chain verification.
--
--  Each link is checked structurally (parse), cryptographically (the child's
--  composite ML-DSA-65+Ed25519 signature verifies under the issuer's composite
--  public key), by naming (child.issuer = issuer.subject), by capability
--  (issuer has basicConstraints cA = TRUE) and by validity window (notBefore <=
--  Now <= notAfter).  All entry points are TOTAL and never raise.
--
--  Now is supplied by the caller as a UTCTime "YYMMDDHHMMSSZ" string (no clock
--  in the proven core); certificate times must be UTCTime for comparison.

with SPARK.Certificates.DER;

package SPARK.Certificates.Chain
  with SPARK_Mode => On
is
   subtype Time_String is String (1 .. 13);   --  YYMMDDHHMMSSZ

   --  An ordered chain of certificates (leaf first .. self-signed root last) is
   --  passed as a bounded array of byte holders so it stays SPARK-friendly.
   Max_Cert  : constant := 16_384;
   Max_Chain : constant := 16;

   type Cert_Bytes is record
      Len  : Natural := 0;
      Data : Byte_Array (1 .. Max_Cert) := (others => 0);
   end record;

   type Chain_Array is array (Positive range <>) of Cert_Bytes;

   --  Copy a certificate's DER into a holder.
   function To_Cert (Data : Byte_Array) return Cert_Bytes
     with Pre  => Data'Length in 1 .. Max_Cert,
          Post => To_Cert'Result.Len = Data'Length;

   --  Verify an arbitrary-length chain Certs (1) = leaf .. Certs (N) = root.
   --  Every link's signature/naming/validity/extensions are checked, the root
   --  must be self-signed, and each CA's basicConstraints pathLenConstraint is
   --  enforced for its depth in the path (RFC 5280 §6).
   function Verify_Chain
     (Certs : Chain_Array;
      Now   : Time_String) return Verify_Status
     with Global => null,
          Pre => Certs'First = 1 and then Certs'Length in 1 .. Max_Chain
                 and then (for all K in Certs'Range => Certs (K).Len in 1 .. Max_Cert);

   --  Verify that Child is a valid certificate issued by Issuer.
   function Verify_Link
     (Child_Buf  : Byte_Array;
      Issuer_Buf : Byte_Array;
      Now        : Time_String) return Verify_Status
     with Global => null,
          Pre => Valid_Buffer (Child_Buf)
                 and then Valid_Buffer (Issuer_Buf);

   --  Verify a self-signed (root) certificate: it issues itself and is a CA.
   function Verify_Self_Signed
     (Root_Buf : Byte_Array;
      Now      : Time_String) return Verify_Status
     with Global => null,
          Pre => Valid_Buffer (Root_Buf);

   --  Verify a full chain Leaf <- Intermediate <- Root (root self-signed, each
   --  issuer a CA).  Returns Valid only if every link checks out.
   function Verify_Chain3
     (Leaf         : Byte_Array;
      Intermediate : Byte_Array;
      Root         : Byte_Array;
      Now          : Time_String) return Verify_Status
     with Global => null,
          Pre => Valid_Buffer (Leaf)
                 and then Valid_Buffer (Intermediate)
                 and then Valid_Buffer (Root);

end SPARK.Certificates.Chain;
