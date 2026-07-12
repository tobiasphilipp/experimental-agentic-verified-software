--  Certification-path discovery and trust-anchor management (RFC 4158 / 5280):
--  given an end-entity certificate, a pool of candidate intermediate CAs and a
--  set of trusted (self-signed) anchors, find an ordered chain that links the
--  leaf to an anchor by issuer/subject DN and fully validates under
--  SPARK.Certificates.Chain.Verify_Chain.  Bounded backtracking search; TOTAL and
--  AoRTE-proven.

with SPARK.Certificates.DER;
with SPARK.Certificates.Chain;

package SPARK.Certificates.Path
  with SPARK_Mode => On
is
   package CH renames SPARK.Certificates.Chain;

   Max_Pool : constant := 32;   --  certificates held in one store

   type Store_Certs is array (1 .. Max_Pool) of CH.Cert_Bytes;
   type Cert_Store is record
      Count : Natural range 0 .. Max_Pool := 0;
      Certs : Store_Certs;
   end record;

   Empty_Store : constant Cert_Store := (Count => 0, others => <>);

   --  Add a DER certificate to a store (Ok = False if the store is full).
   procedure Add (S : in out Cert_Store; Cert : Byte_Array; Ok : out Boolean)
     with Global => null,
          Pre  => Cert'First = 1 and then Cert'Length in 1 .. CH.Max_Cert,
          Post => S.Count <= Max_Pool;

   --  Discover and verify a path: build leaf -> intermediates (from Inters) ->
   --  a trusted anchor (from Anchors), trying every DN-consistent ordering, and
   --  return the verdict of the first that Verify_Chain accepts:
   --    * Valid            — a trusted, fully-valid path was found
   --    * Bad_Encoding     — the leaf does not parse / is too large
   --    * Broken_Chain     — no DN path from the leaf reaches any anchor
   --    * otherwise        — a path reached an anchor but failed validation
   --                         (e.g. Expired, Bad_Signature); that status is returned
   function Verify_To_Anchor
     (Leaf    : Byte_Array;
      Inters  : Cert_Store;
      Anchors : Cert_Store;
      Now     : CH.Time_String) return Verify_Status
     with Global => null,
          Pre => Valid_Buffer (Leaf);

end SPARK.Certificates.Path;
