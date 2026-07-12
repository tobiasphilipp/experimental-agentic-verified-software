--  Build deliberately-broken certificates for negative testing, by editing a
--  parsed certificate's bytes in place (same length, so no re-encoding).  NOT
--  part of the proven library.

with SPARK.Certificates;

package Cert_Mutate is

   use SPARK.Certificates;

   --  Which field to corrupt by flipping one byte inside it.
   type Target is (Signature, Public_Key, Issuer_Name, Subject_Name, TBS_Serial);

   --  Return a copy of Cert with one byte of the chosen field flipped.
   function Flip (Cert : Byte_Array; What : Target) return Byte_Array
     with Pre => Cert'First = 1 and then Cert'Last <= 65_535;

   --  Overwrite notAfter / notBefore (13-char UTCTime) in a copy of Cert.
   function Set_Not_After (Cert : Byte_Array; T : String) return Byte_Array
     with Pre => Cert'First = 1 and then Cert'Last <= 65_535 and then T'Length = 13;

   function Set_Not_Before (Cert : Byte_Array; T : String) return Byte_Array
     with Pre => Cert'First = 1 and then Cert'Last <= 65_535 and then T'Length = 13;

end Cert_Mutate;
