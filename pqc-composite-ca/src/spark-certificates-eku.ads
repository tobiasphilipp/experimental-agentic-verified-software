--  Extended Key Usage nesting (RFC 5280 §4.2.1.12 / CA/Browser Forum): a CA's
--  extendedKeyUsage constrains the EKUs of the certificates it issues.

package SPARK.Certificates.EKU
  with SPARK_Mode => On
is
   --  True iff the issuer's EKU permits the child's: the issuer asserts
   --  anyExtendedKeyUsage, or every KeyPurposeId in the child is also present in
   --  the issuer.  Both arguments are the EKU extnValue inner DER (SEQUENCE OF
   --  OID).  Total and AoRTE-proven.
   function Permits (Issuer_EKU : Byte_Array; Child_EKU : Byte_Array) return Boolean
     with Global => null,
          Pre => Issuer_EKU'Length <= SPARK.Certificates.Max_Object
                 and then Child_EKU'Length <= SPARK.Certificates.Max_Object;

end SPARK.Certificates.EKU;
