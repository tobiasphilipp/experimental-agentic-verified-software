--  certificatePolicies processing (RFC 5280 §4.2.1.4 / §6.1).  A pragmatic,
--  proven subset: membership of a required policy OID in a certificate's
--  certificatePolicies (with anyPolicy as a wildcard), and the chain-wide check
--  that every certificate asserting policies includes the required one — i.e.
--  the policy set intersects to (at least) the required policy along the path.
--  Policy mapping and policy qualifiers are out of scope.  AoRTE-proven.

with SPARK.Certificates.Chain;

package SPARK.Certificates.Policy
  with SPARK_Mode => On
is
   --  True iff the certificatePolicies value CP (a SEQUENCE OF PolicyInformation,
   --  1-based extnValue DER) lists policy OID Wanted, or lists anyPolicy.
   function Has_Policy (CP : Byte_Array; Wanted : Byte_Array) return Boolean
     with Global => null,
          Pre => CP'First = 1 and then CP'Last in 1 .. SPARK.Certificates.Max_Object
                 and then Wanted'First = 1
                 and then Wanted'Last in 1 .. SPARK.Certificates.Max_Object;

   --  True iff certificate Cert_Buf satisfies Required: it has no
   --  certificatePolicies (unconstrained) or its policies include Required /
   --  anyPolicy.  A cert that fails to parse does not satisfy.
   function Cert_Satisfies (Cert_Buf : Byte_Array; Required : Byte_Array) return Boolean
     with Global => null,
          Pre => Cert_Buf'First = 1 and then Cert_Buf'Last in 1 .. SPARK.Certificates.Max_Object
                 and then Required'First = 1
                 and then Required'Last in 1 .. SPARK.Certificates.Max_Object;

   --  True iff every certificate in the chain satisfies Required.
   function Chain_Satisfies
     (Certs : SPARK.Certificates.Chain.Chain_Array; Required : Byte_Array) return Boolean
     with Global => null,
          Pre => Certs'First = 1
                 and then Certs'Length in 1 .. SPARK.Certificates.Chain.Max_Chain
                 and then (for all K in Certs'Range =>
                             Certs (K).Len in 1 .. SPARK.Certificates.Chain.Max_Cert)
                 and then Required'First = 1
                 and then Required'Last in 1 .. SPARK.Certificates.Max_Object;

end SPARK.Certificates.Policy;
