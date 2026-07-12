--  RFC 5280 §6.1.3-6.1.6 certificate-policy path processing: the full
--  valid_policy_tree algorithm with policy mapping and the explicit-policy /
--  policy-mapping / any-policy inhibit counters.
--
--  Operates on an ordered chain Certs(1)=leaf .. Certs(N)=self-signed root
--  (trust anchor).  The N-1 certificates below the anchor are processed from the
--  one issued by the anchor down to the leaf, exactly as RFC 5280 numbers them
--  1..n.  Qualifier sets are not tracked (they do not affect the accept/reject
--  decision).  Bounded data structures only; TOTAL and AoRTE-proven.

with SPARK.Certificates.Chain;

package SPARK.Certificates.Policy_Tree
  with SPARK_Mode => On
is
   Max_OID : constant := 32;   --  cap on a policy OID's value octets

   --  A policy OID by value (Len = 0 means "unset").
   type OID_Holder is record
      Len  : Natural range 0 .. Max_OID := 0;
      Data : Byte_Array (1 .. Max_OID) := (others => 0);
   end record;

   --  user-initial-policy-set.  Empty (Count = 0) means any-policy: every
   --  policy is acceptable (the common default).
   Max_User : constant := 16;
   type User_Items is array (1 .. Max_User) of OID_Holder;
   type User_Policy_Set is record
      Count : Natural range 0 .. Max_User := 0;
      Items : User_Items;
   end record;

   Empty_User : constant User_Policy_Set := (Count => 0, others => <>);

   --  Convenience: an OID_Holder from value octets (clamped to Max_OID).
   function To_OID (B : Byte_Array) return OID_Holder
     with Global => null;

   --  Run policy processing over the chain.  Returns:
   --    * Bad_Encoding     — a processed certificate does not parse
   --    * Policy_Violation — the path has no acceptable certificate policy
   --                         (explicit policy required but none valid, or the
   --                          user-initial-policy-set does not intersect)
   --    * Valid            — policy processing succeeds
   --  Initial-explicit-policy / inhibit-policy-mapping / inhibit-any-policy are
   --  off by default (set the flags to start them asserted at the trust anchor).
   function Validate
     (Certs            : SPARK.Certificates.Chain.Chain_Array;
      User             : User_Policy_Set := Empty_User;
      Require_Explicit : Boolean := False;
      Inhibit_Mapping  : Boolean := False;
      Inhibit_Any      : Boolean := False) return Verify_Status
     with Global => null,
          Pre => Certs'First = 1
                 and then Certs'Length in 1 .. SPARK.Certificates.Chain.Max_Chain
                 and then (for all K in Certs'Range =>
                             Certs (K).Len in 1 .. SPARK.Certificates.Chain.Max_Cert);

end SPARK.Certificates.Policy_Tree;
