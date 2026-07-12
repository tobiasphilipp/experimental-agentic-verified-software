with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.X509;
with SPARK.Certificates.OID;
with SPARK.Certificates.Algorithms;
with SPARK.Certificates.Name_Constraints;
with SPARK.Certificates.EKU;

package body SPARK.Certificates.Chain
  with SPARK_Mode => On
is
   package X  renames SPARK.Certificates.X509;
   package AL renames SPARK.Certificates.Algorithms;
   package EK renames SPARK.Certificates.EKU;
   use type X.Time_Kind;
   use type AL.Algorithm;

   Empty : constant Byte_Array (1 .. 0) := (others => 0);

   --  Materialize a span as a (possibly empty) array; length matches the span.
   function Equal (A, B : Byte_Array) return Boolean is
     (A'Length = B'Length
      and then (for all I in 0 .. A'Length - 1 =>
                  A (A'First + I) = B (B'First + I)));

   --  The 13 octets of a UTCTime span as an ASCII string.  Indexing the bounded
   --  buffer directly (via the span) keeps the offset arithmetic overflow-free.
   function Cert_Time (Buf : Byte_Array; S : X.Span) return Time_String
     with Pre => Valid_Buffer (Buf)
                 and then S.Length = 13 and then X.In_Buf (S, Buf)
   is
      R : Time_String := (others => ' ');
   begin
      for K in 0 .. 12 loop
         R (K + 1) := Character'Val (Natural (Buf (S.First + K)));
      end loop;
      return R;
   end Cert_Time;

   --  Core per-link checks against an already-parsed (child, issuer) pair.
   function Check
     (Child_Buf  : Byte_Array; C : X.Cert_Info;
      Issuer_Buf : Byte_Array; I : X.Cert_Info;
      Now        : Time_String) return Verify_Status
     with Pre => Valid_Buffer (Child_Buf)
                 and then Valid_Buffer (Issuer_Buf)
                 and then X.Valid_Spans (C, Child_Buf)
                 and then X.Valid_Spans (I, Issuer_Buf)
   is
      Found_C, Found_I : Boolean;
      Alg_C, Alg_I     : AL.Algorithm;
   begin
      --  RFC 5280 §4.2: reject a certificate bearing an unrecognized critical
      --  extension.  (Each cert is the child in exactly one link, so checking
      --  the child covers every certificate in the chain.)
      if C.Has_Unknown_Critical then
         return Unknown_Critical_Ext;
      end if;

      --  Identify the signature algorithm; the issuer's key algorithm must match.
      if C.Sig_Alg.Length = 0 or else I.SPKI_Alg.Length = 0 then
         return Unknown_Algorithm;
      end if;
      AL.Identify
        (Child_Buf (C.Sig_Alg.First .. C.Sig_Alg.First + C.Sig_Alg.Length - 1),
         Found_C, Alg_C);
      AL.Identify
        (Issuer_Buf (I.SPKI_Alg.First .. I.SPKI_Alg.First + I.SPKI_Alg.Length - 1),
         Found_I, Alg_I);
      if not Found_C or else not Found_I or else Alg_C /= Alg_I then
         return Unknown_Algorithm;
      end if;

      --  The issuer must be a CA.
      if not I.Is_CA then
         return Not_A_CA;
      end if;

      --  If the issuer asserts keyUsage, it must permit keyCertSign.
      if I.Has_Key_Usage and then not I.Key_Usage.Key_Cert_Sign then
         return Bad_Key_Usage;
      end if;

      --  RFC 5280 §4.2.1.9: a certificate that asserts keyCertSign must itself
      --  be a CA (basicConstraints cA = TRUE).
      if C.Has_Key_Usage and then C.Key_Usage.Key_Cert_Sign and then not C.Is_CA then
         return Bad_Key_Usage;
      end if;

      --  EKU nesting: when both issuer and child carry an extendedKeyUsage, the
      --  child's key purposes must be permitted by the issuer's (RFC 5280
      --  §4.2.1.12 / CA-Browser Forum); anyExtendedKeyUsage in the issuer waives it.
      if I.Has_EKU and then C.Has_EKU
        and then not EK.Permits
                      (Issuer_Buf (I.EKU.First .. I.EKU.First + I.EKU.Length - 1),
                       Child_Buf (C.EKU.First .. C.EKU.First + C.EKU.Length - 1))
      then
         return Bad_Ext_Key_Usage;
      end if;

      --  Naming: child.issuer = issuer.subject.
      if not Equal
               (Child_Buf (C.Issuer.First .. C.Issuer.First + C.Issuer.Length - 1),
                Issuer_Buf (I.Subject.First .. I.Subject.First + I.Subject.Length - 1))
      then
         return Broken_Chain;
      end if;

      --  Validity window (UTCTime only).
      if C.NB_Kind /= X.UTC or else C.NA_Kind /= X.UTC
        or else C.Not_Before.Length /= 13 or else C.Not_After.Length /= 13
      then
         return Bad_Encoding;
      end if;
      declare
         NB : constant Time_String := Cert_Time (Child_Buf, C.Not_Before);
         NA : constant Time_String := Cert_Time (Child_Buf, C.Not_After);
      begin
         if Now < NB then
            return Not_Yet_Valid;
         end if;
         if NA < Now then
            return Expired;
         end if;
      end;

      --  Cryptography: the child's signature over its TBSCertificate, verified
      --  under the issuer's public key with the identified algorithm.
      if not AL.Verify
               (Alg_C,
                PK      =>
                  Issuer_Buf (I.Pub_Key.First .. I.Pub_Key.First + I.Pub_Key.Length - 1),
                Message =>
                  Child_Buf (C.TBS.First .. C.TBS.First + C.TBS.Length - 1),
                Sig     =>
                  Child_Buf (C.Sig_Value.First .. C.Sig_Value.First + C.Sig_Value.Length - 1),
                Ctx     => Empty)
      then
         return Bad_Signature;
      end if;

      return Valid;
   end Check;

   function Verify_Link
     (Child_Buf  : Byte_Array;
      Issuer_Buf : Byte_Array;
      Now        : Time_String) return Verify_Status
   is
      C, I : X.Cert_Info;
   begin
      X.Parse (Child_Buf, C);
      if C.Status /= Parse_OK then
         return Bad_Encoding;
      end if;
      X.Parse (Issuer_Buf, I);
      if I.Status /= Parse_OK then
         return Bad_Encoding;
      end if;
      return Check (Child_Buf, C, Issuer_Buf, I, Now);
   end Verify_Link;

   function Verify_Self_Signed
     (Root_Buf : Byte_Array;
      Now      : Time_String) return Verify_Status
   is
      R : X.Cert_Info;
   begin
      X.Parse (Root_Buf, R);
      if R.Status /= Parse_OK then
         return Bad_Encoding;
      end if;
      return Check (Root_Buf, R, Root_Buf, R, Now);
   end Verify_Self_Signed;

   function Verify_Chain3
     (Leaf         : Byte_Array;
      Intermediate : Byte_Array;
      Root         : Byte_Array;
      Now          : Time_String) return Verify_Status
   is
      S : Verify_Status;
      R : X.Cert_Info;
   begin
      S := Verify_Self_Signed (Root, Now);
      if S /= Valid then
         return S;
      end if;
      S := Verify_Link (Intermediate, Root, Now);
      if S /= Valid then
         return S;
      end if;

      --  basicConstraints pathLenConstraint: the root must permit at least one
      --  subordinate CA (the intermediate) below it in the path.
      X.Parse (Root, R);
      if R.Status = Parse_OK and then R.Path_Len_Present and then R.Path_Len < 1 then
         return Path_Len_Exceeded;
      end if;

      return Verify_Link (Leaf, Intermediate, Now);
   end Verify_Chain3;

   function To_Cert (Data : Byte_Array) return Cert_Bytes is
      R : Cert_Bytes;
   begin
      R.Len := Data'Length;
      R.Data (1 .. Data'Length) := Data;
      return R;
   end To_Cert;

   function Verify_Chain
     (Certs : Chain_Array;
      Now   : Time_String) return Verify_Status
   is
      N : constant Positive := Certs'Last;
      S : Verify_Status;
   begin
      --  The root (last) must be a valid self-signed CA.
      S := Verify_Self_Signed (Certs (N).Data (1 .. Certs (N).Len), Now);
      if S /= Valid then
         return S;
      end if;

      --  Each adjacent link: Certs (I) is issued by Certs (I + 1).
      for I in 1 .. N - 1 loop
         S := Verify_Link (Certs (I).Data (1 .. Certs (I).Len),
                           Certs (I + 1).Data (1 .. Certs (I + 1).Len), Now);
         if S /= Valid then
            return S;
         end if;
      end loop;

      --  pathLenConstraint: the CA at position P certifies P - 2 intermediate
      --  CAs below it in the path toward the leaf.
      for P in 2 .. N loop
         declare
            C : X.Cert_Info;
         begin
            X.Parse (Certs (P).Data (1 .. Certs (P).Len), C);
            if C.Status = Parse_OK and then C.Path_Len_Present
              and then C.Path_Len < P - 2
            then
               return Path_Len_Exceeded;
            end if;
         end;
      end loop;

      --  nameConstraints (RFC 5280 §6.1.4): a subordinate certificate's names
      --  must satisfy every ancestor CA's name constraints — its
      --  dNSName/rfc822Name/iPAddress SANs (Satisfies) and its subject
      --  directoryName (Subject_Within).
      for P in 1 .. N - 1 loop
         declare
            CP : X.Cert_Info;
         begin
            X.Parse (Certs (P).Data (1 .. Certs (P).Len), CP);
            declare
               SAN_Present : constant Boolean :=
                 CP.Status = Parse_OK and then CP.Has_SAN and then CP.SAN.Length > 0;
               Subj_Present : constant Boolean :=
                 CP.Status = Parse_OK and then CP.Subject.Length > 0;
               SAN_Len  : constant Natural := (if SAN_Present then CP.SAN.Length else 0);
               Subj_Len : constant Natural := (if Subj_Present then CP.Subject.Length else 0);
               SAN_Buf  : Byte_Array (1 .. Max_Cert) := (others => 0);
               Subj_Buf : Byte_Array (1 .. Max_Cert) := (others => 0);
            begin
               if SAN_Present then
                  SAN_Buf (1 .. SAN_Len) :=
                    Certs (P).Data (CP.SAN.First .. CP.SAN.First + SAN_Len - 1);
               end if;
               if Subj_Present then
                  Subj_Buf (1 .. Subj_Len) :=
                    Certs (P).Data (CP.Subject.First .. CP.Subject.First + Subj_Len - 1);
               end if;

               if SAN_Present or else Subj_Present then
                  for Q in P + 1 .. N loop
                     declare
                        CQ     : X.Cert_Info;
                        NC_Buf : Byte_Array (1 .. Max_Cert) := (others => 0);
                     begin
                        X.Parse (Certs (Q).Data (1 .. Certs (Q).Len), CQ);
                        if CQ.Status = Parse_OK and then CQ.Has_NC
                          and then CQ.Name_Constraints.Length > 0
                        then
                           declare
                              NC_Len : constant Natural := CQ.Name_Constraints.Length;
                           begin
                              NC_Buf (1 .. NC_Len) :=
                                Certs (Q).Data
                                  (CQ.Name_Constraints.First
                                   .. CQ.Name_Constraints.First + NC_Len - 1);
                              if SAN_Present
                                and then not SPARK.Certificates.Name_Constraints.Satisfies
                                              (NC_Buf (1 .. NC_Len), SAN_Buf (1 .. SAN_Len))
                              then
                                 return Name_Constraint_Violation;
                              end if;
                              if Subj_Present
                                and then not SPARK.Certificates.Name_Constraints.Subject_Within
                                              (NC_Buf (1 .. NC_Len), Subj_Buf (1 .. Subj_Len))
                              then
                                 return Name_Constraint_Violation;
                              end if;
                           end;
                        end if;
                     end;
                  end loop;
               end if;
            end;
         end;
      end loop;

      return Valid;
   end Verify_Chain;

end SPARK.Certificates.Chain;
