with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.X509;

package body SPARK.Certificates.Path
  with SPARK_Mode => On
is
   package X renames SPARK.Certificates.X509;

   type Used_Array is array (1 .. Max_Pool) of Boolean;

   --  Two Name spans (from different buffers) are byte-for-byte equal.
   function DN_Match
     (B1 : Byte_Array; S1 : X.Span; B2 : Byte_Array; S2 : X.Span) return Boolean
   is
     (S1.Length > 0 and then S1.Length = S2.Length
      and then (for all K in 0 .. S1.Length - 1 =>
                  B1 (S1.First + K) = B2 (S2.First + K)))
     with Pre => Valid_Buffer (B1)
                 and then X.In_Buf (S1, B1)
                 and then Valid_Buffer (B2)
                 and then X.In_Buf (S2, B2);

   --  Depth-first, backtracking path search.  Acc (1 .. Len) is the chain built
   --  so far (Acc (1) = leaf, Acc (Len) = current).  Result accumulates the best
   --  verdict seen; Found is set when a Valid trusted path is reached.
   procedure Search
     (Acc     : in out CH.Chain_Array;
      Len     : Positive;
      Inters  : Cert_Store;
      Anchors : Cert_Store;
      Used    : in out Used_Array;
      Now     : CH.Time_String;
      Result  : in out Verify_Status;
      Found   : out Boolean)
     with Pre => Acc'First = 1 and then Acc'Last = CH.Max_Chain
                 and then Len <= CH.Max_Chain
                 and then (for all K in 1 .. Len => Acc (K).Len in 1 .. CH.Max_Cert),
          Post => (for all K in 1 .. Len => Acc (K).Len in 1 .. CH.Max_Cert),
          Subprogram_Variant => (Decreases => CH.Max_Chain - Len)
   is
      Cur : constant Byte_Array := Acc (Len).Data (1 .. Acc (Len).Len);
      CI  : X.Cert_Info;
   begin
      Found := False;
      X.Parse (Cur, CI);
      if CI.Status /= Parse_OK then
         return;
      end if;
      if Len >= CH.Max_Chain then
         return;                      --  no room to append an issuer
      end if;

      --  (1) Try every trusted anchor as the chain terminal.
      for A in 1 .. Anchors.Count loop
         pragma Loop_Invariant
           (for all K in 1 .. Len => Acc (K).Len in 1 .. CH.Max_Cert);
         declare
            AL : constant Natural := Anchors.Certs (A).Len;
         begin
            if AL in 1 .. CH.Max_Cert then
               declare
                  AB : constant Byte_Array := Anchors.Certs (A).Data (1 .. AL);
                  AI : X.Cert_Info;
               begin
                  X.Parse (AB, AI);
                  if AI.Status = Parse_OK
                    and then DN_Match (Cur, CI.Issuer, AB, AI.Subject)
                  then
                     Acc (Len + 1) := CH.To_Cert (AB);
                     declare
                        St : constant Verify_Status :=
                          CH.Verify_Chain (Acc (1 .. Len + 1), Now);
                     begin
                        if St = Valid then
                           Result := Valid; Found := True; return;
                        elsif St /= Broken_Chain then
                           Result := St;      --  remember a concrete failure
                        end if;
                     end;
                  end if;
               end;
            end if;
         end;
      end loop;

      --  (2) Extend the path through each unused intermediate that links by DN.
      for IX in 1 .. Inters.Count loop
         pragma Loop_Invariant
           (for all K in 1 .. Len => Acc (K).Len in 1 .. CH.Max_Cert);
         if not Used (IX) then
            declare
               IL : constant Natural := Inters.Certs (IX).Len;
            begin
               if IL in 1 .. CH.Max_Cert then
                  declare
                     IB : constant Byte_Array := Inters.Certs (IX).Data (1 .. IL);
                     II : X.Cert_Info;
                  begin
                     X.Parse (IB, II);
                     if II.Status = Parse_OK
                       and then DN_Match (Cur, CI.Issuer, IB, II.Subject)
                     then
                        Acc (Len + 1) := CH.To_Cert (IB);
                        Used (IX) := True;
                        declare
                           Sub_Found : Boolean;
                        begin
                           Search (Acc, Len + 1, Inters, Anchors, Used, Now,
                                   Result, Sub_Found);
                           if Sub_Found then
                              Found := True; Used (IX) := False; return;
                           end if;
                        end;
                        Used (IX) := False;        --  backtrack
                     end if;
                  end;
               end if;
            end;
         end if;
      end loop;
   end Search;

   procedure Add (S : in out Cert_Store; Cert : Byte_Array; Ok : out Boolean) is
   begin
      if S.Count >= Max_Pool then
         Ok := False;
         return;
      end if;
      S.Count := S.Count + 1;
      S.Certs (S.Count) := CH.To_Cert (Cert);
      Ok := True;
   end Add;

   function Verify_To_Anchor
     (Leaf    : Byte_Array;
      Inters  : Cert_Store;
      Anchors : Cert_Store;
      Now     : CH.Time_String) return Verify_Status
   is
      Acc    : CH.Chain_Array (1 .. CH.Max_Chain);
      Used   : Used_Array := (others => False);
      Result : Verify_Status := Broken_Chain;
      Found  : Boolean;
   begin
      if Leaf'Length not in 1 .. CH.Max_Cert then
         return Bad_Encoding;
      end if;
      Acc (1) := CH.To_Cert (Leaf);
      Search (Acc, 1, Inters, Anchors, Used, Now, Result, Found);
      return Result;
   end Verify_To_Anchor;

end SPARK.Certificates.Path;
