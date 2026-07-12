with Hash_Maps;
with Ada.Text_IO; use Ada.Text_IO;

procedure Hash_Maps_Test
with SPARK_Mode => Off
is
   -- Hash_Type modulus must be > Hash_Size so Hash_Type(Hash_Size) /= 0.
   -- Use mod 16 with Hash_Size = 8: Hash16(8) = 8, which is nonzero.
   -- Keys 0, 8, 16 all produce Hash16(K mod 16) mod 8 = 0, giving collisions.
   type Hash16 is mod 16;

   function My_Hash (K : Integer) return Hash16 is (Hash16 (K mod 16));
   function My_Eq   (L, R : Integer) return Boolean is (L = R)
     with Annotate => (GNATprove, Logical_Equal);

   -- Hash_Size = 8, Map_Size = 4.  Keys 0, 8, 16 all hash to bucket 0.
   package HM is new Hash_Maps
     (Map_Size   => 4,
      Hash_Size  => 8,
      Hash_Type  => Hash16,
      Key_Type   => Integer,
      Value_Type => Integer,
      Hash       => My_Hash,
      Equal      => My_Eq);

   use HM;

   M   : Hash_Map_Type;
   Ref : Opt_Reference_Type;
   R2  : Reference_Type;
   OK  : Boolean;

   Failures : Natural := 0;

   procedure Fail (Msg : String) is
   begin
      Put_Line ("FAIL: " & Msg);
      Failures := Failures + 1;
   end Fail;

begin
   -- -----------------------------------------------------------------------
   -- Test 1: Basic Insert / Find
   -- -----------------------------------------------------------------------
   Clear (M);
   Insert (M, Key => 1, Value => 10, Ref => Ref);
   if Ref not in Reference_Type then
      Fail ("T1: Insert 1 should succeed");
   end if;
   if Find (M, 1) not in Reference_Type then
      Fail ("T1: Find 1 should return a ref");
   end if;
   if Find (M, 2) in Reference_Type then
      Fail ("T1: Find 2 should return Null_Reference");
   end if;

   -- -----------------------------------------------------------------------
   -- Test 2: Size
   -- -----------------------------------------------------------------------
   Clear (M);
   Insert (M, 1, 10, Ref);
   Insert (M, 2, 20, Ref);
   Insert (M, 3, 30, Ref);
   if Size (M) /= 3 then
      Fail ("T2: Size should be 3, got " & Size (M)'Image);
   end if;

   -- -----------------------------------------------------------------------
   -- Test 3: Update
   -- -----------------------------------------------------------------------
   Clear (M);
   Insert (M, 1, 10, Ref);
   Update (M, 1, 99, Ref);
   if Ref not in Reference_Type then
      Fail ("T3: Update 1 should find a ref");
   else
      if Value (M, Reference_Type (Ref)) /= 99 then
         Fail ("T3: Value after Update should be 99");
      end if;
   end if;

   -- -----------------------------------------------------------------------
   -- Test 4: Insert no-op (key already present)
   -- -----------------------------------------------------------------------
   Clear (M);
   Insert (M, 5, 50, Ref);
   Insert (M, 5, 99, Ref);   -- duplicate
   if Ref in Reference_Type then
      Fail ("T4: second Insert of existing key should return Null_Reference");
   end if;
   if Size (M) /= 1 then
      Fail ("T4: Size should remain 1");
   end if;

   -- -----------------------------------------------------------------------
   -- Test 5: Remove existing key (simple chain: 1, 9, 17 all hash to 1)
   -- -----------------------------------------------------------------------
   Clear (M);
   Insert (M,  1, 10, Ref);   -- hash 1, goes to position 1
   Insert (M,  9, 90, Ref);   -- hash 1, chain → position 2
   Insert (M, 17, 170, Ref);  -- hash 1, chain → position 3
   Remove (M,  9, OK);
   if not OK then
      Fail ("T5: Remove 9 should succeed");
   end if;
   if Find (M,  9) in Reference_Type then
      Fail ("T5: Find 9 after Remove should be Null");
   end if;
   if Find (M,  1) not in Reference_Type then
      Fail ("T5: Find 1 after removing 9 should still work");
   end if;
   if Find (M, 17) not in Reference_Type then
      Fail ("T5: Find 17 after removing 9 should still work");
   end if;
   if Size (M) /= 2 then
      Fail ("T5: Size should be 2 after remove, got " & Size (M)'Image);
   end if;

   -- -----------------------------------------------------------------------
   -- Test 6: Remove non-existent key
   -- -----------------------------------------------------------------------
   Clear (M);
   Insert (M, 3, 30, Ref);
   Remove (M, 7, OK);
   if OK then
      Fail ("T6: Remove of absent key should return Success = False");
   end if;
   if Size (M) /= 1 then
      Fail ("T6: Size should be unchanged at 1");
   end if;

   -- -----------------------------------------------------------------------
   -- Test 7: Remove then re-insert
   -- -----------------------------------------------------------------------
   Clear (M);
   Insert (M, 1, 10, Ref);
   Insert (M, 9, 90, Ref);
   Remove (M, 1, OK);
   if not OK then Fail ("T7: Remove 1 should succeed"); end if;
   Insert (M, 1, 11, Ref);
   if Ref not in Reference_Type then
      Fail ("T7: Re-insert 1 should succeed");
   end if;
   if Size (M) /= 2 then
      Fail ("T7: Size should be 2 after remove+reinsert, got " & Size (M)'Image);
   end if;
   if Value (M, Reference_Type (Find (M, 1))) /= 11 then
      Fail ("T7: Value of re-inserted key 1 should be 11");
   end if;

   -- -----------------------------------------------------------------------
   -- Test 8: Wrap-around chain — the case the old algorithm broke.
   --   Keys 0, 8, 16 all hash to position 0 (mod 8).
   --   After inserting all three: Refs = [0_ref, 8_ref, 16_ref, -, -, -, -, -]
   --   Remove key 0 (at position 0).  Backward shift must move 8→0 and 16→1.
   --   Without backward shift (old "move-last" algorithm) the invariant breaks.
   -- -----------------------------------------------------------------------
   Clear (M);
   Insert (M,  0, 100, Ref);
   Insert (M,  8, 200, Ref);
   Insert (M, 16, 300, Ref);
   Remove (M,  0, OK);
   if not OK then
      Fail ("T8: Remove 0 should succeed");
   end if;
   if Find (M,  0) in Reference_Type then
      Fail ("T8: Find 0 after Remove should be Null");
   end if;
   if Find (M,  8) not in Reference_Type then
      Fail ("T8: Find 8 after removing 0 should still work");
   end if;
   if Find (M, 16) not in Reference_Type then
      Fail ("T8: Find 16 after removing 0 should still work");
   end if;
   if Size (M) /= 2 then
      Fail ("T8: Size should be 2, got " & Size (M)'Image);
   end if;
   -- Check values are correct after the shift
   R2 := Reference_Type (Find (M, 8));
   if Value (M, R2) /= 200 then
      Fail ("T8: Value of key 8 should be 200");
   end if;
   R2 := Reference_Type (Find (M, 16));
   if Value (M, R2) /= 300 then
      Fail ("T8: Value of key 16 should be 300");
   end if;

   -- -----------------------------------------------------------------------
   -- Test 9: Remove head, middle, tail of three-element chain
   -- -----------------------------------------------------------------------
   -- Remove tail (key 16 at pos 1 after previous test, which is already done)
   Clear (M);
   Insert (M,  0, 100, Ref);
   Insert (M,  8, 200, Ref);
   Insert (M, 16, 300, Ref);
   Remove (M, 16, OK);   -- remove tail
   if not OK then Fail ("T9a: Remove tail should succeed"); end if;
   if Find (M, 16) in Reference_Type then Fail ("T9a: tail gone"); end if;
   if Find (M,  0) not in Reference_Type then Fail ("T9a: head still present"); end if;
   if Find (M,  8) not in Reference_Type then Fail ("T9a: middle still present"); end if;

   -- -----------------------------------------------------------------------
   -- Summary
   -- -----------------------------------------------------------------------
   if Failures = 0 then
      Put_Line ("All tests passed.");
   else
      Put_Line (Failures'Image & " test(s) FAILED.");
      raise Program_Error;
   end if;

end Hash_Maps_Test;
