package body SPARK.Crypto.AES_BS.Sched with SPARK_Mode is

   procedure Lemma_KS_Identify
     (Key : Byte_Array; Nk, I : Natural; P1, PNk, Trans : AM.Word)
   is
   begin
      --  Post: KS_Word(I) = KS_Step(KS_Word(I-1), KS_Word(I-Nk), Nk, I)
      --       = KS_Step(P1, PNk, Nk, I)   (predecessors are KS_Word).
      AM.Lemma_KS_Word_Step (Key, Nk, I);
      --  Identify per concrete case (I mod Nk literal here, so KS_Step's
      --  if-then-else collapses to a single Xor_Word -- this is exactly the
      --  fast pattern used by the table AES key expansion).
      if I mod Nk = 0 then
         pragma Assert
           (AM.KS_Word (Key, Nk, I)
            = AM.Xor_Word
                (PNk,
                 AM.Apply_Rcon
                   (AM.Sub_Word (AM.Rot_Word (P1)), AM.Rcon (I / Nk))));
      elsif Nk > 6 and then I mod Nk = 4 then
         pragma Assert
           (AM.KS_Word (Key, Nk, I)
            = AM.Xor_Word (PNk, AM.Sub_Word (P1)));
      else
         pragma Assert
           (AM.KS_Word (Key, Nk, I) = AM.Xor_Word (PNk, P1));
      end if;
      pragma Assert
        (AM.KS_Word (Key, Nk, I) = AM.Xor_Word (PNk, Trans));
   end Lemma_KS_Identify;

end SPARK.Crypto.AES_BS.Sched;
