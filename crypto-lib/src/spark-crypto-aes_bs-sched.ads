--  Key-schedule step identification, isolated in its own (tiny) proof context.
--  Lemma_KS_Identify only reasons about the FIPS-197 key-expansion model
--  (SPARK.Crypto.AES_Model); keeping it out of the large aes_bs body means the
--  SMT solver does not wade through the bitslice axiom context to discharge
--  these otherwise-trivial congruence/unfold VCs (which otherwise time out at
--  --level=2).

with SPARK.Crypto.AES_Model;

package SPARK.Crypto.AES_BS.Sched with SPARK_Mode, Ghost is

   package AM renames SPARK.Crypto.AES_Model;
   use type AM.Word;

   --  Given the two predecessor schedule words P1 = w[i-1], PNk = w[i-Nk]
   --  (both equal to KS_Word) and Trans = the FIPS-197 5.2 transform of w[i-1],
   --  the round-key word Xor_Word(PNk, Trans) is exactly KS_Word(Key,Nk,I).
   procedure Lemma_KS_Identify
     (Key : Byte_Array; Nk, I : Natural; P1, PNk, Trans : AM.Word)
     with Pre => (Nk = 4 or else Nk = 8) and then Key'Length = 4 * Nk
                 and then I in Nk .. 59
                 and then P1 = AM.KS_Word (Key, Nk, I - 1)
                 and then PNk = AM.KS_Word (Key, Nk, I - Nk)
                 and then Trans =
                   (if I mod Nk = 0
                    then AM.Apply_Rcon
                           (AM.Sub_Word (AM.Rot_Word (P1)), AM.Rcon (I / Nk))
                    elsif Nk > 6 and then I mod Nk = 4
                    then AM.Sub_Word (P1)
                    else P1),
          Post => AM.Xor_Word (PNk, Trans) = AM.KS_Word (Key, Nk, I);

end SPARK.Crypto.AES_BS.Sched;
