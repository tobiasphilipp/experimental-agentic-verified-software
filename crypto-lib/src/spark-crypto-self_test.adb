with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Crypto.SHA2;
with SPARK.Crypto.SHA3;
with SPARK.Crypto.AES;
with SPARK.Crypto.Digest;
with SPARK.Crypto.X25519;
with SPARK.Crypto.Ed25519;
with SPARK.Crypto.AES_GCM;
with SPARK.Crypto.HMAC;
with SPARK.Crypto.AES_CTR;
with SPARK.Crypto.AES_BS;

package body SPARK.Crypto.Self_Test
  with SPARK_Mode => On
is
   subtype Byte is SPARK.Crypto.Byte;

   function Equal (A, B : Byte_Array) return Boolean
     with Global => null
   is
   begin
      if A'Length /= B'Length then
         return False;
      end if;
      for I in 0 .. A'Length - 1 loop
         if A (A'First + I) /= B (B'First + I) then
            return False;
         end if;
      end loop;
      return True;
   end Equal;

   --  Shared test inputs.
   ABC : constant Byte_Array := (16#61#, 16#62#, 16#63#);
   AES_PT : constant Byte_Array :=
     (16#00#, 16#11#, 16#22#, 16#33#, 16#44#, 16#55#, 16#66#, 16#77#,
      16#88#, 16#99#, 16#aa#, 16#bb#, 16#cc#, 16#dd#, 16#ee#, 16#ff#);
   AES_K128 : constant Byte_Array :=
     (16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#, 16#07#,
      16#08#, 16#09#, 16#0a#, 16#0b#, 16#0c#, 16#0d#, 16#0e#, 16#0f#);
   AES_K256 : constant Byte_Array :=
     (16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#, 16#07#,
      16#08#, 16#09#, 16#0a#, 16#0b#, 16#0c#, 16#0d#, 16#0e#, 16#0f#,
      16#10#, 16#11#, 16#12#, 16#13#, 16#14#, 16#15#, 16#16#, 16#17#,
      16#18#, 16#19#, 16#1a#, 16#1b#, 16#1c#, 16#1d#, 16#1e#, 16#1f#);

   --  Embedded known answers ("abc" / FIPS 197 Appendix C).
   E_SHA256 : constant Byte_Array :=
     (16#ba#, 16#78#, 16#16#, 16#bf#, 16#8f#, 16#01#, 16#cf#, 16#ea#,
      16#41#, 16#41#, 16#40#, 16#de#, 16#5d#, 16#ae#, 16#22#, 16#23#,
      16#b0#, 16#03#, 16#61#, 16#a3#, 16#96#, 16#17#, 16#7a#, 16#9c#,
      16#b4#, 16#10#, 16#ff#, 16#61#, 16#f2#, 16#00#, 16#15#, 16#ad#);
   E_SHA512 : constant Byte_Array :=
     (16#dd#, 16#af#, 16#35#, 16#a1#, 16#93#, 16#61#, 16#7a#, 16#ba#,
      16#cc#, 16#41#, 16#73#, 16#49#, 16#ae#, 16#20#, 16#41#, 16#31#,
      16#12#, 16#e6#, 16#fa#, 16#4e#, 16#89#, 16#a9#, 16#7e#, 16#a2#,
      16#0a#, 16#9e#, 16#ee#, 16#e6#, 16#4b#, 16#55#, 16#d3#, 16#9a#,
      16#21#, 16#92#, 16#99#, 16#2a#, 16#27#, 16#4f#, 16#c1#, 16#a8#,
      16#36#, 16#ba#, 16#3c#, 16#23#, 16#a3#, 16#fe#, 16#eb#, 16#bd#,
      16#45#, 16#4d#, 16#44#, 16#23#, 16#64#, 16#3c#, 16#e8#, 16#0e#,
      16#2a#, 16#9a#, 16#c9#, 16#4f#, 16#a5#, 16#4c#, 16#a4#, 16#9f#);
   E_SHA3_256 : constant Byte_Array :=
     (16#3a#, 16#98#, 16#5d#, 16#a7#, 16#4f#, 16#e2#, 16#25#, 16#b2#,
      16#04#, 16#5c#, 16#17#, 16#2d#, 16#6b#, 16#d3#, 16#90#, 16#bd#,
      16#85#, 16#5f#, 16#08#, 16#6e#, 16#3e#, 16#9d#, 16#52#, 16#5b#,
      16#46#, 16#bf#, 16#e2#, 16#45#, 16#11#, 16#43#, 16#15#, 16#32#);
   E_AES128 : constant Byte_Array :=
     (16#69#, 16#c4#, 16#e0#, 16#d8#, 16#6a#, 16#7b#, 16#04#, 16#30#,
      16#d8#, 16#cd#, 16#b7#, 16#80#, 16#70#, 16#b4#, 16#c5#, 16#5a#);
   E_AES256 : constant Byte_Array :=
     (16#8e#, 16#a2#, 16#b7#, 16#ca#, 16#51#, 16#67#, 16#45#, 16#bf#,
      16#ea#, 16#fc#, 16#49#, 16#90#, 16#4b#, 16#49#, 16#60#, 16#89#);

   --  X25519 (RFC 7748 §6.1): Alice's secret and the public key X25519(a, 9).
   X25519_SK : constant Byte_Array :=
     (16#77#, 16#07#, 16#6d#, 16#0a#, 16#73#, 16#18#, 16#a5#, 16#7d#,
      16#3c#, 16#16#, 16#c1#, 16#72#, 16#51#, 16#b2#, 16#66#, 16#45#,
      16#df#, 16#4c#, 16#2f#, 16#87#, 16#eb#, 16#c0#, 16#99#, 16#2a#,
      16#b1#, 16#77#, 16#fb#, 16#a5#, 16#1d#, 16#b9#, 16#2c#, 16#2a#);
   E_X25519 : constant Byte_Array :=
     (16#85#, 16#20#, 16#f0#, 16#09#, 16#89#, 16#30#, 16#a7#, 16#54#,
      16#74#, 16#8b#, 16#7d#, 16#dc#, 16#b4#, 16#3e#, 16#f7#, 16#5a#,
      16#0d#, 16#bf#, 16#3a#, 16#0d#, 16#26#, 16#38#, 16#1a#, 16#f4#,
      16#eb#, 16#a4#, 16#a9#, 16#8e#, 16#aa#, 16#9b#, 16#4e#, 16#6a#);

   --  Ed25519 (RFC 8032 §7.1 test 1): seed, public key, signature of "".
   ED_SK : constant Byte_Array :=
     (16#9d#, 16#61#, 16#b1#, 16#9d#, 16#ef#, 16#fd#, 16#5a#, 16#60#,
      16#ba#, 16#84#, 16#4a#, 16#f4#, 16#92#, 16#ec#, 16#2c#, 16#c4#,
      16#44#, 16#49#, 16#c5#, 16#69#, 16#7b#, 16#32#, 16#69#, 16#19#,
      16#70#, 16#3b#, 16#ac#, 16#03#, 16#1c#, 16#ae#, 16#7f#, 16#60#);
   ED_PK : constant Byte_Array :=
     (16#d7#, 16#5a#, 16#98#, 16#01#, 16#82#, 16#b1#, 16#0a#, 16#b7#,
      16#d5#, 16#4b#, 16#fe#, 16#d3#, 16#c9#, 16#64#, 16#07#, 16#3a#,
      16#0e#, 16#e1#, 16#72#, 16#f3#, 16#da#, 16#a6#, 16#23#, 16#25#,
      16#af#, 16#02#, 16#1a#, 16#68#, 16#f7#, 16#07#, 16#51#, 16#1a#);
   ED_SIG : constant Byte_Array :=
     (16#e5#, 16#56#, 16#43#, 16#00#, 16#c3#, 16#60#, 16#ac#, 16#72#,
      16#90#, 16#86#, 16#e2#, 16#cc#, 16#80#, 16#6e#, 16#82#, 16#8a#,
      16#84#, 16#87#, 16#7f#, 16#1e#, 16#b8#, 16#e5#, 16#d9#, 16#74#,
      16#d8#, 16#73#, 16#e0#, 16#65#, 16#22#, 16#49#, 16#01#, 16#55#,
      16#5f#, 16#b8#, 16#82#, 16#15#, 16#90#, 16#a3#, 16#3b#, 16#ac#,
      16#c6#, 16#1e#, 16#39#, 16#70#, 16#1c#, 16#f9#, 16#b4#, 16#6b#,
      16#d2#, 16#5b#, 16#f5#, 16#f0#, 16#59#, 16#5b#, 16#be#, 16#24#,
      16#65#, 16#51#, 16#41#, 16#43#, 16#8e#, 16#7a#, 16#10#, 16#0b#);

   --  HMAC-SHA256 (RFC 4231 test case 1): key 0x0b*20, data "Hi There".
   HMAC_KEY : constant Byte_Array := (1 .. 20 => 16#0b#);
   HMAC_MSG : constant Byte_Array :=
     (16#48#, 16#69#, 16#20#, 16#54#, 16#68#, 16#65#, 16#72#, 16#65#);
   E_HMAC : constant Byte_Array :=
     (16#b0#, 16#34#, 16#4c#, 16#61#, 16#d8#, 16#db#, 16#38#, 16#53#,
      16#5c#, 16#a8#, 16#af#, 16#ce#, 16#af#, 16#0b#, 16#f1#, 16#2b#,
      16#88#, 16#1d#, 16#c2#, 16#00#, 16#c9#, 16#83#, 16#3d#, 16#a7#,
      16#26#, 16#e9#, 16#37#, 16#6c#, 16#2e#, 16#32#, 16#cf#, 16#f7#);

   --  AES-128-CTR (NIST SP 800-38A F.5.1, first block).
   CTR_K128 : constant Byte_Array :=
     (16#2b#, 16#7e#, 16#15#, 16#16#, 16#28#, 16#ae#, 16#d2#, 16#a6#,
      16#ab#, 16#f7#, 16#15#, 16#88#, 16#09#, 16#cf#, 16#4f#, 16#3c#);
   CTR_IV : constant Byte_Array :=
     (16#f0#, 16#f1#, 16#f2#, 16#f3#, 16#f4#, 16#f5#, 16#f6#, 16#f7#,
      16#f8#, 16#f9#, 16#fa#, 16#fb#, 16#fc#, 16#fd#, 16#fe#, 16#ff#);
   CTR_PT : constant Byte_Array :=
     (16#6b#, 16#c1#, 16#be#, 16#e2#, 16#2e#, 16#40#, 16#9f#, 16#96#,
      16#e9#, 16#3d#, 16#7e#, 16#11#, 16#73#, 16#93#, 16#17#, 16#2a#);
   E_CTR : constant Byte_Array :=
     (16#87#, 16#4d#, 16#61#, 16#91#, 16#b6#, 16#20#, 16#e3#, 16#26#,
      16#1b#, 16#ef#, 16#68#, 16#64#, 16#99#, 16#0d#, 16#b6#, 16#ce#);

   --  AES-256-GCM (NIST SP 800-38D test 14): all-zero key/IV, 16 zero bytes.
   E_GCM_CT : constant Byte_Array :=
     (16#ce#, 16#a7#, 16#40#, 16#3d#, 16#4d#, 16#60#, 16#6b#, 16#6e#,
      16#07#, 16#4e#, 16#c5#, 16#d3#, 16#ba#, 16#f3#, 16#9d#, 16#18#);
   E_GCM_TAG : constant Byte_Array :=
     (16#d0#, 16#d1#, 16#c8#, 16#a7#, 16#99#, 16#99#, 16#6b#, 16#f0#,
      16#26#, 16#5b#, 16#98#, 16#b5#, 16#d4#, 16#8a#, 16#b9#, 16#19#);

   --  SPARK.Crypto.Digest (by name) must agree with the direct native unit, for
   --  every HashML-DSA pre-hash variant.  Returns False on any mismatch.
   function Dispatch_Consistent return Boolean is
      OK : Boolean := True;
   begin
      declare
         D, U : Byte_Array (1 .. 28);
      begin
         SPARK.Crypto.Digest.Digest ("SHA224", ABC, D);
         SPARK.Crypto.SHA2.SHA224 (ABC, U);
         OK := OK and then Equal (D, U);
         SPARK.Crypto.Digest.Digest ("SHA512-224", ABC, D);
         SPARK.Crypto.SHA2.SHA512_224 (ABC, U);
         OK := OK and then Equal (D, U);
         SPARK.Crypto.Digest.Digest ("SHA3-224", ABC, D);
         SPARK.Crypto.SHA3.SHA3_224 (ABC, U);
         OK := OK and then Equal (D, U);
      end;
      declare
         D, U : Byte_Array (1 .. 32);
      begin
         SPARK.Crypto.Digest.Digest ("SHA256", ABC, D);
         SPARK.Crypto.SHA2.SHA256 (ABC, U);
         OK := OK and then Equal (D, U);
         SPARK.Crypto.Digest.Digest ("SHA512-256", ABC, D);
         SPARK.Crypto.SHA2.SHA512_256 (ABC, U);
         OK := OK and then Equal (D, U);
         SPARK.Crypto.Digest.Digest ("SHA3-256", ABC, D);
         SPARK.Crypto.SHA3.SHA3_256 (ABC, U);
         OK := OK and then Equal (D, U);
      end;
      declare
         D, U : Byte_Array (1 .. 48);
      begin
         SPARK.Crypto.Digest.Digest ("SHA384", ABC, D);
         SPARK.Crypto.SHA2.SHA384 (ABC, U);
         OK := OK and then Equal (D, U);
         SPARK.Crypto.Digest.Digest ("SHA3-384", ABC, D);
         SPARK.Crypto.SHA3.SHA3_384 (ABC, U);
         OK := OK and then Equal (D, U);
      end;
      declare
         D, U : Byte_Array (1 .. 64);
      begin
         SPARK.Crypto.Digest.Digest ("SHA512", ABC, D);
         SPARK.Crypto.SHA2.SHA512 (ABC, U);
         OK := OK and then Equal (D, U);
         SPARK.Crypto.Digest.Digest ("SHA3-512", ABC, D);
         SPARK.Crypto.SHA3.SHA3_512 (ABC, U);
         OK := OK and then Equal (D, U);
      end;
      return OK;
   end Dispatch_Consistent;

   function Run_All return Boolean is
      OK : Boolean := True;
   begin
      --  Embedded known-answer tests (one per core).
      declare
         O : Byte_Array (1 .. 32);
      begin
         SPARK.Crypto.SHA2.SHA256 (ABC, O);
         OK := OK and then Equal (O, E_SHA256);
      end;
      declare
         O : Byte_Array (1 .. 64);
      begin
         SPARK.Crypto.SHA2.SHA512 (ABC, O);
         OK := OK and then Equal (O, E_SHA512);
      end;
      declare
         O : Byte_Array (1 .. 32);
      begin
         SPARK.Crypto.SHA3.SHA3_256 (ABC, O);
         OK := OK and then Equal (O, E_SHA3_256);
      end;
      declare
         O : Byte_Array (1 .. 16);
      begin
         SPARK.Crypto.AES.AES128_ECB (AES_K128, AES_PT, O);
         OK := OK and then Equal (O, E_AES128);
      end;
      declare
         O : Byte_Array (1 .. 16);
      begin
         SPARK.Crypto.AES.AES256_ECB (AES_K256, AES_PT, O);
         OK := OK and then Equal (O, E_AES256);
      end;
      declare
         O : Byte_Array (1 .. 32);
      begin
         SPARK.Crypto.X25519.Public_Key (X25519_SK, O);
         OK := OK and then Equal (O, E_X25519);
      end;
      declare
         O     : Byte_Array (1 .. 32);
         Empty : constant Byte_Array (1 .. 0) := (others => 0);
      begin
         SPARK.Crypto.Ed25519.Keypair (ED_SK, O);
         OK := OK and then Equal (O, ED_PK);
         OK := OK and then SPARK.Crypto.Ed25519.Verify (ED_PK, Empty, ED_SIG);
      end;
      declare
         GKey  : constant Byte_Array (1 .. 32) := (others => 0);
         GIV   : constant Byte_Array (1 .. 12) := (others => 0);
         GAAD  : constant Byte_Array (1 .. 0)  := (others => 0);
         GPT   : constant Byte_Array (1 .. 16) := (others => 0);
         GCT   : Byte_Array (1 .. 16);
         GTag  : Byte_Array (1 .. 16);
      begin
         SPARK.Crypto.AES_GCM.Encrypt (GKey, GIV, GAAD, GPT, GCT, GTag);
         OK := OK and then Equal (GCT, E_GCM_CT);
         OK := OK and then Equal (GTag, E_GCM_TAG);
      end;

      declare
         O : Byte_Array (1 .. 32);
      begin
         SPARK.Crypto.HMAC.HMAC_SHA256 (HMAC_KEY, HMAC_MSG, O);
         OK := OK and then Equal (O, E_HMAC);
      end;
      declare
         O : Byte_Array (1 .. 16);
      begin
         SPARK.Crypto.AES_CTR.Crypt_From_IV (CTR_K128, CTR_IV, CTR_PT, O);
         OK := OK and then Equal (O, E_CTR);
      end;
      declare
         O : Byte_Array (1 .. 16);
      begin
         --  Bitsliced AES must match the same SP 800-38A CTR vector.
         SPARK.Crypto.AES_BS.Crypt_From_IV (CTR_K128, CTR_IV, CTR_PT, O);
         OK := OK and then Equal (O, E_CTR);
      end;

      --  Determinism: the same input twice yields the same output.
      declare
         A, B : Byte_Array (1 .. 32);
      begin
         SPARK.Crypto.SHA3.SHAKE128 (ABC, A);
         SPARK.Crypto.SHA3.SHAKE128 (ABC, B);
         OK := OK and then Equal (A, B);
         SPARK.Crypto.SHA3.SHAKE256 (ABC, A);
         SPARK.Crypto.SHA3.SHAKE256 (ABC, B);
         OK := OK and then Equal (A, B);
      end;

      --  AES-128-ECB is deterministic: same key/plaintext yields the same block.
      declare
         D, U : Byte_Array (1 .. 16);
      begin
         SPARK.Crypto.AES.AES128_ECB (AES_K128, AES_PT, D);
         SPARK.Crypto.AES.AES128_ECB (AES_K128, AES_PT, U);
         OK := OK and then Equal (D, U);
      end;

      OK := OK and then Dispatch_Consistent;
      return OK;
   end Run_All;

end SPARK.Crypto.Self_Test;
