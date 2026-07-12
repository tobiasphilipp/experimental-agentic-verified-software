with System;

--  C-callable wrappers around the constant-time primitives, for the dudect
--  statistical-timing harness.  Each reads its secret input and writes the
--  output through the passed pointers (overlaid byte arrays).
package CT_Ops is

   procedure AES_Op (In_Ptr, Out_Ptr : System.Address)
     with Export, Convention => C, External_Name => "ct_aes_op";

   procedure X25519_Op (In_Ptr, Out_Ptr : System.Address)
     with Export, Convention => C, External_Name => "ct_x25519_op";

   procedure Ed25519_Op (In_Ptr, Out_Ptr : System.Address)
     with Export, Convention => C, External_Name => "ct_ed25519_op";

   procedure AES_CTR_Op (In_Ptr, Out_Ptr : System.Address)
     with Export, Convention => C, External_Name => "ct_aesctr_op";

   procedure AES_BS_Op (In_Ptr, Out_Ptr : System.Address)
     with Export, Convention => C, External_Name => "ct_aesbs_op";

   procedure HMAC_Op (In_Ptr, Out_Ptr : System.Address)
     with Export, Convention => C, External_Name => "ct_hmac_op";

   procedure SHA512_Op (In_Ptr, Out_Ptr : System.Address)
     with Export, Convention => C, External_Name => "ct_sha512_op";

end CT_Ops;
