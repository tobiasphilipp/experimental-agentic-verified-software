--  Key-exchange groups: the client and server must derive the same shared
--  secret, for both x25519 and the X25519MLKEM768 hybrid (draft §3).
with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.Network.TLS.Types;  use SPARK.Network.TLS.Types;
with SPARK.Network.TLS.Groups; use SPARK.Network.TLS.Groups;

package body Groups_Tests is
   use type Byte_Buffer;

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SPARK.Network.TLS.Groups (x25519 / hybrid)");
   end Name;

   procedure Agree (Group : U16; Exp_Shared : Natural) is
      St      : Client_KX;
      C_Share : Byte_Buffer (1 .. Max_Share);
      C_SLen  : Natural;
      Ok      : Boolean;
      S_Share : Byte_Buffer (1 .. Max_Share);
      S_SLen  : Natural;
      S_Sec   : Byte_Buffer (1 .. Max_Shared);
      S_SecL  : Natural;
      C_Sec   : Byte_Buffer (1 .. Max_Shared);
      C_SecL  : Natural;
      Err     : Error_Kind;
   begin
      Client_Generate (Group, St, C_Share, C_SLen, Ok);
      Assert (Ok, "client generate ok");

      Server_Exchange (Group, C_Share (1 .. C_SLen),
                       S_Share, S_SLen, S_Sec, S_SecL, Err);
      Assert (Err = No_Error, "server exchange ok");
      Assert (S_SecL = Exp_Shared, "server shared length");

      Client_Complete (St, S_Share (1 .. S_SLen), C_Sec, C_SecL, Err);
      Assert (Err = No_Error, "client complete ok");
      Assert (C_SecL = Exp_Shared, "client shared length");

      Assert (C_Sec (1 .. C_SecL) = S_Sec (1 .. S_SecL),
              "client and server shared secrets agree");
   end Agree;

   procedure Test_X25519 (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
   begin
      Agree (Group_X25519, 32);
   end Test_X25519;

   procedure Test_Hybrid (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
   begin
      Agree (Group_X25519MLKEM768, 64);
   end Test_Hybrid;

   --  An unsupported group is rejected, not silently mishandled.
   procedure Test_Unsupported (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      St      : Client_KX;
      C_Share : Byte_Buffer (1 .. Max_Share);
      C_SLen  : Natural;
      Ok      : Boolean;
   begin
      Client_Generate (16#0017#, St, C_Share, C_SLen, Ok);  --  secp256r1
      Assert (not Ok, "unsupported group refused");
   end Test_Unsupported;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_X25519'Access, "x25519 agreement");
      Register_Routine (T, Test_Hybrid'Access, "X25519MLKEM768 agreement");
      Register_Routine (T, Test_Unsupported'Access, "unsupported group refused");
   end Register_Tests;

end Groups_Tests;
