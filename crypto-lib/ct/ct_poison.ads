with System;
with Interfaces.C;

--  Ada side of the TIMECOP poison shim (see ct_poison.c).
package CT_Poison is

   procedure Poison (P : System.Address; N : Interfaces.C.size_t)
     with Import, Convention => C, External_Name => "ct_poison";

   procedure Unpoison (P : System.Address; N : Interfaces.C.size_t)
     with Import, Convention => C, External_Name => "ct_unpoison";

end CT_Poison;
