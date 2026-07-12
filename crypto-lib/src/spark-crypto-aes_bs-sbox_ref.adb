with Interfaces; use Interfaces;

package body SPARK.Crypto.AES_BS.Sbox_Ref with SPARK_Mode is

   function BS_SBox_Byte (B : Byte) return Byte is
      function Bit (N : Natural) return Byte is (Shift_Right (B, N) and 1)
        with Pre => N <= 7, Post => Bit'Result <= 1;

      --  x0 = bit 7 (MSB) ... x7 = bit 0 (LSB); s0 = bit 7 of the output.
      --  Straight-line Boyar-Peralta circuit (eprint 2009/191), identical gates
      --  to AES_BS.BS_Sbox restricted to a single lane.
      x0 : constant Byte := Bit (7);
      x1 : constant Byte := Bit (6);
      x2 : constant Byte := Bit (5);
      x3 : constant Byte := Bit (4);
      x4 : constant Byte := Bit (3);
      x5 : constant Byte := Bit (2);
      x6 : constant Byte := Bit (1);
      x7 : constant Byte := Bit (0);

      y14 : constant Byte := x3 xor x5;
      y13 : constant Byte := x0 xor x6;
      y9  : constant Byte := x0 xor x3;
      y8  : constant Byte := x0 xor x5;
      t0  : constant Byte := x1 xor x2;
      y1  : constant Byte := t0 xor x7;
      y4  : constant Byte := y1 xor x3;
      y12 : constant Byte := y13 xor y14;
      y2  : constant Byte := y1 xor x0;
      y5  : constant Byte := y1 xor x6;
      y3  : constant Byte := y5 xor y8;
      t1  : constant Byte := x4 xor y12;
      y15 : constant Byte := t1 xor x5;
      y20 : constant Byte := t1 xor x1;
      y6  : constant Byte := y15 xor x7;
      y10 : constant Byte := y15 xor t0;
      y11 : constant Byte := y20 xor y9;
      y7  : constant Byte := x7 xor y11;
      y17 : constant Byte := y10 xor y11;
      y19 : constant Byte := y10 xor y8;
      y16 : constant Byte := t0 xor y11;
      y21 : constant Byte := y13 xor y16;
      y18 : constant Byte := x0 xor y16;

      t2  : constant Byte := y12 and y15;
      t3  : constant Byte := y3 and y6;
      t4  : constant Byte := t3 xor t2;
      t5  : constant Byte := y4 and x7;
      t6  : constant Byte := t5 xor t2;
      t7  : constant Byte := y13 and y16;
      t8  : constant Byte := y5 and y1;
      t9  : constant Byte := t8 xor t7;
      t10 : constant Byte := y2 and y7;
      t11 : constant Byte := t10 xor t7;
      t12 : constant Byte := y9 and y11;
      t13 : constant Byte := y14 and y17;
      t14 : constant Byte := t13 xor t12;
      t15 : constant Byte := y8 and y10;
      t16 : constant Byte := t15 xor t12;
      t17 : constant Byte := t4 xor t14;
      t18 : constant Byte := t6 xor t16;
      t19 : constant Byte := t9 xor t14;
      t20 : constant Byte := t11 xor t16;
      t21 : constant Byte := t17 xor y20;
      t22 : constant Byte := t18 xor y19;
      t23 : constant Byte := t19 xor y21;
      t24 : constant Byte := t20 xor y18;
      t25 : constant Byte := t21 xor t22;
      t26 : constant Byte := t21 and t23;
      t27 : constant Byte := t24 xor t26;
      t28 : constant Byte := t25 and t27;
      t29 : constant Byte := t28 xor t22;
      t30 : constant Byte := t23 xor t24;
      t31 : constant Byte := t22 xor t26;
      t32 : constant Byte := t31 and t30;
      t33 : constant Byte := t32 xor t24;
      t34 : constant Byte := t23 xor t33;
      t35 : constant Byte := t27 xor t33;
      t36 : constant Byte := t24 and t35;
      t37 : constant Byte := t36 xor t34;
      t38 : constant Byte := t27 xor t36;
      t39 : constant Byte := t29 and t38;
      t40 : constant Byte := t25 xor t39;
      t41 : constant Byte := t40 xor t37;
      t42 : constant Byte := t29 xor t33;
      t43 : constant Byte := t29 xor t40;
      t44 : constant Byte := t33 xor t37;
      t45 : constant Byte := t42 xor t41;
      z0  : constant Byte := t44 and y15;
      z1  : constant Byte := t37 and y6;
      z2  : constant Byte := t33 and x7;
      z3  : constant Byte := t43 and y16;
      z4  : constant Byte := t40 and y1;
      z5  : constant Byte := t29 and y7;
      z6  : constant Byte := t42 and y11;
      z7  : constant Byte := t45 and y17;
      z8  : constant Byte := t41 and y10;
      z9  : constant Byte := t44 and y12;
      z10 : constant Byte := t37 and y3;
      z11 : constant Byte := t33 and y4;
      z12 : constant Byte := t43 and y13;
      z13 : constant Byte := t40 and y5;
      z14 : constant Byte := t29 and y2;
      z15 : constant Byte := t42 and y9;
      z16 : constant Byte := t45 and y14;
      z17 : constant Byte := t41 and y8;

      t46 : constant Byte := z15 xor z16;
      t47 : constant Byte := z10 xor z11;
      t48 : constant Byte := z5 xor z13;
      t49 : constant Byte := z9 xor z10;
      t50 : constant Byte := z2 xor z12;
      t51 : constant Byte := z2 xor z5;
      t52 : constant Byte := z7 xor z8;
      t53 : constant Byte := z0 xor z3;
      t54 : constant Byte := z6 xor z7;
      t55 : constant Byte := z16 xor z17;
      t56 : constant Byte := z12 xor t48;
      t57 : constant Byte := t50 xor t53;
      t58 : constant Byte := z4 xor t46;
      t59 : constant Byte := z3 xor t54;
      t60 : constant Byte := t46 xor t57;
      t61 : constant Byte := z14 xor t57;
      t62 : constant Byte := t52 xor t58;
      t63 : constant Byte := t49 xor t58;
      t64 : constant Byte := z4 xor t59;
      t65 : constant Byte := t61 xor t62;
      t66 : constant Byte := z1 xor t63;

      s0  : constant Byte := t59 xor t63;
      s6  : constant Byte := t56 xor (t62 xor 1);
      s7  : constant Byte := t48 xor (t60 xor 1);
      t67 : constant Byte := t64 xor t65;
      s3  : constant Byte := t53 xor t66;
      s4  : constant Byte := t51 xor t66;
      s5  : constant Byte := t47 xor t65;
      s1  : constant Byte := t64 xor (s3 xor 1);
      s2  : constant Byte := t55 xor (t67 xor 1);
   begin
      return Shift_Left (s0, 7) or Shift_Left (s1, 6) or Shift_Left (s2, 5)
        or Shift_Left (s3, 4) or Shift_Left (s4, 3) or Shift_Left (s5, 2)
        or Shift_Left (s6, 1) or s7;
   end BS_SBox_Byte;

end SPARK.Crypto.AES_BS.Sbox_Ref;
