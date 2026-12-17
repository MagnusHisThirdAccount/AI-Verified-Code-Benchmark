with Interfaces;          use Interfaces;
with SPARK.Crypto.SHA2;
with Ada.Numerics.Big_Numbers.Big_Integers;

package body SPARK.Crypto.ECDSA_P256
  with SPARK_Mode => On
is
   use type Byte;

   subtype U32 is Unsigned_32;
   subtype U64 is Unsigned_64;

   subtype FI is Natural range 0 .. 7;        --  field-element limb index
   subtype DI is Natural range 0 .. 15;       --  double-width limb index
   type F  is array (FI) of U32;              --  < 2**256, little-endian limbs
   type DF is array (DI) of U32;

   Mask32 : constant U64 := 16#FFFF_FFFF#;

   --  ====================================================================
   --  Ghost value model: a field element / double-width value as the
   --  radix-2**32 little-endian integer sum_i X(i)*2**(32 i).  A reviewer
   --  reads these against the limb representation; functional correctness of
   --  the field arithmetic is stated as modular-integer identities over them.
   --  (Same idiom as SPARK.Crypto.RSA / Curve25519.)
   --  ====================================================================

   package Big renames Ada.Numerics.Big_Numbers.Big_Integers;
   use type Big.Big_Integer;

   package LLI_Conv is new Big.Signed_Conversions (Long_Long_Integer);

   function To_Bi (X : Long_Long_Integer) return Big.Big_Integer
     is (LLI_Conv.To_Big_Integer (X)) with Ghost;

   --  2**N.
   function Pw2 (N : Natural) return Big.Big_Integer
     is (if N = 0 then Big.To_Big_Integer (1) else 2 * Pw2 (N - 1))
     with Ghost, Subprogram_Variant => (Decreases => N), Post => Pw2'Result > 0;

   --  Value of the low M limbs of a field element (radix 2**32).
   function Val_Up (X : F; M : Natural) return Big.Big_Integer
     is (if M = 0 then Big.To_Big_Integer (0)
         else Val_Up (X, M - 1)
              + To_Bi (Long_Long_Integer (X (M - 1))) * Pw2 (32 * (M - 1)))
     with Ghost, Pre => M <= 8, Subprogram_Variant => (Decreases => M);

   function Val (X : F) return Big.Big_Integer is (Val_Up (X, 8)) with Ghost;

   --  Value of the low M limbs of a double-width value.
   function DVal_Up (X : DF; M : Natural) return Big.Big_Integer
     is (if M = 0 then Big.To_Big_Integer (0)
         else DVal_Up (X, M - 1)
              + To_Bi (Long_Long_Integer (X (M - 1))) * Pw2 (32 * (M - 1)))
     with Ghost, Pre => M <= 16, Subprogram_Variant => (Decreases => M);

   function DVal (X : DF) return Big.Big_Integer is (DVal_Up (X, 16)) with Ghost;
   Zero_F : constant F := (others => 0);
   One_F  : constant F := (0 => 1, others => 0);

   --  P-256 domain parameters (limbs least-significant first).
   P_Mod : constant F :=
     (16#FFFF_FFFF#, 16#FFFF_FFFF#, 16#FFFF_FFFF#, 0, 0, 0, 1, 16#FFFF_FFFF#);
   N_Ord : constant F :=
     (16#FC63_2551#, 16#F3B9_CAC2#, 16#A717_9E84#, 16#BCE6_FAAD#,
      16#FFFF_FFFF#, 16#FFFF_FFFF#, 0, 16#FFFF_FFFF#);
   B_Crv : constant F :=
     (16#27D2_604B#, 16#3BCE_3C3E#, 16#CC53_B0F6#, 16#651D_06B0#,
      16#7698_86BC#, 16#B3EB_BD55#, 16#AA3A_93E7#, 16#5AC6_35D8#);
   G_X : constant F :=
     (16#D898_C296#, 16#F4A1_3945#, 16#2DEB_33A0#, 16#7703_7D81#,
      16#63A4_40F2#, 16#F8BC_E6E5#, 16#E12C_4247#, 16#6B17_D1F2#);
   G_Y : constant F :=
     (16#37BF_51F5#, 16#CBB6_4068#, 16#6B31_5ECE#, 16#2BCE_3357#,
      16#7C0F_9E16#, 16#8EE7_EB4A#, 16#FE1A_7F9B#, 16#4FE3_42E2#);

   --  ---- value-model lemmas (radix-2^32, same idioms as SPARK.Crypto.RSA) --

   procedure Lemma_Pw2_Split (A, B : Natural)
     with Ghost, Subprogram_Variant => (Decreases => B),
          Pre  => A <= 2 ** 20 and then B <= 2 ** 20,
          Post => Pw2 (A + B) = Pw2 (A) * Pw2 (B)
   is
   begin
      if B > 0 then
         Lemma_Pw2_Split (A, B - 1);
      end if;
   end Lemma_Pw2_Split;

   procedure Lemma_Pw2_32
     with Ghost, Post => Pw2 (32) = To_Bi (16#1_0000_0000#)
   is
   begin
      Lemma_Pw2_Split (16, 16);
      Lemma_Pw2_Split (8, 8);
      Lemma_Pw2_Split (4, 4);
   end Lemma_Pw2_32;

   procedure Lemma_U32_Of_U64 (C : U64)
     with Ghost, Pre  => C <= Mask32,
          Post => To_Bi (Long_Long_Integer (U32 (C)))
                  = To_Bi (Long_Long_Integer (C))
   is
   begin
      null;
   end Lemma_U32_Of_U64;

   procedure Lemma_Distrib2 (W, X, Y : Big.Big_Integer)
     with Ghost, Post => W * (X + Y) = W * X + W * Y
   is
   begin
      null;
   end Lemma_Distrib2;

   procedure Lemma_Mul_Mono (X, Y, Z : Big.Big_Integer)
     with Ghost,
          Pre  => X >= Y and then Z >= Big.To_Big_Integer (0),
          Post => X * Z >= Y * Z
   is
   begin
      null;
   end Lemma_Mul_Mono;

   --  DF values agreeing on the low M limbs are equal.
   procedure Lemma_DVal_Cong (P1, P2 : DF; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 16
                  and then (for all I in 0 .. M - 1 => P1 (I) = P2 (I)),
          Post => DVal_Up (P1, M) = DVal_Up (P2, M)
   is
   begin
      if M > 0 then
         Lemma_DVal_Cong (P1, P2, M - 1);
      end if;
   end Lemma_DVal_Cong;

   --  All-zero low limbs contribute nothing.
   procedure Lemma_DVal_Zero (Z : DF; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 16 and then (for all I in 0 .. M - 1 => Z (I) = 0),
          Post => DVal_Up (Z, M) = Big.To_Big_Integer (0)
   is
   begin
      if M > 0 then
         Lemma_DVal_Zero (Z, M - 1);
      end if;
   end Lemma_DVal_Zero;

   --  Changing one limb shifts the value by delta * 2^(32*Pos).
   procedure Lemma_DVal_Set (P1, P2 : DF; Pos : DI; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 16 and then Pos < M
                  and then (for all I in 0 .. M - 1 =>
                              (if I /= Pos then P1 (I) = P2 (I))),
          Post => DVal_Up (P2, M)
                  = DVal_Up (P1, M)
                    + (To_Bi (Long_Long_Integer (P2 (Pos)))
                       - To_Bi (Long_Long_Integer (P1 (Pos)))) * Pw2 (32 * Pos)
   is
   begin
      if M = Pos + 1 then
         Lemma_DVal_Cong (P1, P2, Pos);
      else
         Lemma_DVal_Set (P1, P2, Pos, M - 1);
      end if;
   end Lemma_DVal_Set;

   --  0 <= DVal_Up(X,M) < 2^(32M).
   procedure Lemma_DVal_Up_Bound (X : DF; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 16,
          Post => DVal_Up (X, M) >= Big.To_Big_Integer (0)
                  and then DVal_Up (X, M) < Pw2 (32 * M)
   is
      P1 : Big.Big_Integer;
   begin
      if M = 0 then
         return;
      end if;
      Lemma_DVal_Up_Bound (X, M - 1);
      Lemma_Pw2_32;
      Lemma_Pw2_Split (32, 32 * (M - 1));
      pragma Assert (32 + 32 * (M - 1) = 32 * M);
      P1 := Pw2 (32 * (M - 1));
      pragma Assert (Pw2 (32 * M) = Pw2 (32) * P1);
      pragma Assert (To_Bi (Long_Long_Integer (X (M - 1))) <= Pw2 (32) - 1);
      pragma Assert
        (To_Bi (Long_Long_Integer (X (M - 1))) * P1 <= (Pw2 (32) - 1) * P1);
      Lemma_Distrib2 (P1, Pw2 (32), -Big.To_Big_Integer (1));
   end Lemma_DVal_Up_Bound;

   --  0 <= Val_Up(X,M) < 2^(32M).
   procedure Lemma_Val_Up_Bound (X : F; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 8,
          Post => Val_Up (X, M) >= Big.To_Big_Integer (0)
                  and then Val_Up (X, M) < Pw2 (32 * M)
   is
      P1 : Big.Big_Integer;
   begin
      if M = 0 then
         return;
      end if;
      Lemma_Val_Up_Bound (X, M - 1);
      Lemma_Pw2_32;
      Lemma_Pw2_Split (32, 32 * (M - 1));
      pragma Assert (32 + 32 * (M - 1) = 32 * M);
      P1 := Pw2 (32 * (M - 1));
      pragma Assert (Pw2 (32 * M) = Pw2 (32) * P1);
      pragma Assert (To_Bi (Long_Long_Integer (X (M - 1))) <= Pw2 (32) - 1);
      pragma Assert
        (To_Bi (Long_Long_Integer (X (M - 1))) * P1 <= (Pw2 (32) - 1) * P1);
      Lemma_Distrib2 (P1, Pw2 (32), -Big.To_Big_Integer (1));
   end Lemma_Val_Up_Bound;

   --  Agreeing high limbs (J .. M-1) contribute equally to the difference.
   procedure Lemma_DVal_High_Eq (A, B : DF; J, M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => J <= M and then M <= 16
                  and then (for all K in J .. M - 1 => A (K) = B (K)),
          Post => DVal_Up (A, M) - DVal_Up (B, M)
                  = DVal_Up (A, J) - DVal_Up (B, J)
   is
   begin
      if M > J then
         Lemma_DVal_High_Eq (A, B, J, M - 1);
         pragma Assert
           (To_Bi (Long_Long_Integer (A (M - 1)))
            = To_Bi (Long_Long_Integer (B (M - 1))));
      end if;
   end Lemma_DVal_High_Eq;

   procedure Lemma_Val_High_Eq (A, B : F; J, M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => J <= M and then M <= 8
                  and then (for all K in J .. M - 1 => A (K) = B (K)),
          Post => Val_Up (A, M) - Val_Up (B, M)
                  = Val_Up (A, J) - Val_Up (B, J)
   is
   begin
      if M > J then
         Lemma_Val_High_Eq (A, B, J, M - 1);
         pragma Assert
           (To_Bi (Long_Long_Integer (A (M - 1)))
            = To_Bi (Long_Long_Integer (B (M - 1))));
      end if;
   end Lemma_Val_High_Eq;

   procedure Lemma_Val_Cong (P1, P2 : F; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 8
                  and then (for all I in 0 .. M - 1 => P1 (I) = P2 (I)),
          Post => Val_Up (P1, M) = Val_Up (P2, M)
   is
   begin
      if M > 0 then
         Lemma_Val_Cong (P1, P2, M - 1);
      end if;
   end Lemma_Val_Cong;

   --  Changing one limb shifts the value by delta * 2^(32*Pos).
   procedure Lemma_Val_Set (P1, P2 : F; Pos : FI; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 8 and then Pos < M
                  and then (for all I in 0 .. M - 1 =>
                              (if I /= Pos then P1 (I) = P2 (I))),
          Post => Val_Up (P2, M)
                  = Val_Up (P1, M)
                    + (To_Bi (Long_Long_Integer (P2 (Pos)))
                       - To_Bi (Long_Long_Integer (P1 (Pos)))) * Pw2 (32 * Pos)
   is
   begin
      if M = Pos + 1 then
         Lemma_Val_Cong (P1, P2, Pos);
      else
         Lemma_Val_Set (P1, P2, Pos, M - 1);
         pragma Assert (P1 (M - 1) = P2 (M - 1));   --  M-1 /= Pos
      end if;
   end Lemma_Val_Set;

   --  One-step unfold of the Val_Up definition (a focused VC discharges this
   --  reliably where an in-context unfold of the recursive function is flaky).
   procedure Lemma_Val_Unfold (X : F; K : Natural)
     with Ghost, Pre => K < 8,
          Post => Val_Up (X, K + 1)
                  = Val_Up (X, K)
                    + To_Bi (Long_Long_Integer (X (K))) * Pw2 (32 * K)
   is
   begin
      null;
   end Lemma_Val_Unfold;

   --  Zero high limbs (K .. M-1) do not change the low-M value.
   procedure Lemma_Val_High_Zero (X : F; K, M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => K <= M and then M <= 8
                  and then (for all J in K .. M - 1 => X (J) = 0),
          Post => Val_Up (X, M) = Val_Up (X, K)
   is
   begin
      if M > K then
         Lemma_Val_High_Zero (X, K, M - 1);
      end if;
   end Lemma_Val_High_Zero;

   --  The low value is monotone in the limb count (higher limbs add >= 0).
   procedure Lemma_Val_Up_Mono (X : F; K, M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => K <= M and then M <= 8,
          Post => Val_Up (X, K) <= Val_Up (X, M)
   is
   begin
      if M > K then
         Lemma_Val_Up_Mono (X, K, M - 1);
      end if;
   end Lemma_Val_Up_Mono;


   --  Zero high limbs (K .. M-1) do not change the low-M value.
   procedure Lemma_DVal_High_Zero (X : DF; K, M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => K <= M and then M <= 16
                  and then (for all J in K .. M - 1 => X (J) = 0),
          Post => DVal_Up (X, M) = DVal_Up (X, K)
   is
   begin
      if M > K then
         Lemma_DVal_High_Zero (X, K, M - 1);
      end if;
   end Lemma_DVal_High_Zero;

   --  A DF and an F sharing their low M limbs have equal low-M value.
   procedure Lemma_DF_F_Eq (R : DF; A : F; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 8 and then (for all I in 0 .. M - 1 => R (I) = A (I)),
          Post => DVal_Up (R, M) = Val_Up (A, M)
   is
   begin
      if M > 0 then
         Lemma_DF_F_Eq (R, A, M - 1);
      end if;
   end Lemma_DF_F_Eq;

   --  ---- subtraction (borrow) skeleton, for Sub_DF/Mod_M ------------------

   procedure Lemma_Distrib4 (W, A, B, C, Dd : Big.Big_Integer)
     with Ghost,
          Post => W * (A - B - C + Dd) = W * A - W * B - W * C + W * Dd
   is
   begin
      null;
   end Lemma_Distrib4;

   procedure Lemma_Sub_Lift (Av, Bv : U32; Bin : U64; Lo : U32; Bout : U64)
     with Ghost,
          Pre  => Bout <= 1 and then Bin <= 1
                  and then U64 (Av) + Bout * 16#1_0000_0000#
                           = U64 (Lo) + U64 (Bv) + Bin,
          Post => To_Bi (Long_Long_Integer (Av))
                  + To_Bi (Long_Long_Integer (Bout)) * Pw2 (32)
                  = To_Bi (Long_Long_Integer (Lo))
                    + To_Bi (Long_Long_Integer (Bv))
                    + To_Bi (Long_Long_Integer (Bin))
   is
   begin
      Lemma_Pw2_32;
   end Lemma_Sub_Lift;

   procedure Lemma_Sub_Step
     (Av, Bv : U32; Bin : U64; D : U64; Lo : U32; Bout : U64)
     with Ghost,
          Pre  => Bin <= 1
                  and then D = ((U64 (Av) - U64 (Bv) - Bin)
                                and 16#FFFF_FFFF_FFFF_FFFF#)
                  and then Lo = U32 (D and Mask32)
                  and then Bout = (Shift_Right (D, 63) and 1),
          Post => Bout <= 1
                  and then To_Bi (Long_Long_Integer (Lo))
                           = To_Bi (Long_Long_Integer (Av))
                             - To_Bi (Long_Long_Integer (Bv))
                             - To_Bi (Long_Long_Integer (Bin))
                             + To_Bi (Long_Long_Integer (Bout)) * Pw2 (32)
   is
   begin
      pragma Assert
        (U64 (Av) + Bout * 16#1_0000_0000# = U64 (Lo) + U64 (Bv) + Bin);
      Lemma_Sub_Lift (Av, Bv, Bin, Lo, Bout);
   end Lemma_Sub_Step;

   procedure Lemma_Sub_Col
     (Dnew, Dprev, DALE_I, ALE_Iv, DB_I, B_Iv, Bin_v, Bout_v, AI_v,
      P32I, P32I1, P32 : Big.Big_Integer)
     with Ghost,
          Pre  => Dnew = Dprev + AI_v * P32I
                  and then Dprev = DALE_I - DB_I + Bin_v * P32I
                  and then AI_v = ALE_Iv - B_Iv - Bin_v + Bout_v * P32
                  and then P32I1 = P32 * P32I,
          Post => Dnew = (DALE_I + ALE_Iv * P32I) - (DB_I + B_Iv * P32I)
                         + Bout_v * P32I1
   is
   begin
      Lemma_Distrib4 (P32I, ALE_Iv, B_Iv, Bin_v, Bout_v * P32);
      pragma Assert (Bout_v * P32 * P32I = Bout_v * P32I1);
   end Lemma_Sub_Col;

   --  ---- addition (carry) skeleton, for Add_Raw ---------------------------

   procedure Lemma_Add_Distrib (W, A, B, C, Dd : Big.Big_Integer)
     with Ghost, Post => W * (A + B + C - Dd) = W * A + W * B + W * C - W * Dd
   is
   begin
      null;
   end Lemma_Add_Distrib;

   procedure Lemma_Add_Lift (Av, Bv : U32; Cin : U64; Lo : U32; Cout : U64)
     with Ghost,
          Pre  => Cout <= 1 and then Cin <= 1
                  and then U64 (Lo) + Cout * 16#1_0000_0000#
                           = U64 (Av) + U64 (Bv) + Cin,
          Post => To_Bi (Long_Long_Integer (Lo))
                  + To_Bi (Long_Long_Integer (Cout)) * Pw2 (32)
                  = To_Bi (Long_Long_Integer (Av))
                    + To_Bi (Long_Long_Integer (Bv))
                    + To_Bi (Long_Long_Integer (Cin))
   is
   begin
      Lemma_Pw2_32;
   end Lemma_Add_Lift;

   procedure Lemma_Add_Step
     (Av, Bv : U32; Cin : U64; S : U64; Lo : U32; Cout : U64)
     with Ghost,
          Pre  => Cin <= 1
                  and then S = U64 (Av) + U64 (Bv) + Cin
                  and then Lo = U32 (S and Mask32)
                  and then Cout = Shift_Right (S, 32),
          Post => Cout <= 1
                  and then To_Bi (Long_Long_Integer (Lo))
                           = To_Bi (Long_Long_Integer (Av))
                             + To_Bi (Long_Long_Integer (Bv))
                             + To_Bi (Long_Long_Integer (Cin))
                             - To_Bi (Long_Long_Integer (Cout)) * Pw2 (32)
   is
   begin
      pragma Assert
        (U64 (Lo) + Cout * 16#1_0000_0000# = U64 (Av) + U64 (Bv) + Cin);
      Lemma_Add_Lift (Av, Bv, Cin, Lo, Cout);
   end Lemma_Add_Step;

   procedure Lemma_Add_Col
     (Dnew, Dprev, DA_I, A_Iv, DB_I, B_Iv, Cin_v, Cout_v, RI_v,
      P32I, P32I1, P32 : Big.Big_Integer)
     with Ghost,
          Pre  => Dnew = Dprev + RI_v * P32I
                  and then Dprev = DA_I + DB_I - Cin_v * P32I
                  and then RI_v = A_Iv + B_Iv + Cin_v - Cout_v * P32
                  and then P32I1 = P32 * P32I,
          Post => Dnew = (DA_I + A_Iv * P32I) + (DB_I + B_Iv * P32I)
                         - Cout_v * P32I1
   is
   begin
      Lemma_Add_Distrib (P32I, A_Iv, B_Iv, Cin_v, Cout_v * P32);
      pragma Assert (Cout_v * P32 * P32I = Cout_v * P32I1);
   end Lemma_Add_Col;

   --  ---- shift-left-by-1 (carry) skeleton, for Shl1_DF --------------------

   procedure Lemma_Shl_Lift (Aiv, Cin, NewA, Cout : U32)
     with Ghost,
          Pre  => Cout <= 1
                  and then U64 (NewA) + U64 (Cout) * 16#1_0000_0000#
                           = 2 * U64 (Aiv) + U64 (Cin),
          Post => To_Bi (Long_Long_Integer (NewA))
                  + To_Bi (Long_Long_Integer (Cout)) * Pw2 (32)
                  = 2 * To_Bi (Long_Long_Integer (Aiv))
                    + To_Bi (Long_Long_Integer (Cin))
   is
   begin
      Lemma_Pw2_32;
   end Lemma_Shl_Lift;

   procedure Lemma_Shl_Step (Aiv, Cin, NewA, Cout : U32)
     with Ghost,
          Pre  => Cin <= 1
                  and then NewA = (Shift_Left (Aiv, 1) or Cin)
                  and then Cout = Shift_Right (Aiv, 31),
          Post => Cout <= 1
                  and then To_Bi (Long_Long_Integer (NewA))
                           + To_Bi (Long_Long_Integer (Cout)) * Pw2 (32)
                           = 2 * To_Bi (Long_Long_Integer (Aiv))
                             + To_Bi (Long_Long_Integer (Cin))
   is
   begin
      pragma Assert
        (U64 (NewA) + U64 (Cout) * 16#1_0000_0000#
         = 2 * U64 (Aiv) + U64 (Cin));
      Lemma_Shl_Lift (Aiv, Cin, NewA, Cout);
   end Lemma_Shl_Step;

   procedure Lemma_Shl_Col
     (Dnew, Dprev, DA0_I, A0_Iv, Cin_v, Cout_v, NewAv, P32I, P32I1, P32
        : Big.Big_Integer)
     with Ghost,
          Pre  => Dnew = Dprev + NewAv * P32I
                  and then Dprev = 2 * DA0_I - Cin_v * P32I
                  and then NewAv = 2 * A0_Iv + Cin_v - Cout_v * P32
                  and then P32I1 = P32 * P32I,
          Post => Dnew = 2 * (DA0_I + A0_Iv * P32I) - Cout_v * P32I1
   is
   begin
      Lemma_Distrib4
        (P32I, 2 * A0_Iv, Cout_v * P32, Big.To_Big_Integer (0), Cin_v);
      Lemma_Distrib2 (Big.To_Big_Integer (2), DA0_I, A0_Iv * P32I);
      pragma Assert (Cout_v * P32 * P32I = Cout_v * P32I1);
   end Lemma_Shl_Col;

   --  ---- modular-reduction helpers ---------------------------------------

   procedure Lemma_Mod_Small (X, D : Big.Big_Integer)
     with Ghost,
          Pre  => X >= Big.To_Big_Integer (0) and then X < D,
          Post => X mod D = X
   is
   begin
      null;
   end Lemma_Mod_Small;

   procedure Lemma_Div_Add_Mult (Y, K, D : Big.Big_Integer)
     with Ghost,
          Pre  => Y >= Big.To_Big_Integer (0)
                  and then K >= Big.To_Big_Integer (0)
                  and then D > Big.To_Big_Integer (0),
          Post => (Y + K * D) / D = Y / D + K
   is
      Q : constant Big.Big_Integer := Y / D;
      R : constant Big.Big_Integer := Y mod D;
   begin
      pragma Assert (Y = Q * D + R);
      Lemma_Distrib2 (D, Q, K);
      pragma Assert (Y + K * D = (Q + K) * D + R);
   end Lemma_Div_Add_Mult;

   procedure Lemma_Mod_Plus_Mult (X, K, D : Big.Big_Integer)
     with Ghost,
          Pre  => X >= Big.To_Big_Integer (0) and then K >= Big.To_Big_Integer (0)
                  and then D > Big.To_Big_Integer (0),
          Post => (X + K * D) mod D = X mod D
   is
   begin
      Lemma_Div_Add_Mult (X, K, D);
   end Lemma_Mod_Plus_Mult;

   --  ---- division / bit-scan toolkit (for Bit_DF, then Mod_M) -------------

   procedure Lemma_Reassoc (X, Y, Z : Big.Big_Integer)
     with Ghost, Post => X * (Y * Z) = (X * Z) * Y
   is
   begin
      null;
   end Lemma_Reassoc;

   procedure Lemma_Div2 (Y : U32)
     with Ghost,
          Post => To_Bi (Long_Long_Integer (Y / 2))
                  = To_Bi (Long_Long_Integer (Y)) / To_Bi (2)
   is
   begin
      null;
   end Lemma_Div2;

   procedure Lemma_Div_Compose_Gen (A, C, D : Big.Big_Integer)
     with Ghost,
          Pre  => A >= Big.To_Big_Integer (0)
                  and then C > Big.To_Big_Integer (0)
                  and then D > Big.To_Big_Integer (0),
          Post => (A / C) / D = A / (C * D)
   is
      M   : constant Big.Big_Integer := C * D;
      Q1  : constant Big.Big_Integer := A / C;
      Q2  : constant Big.Big_Integer := Q1 / D;
      R1  : constant Big.Big_Integer := A mod C;
      Bb  : constant Big.Big_Integer := Q1 mod D;
      Rmd : constant Big.Big_Integer := Bb * C + R1;
   begin
      pragma Assert (A = Q1 * C + R1);
      pragma Assert (Q1 = Q2 * D + Bb);
      Lemma_Distrib2 (C, Q2 * D, Bb);
      pragma Assert (C * Q2 * D = Q2 * M);
      pragma Assert (A = Q2 * M + Rmd);
      Lemma_Mul_Mono (D - To_Bi (1), Bb, C);
      Lemma_Distrib2 (C, D, -To_Bi (1));
      pragma Assert (Rmd < M);
      pragma Assert (A / M = Q2);
   end Lemma_Div_Compose_Gen;

   procedure Lemma_Div_Compose (A, C : Big.Big_Integer)
     with Ghost,
          Pre  => A >= Big.To_Big_Integer (0) and then C > Big.To_Big_Integer (0),
          Post => (A / C) / To_Bi (2) = A / (C * To_Bi (2))
   is
   begin
      Lemma_Div_Compose_Gen (A, C, To_Bi (2));
   end Lemma_Div_Compose;

   procedure Lemma_Div_Small (Y, D : Big.Big_Integer)
     with Ghost,
          Pre  => Y >= Big.To_Big_Integer (0) and then Y < D,
          Post => Y / D = Big.To_Big_Integer (0)
   is
   begin
      null;
   end Lemma_Div_Small;

   --  Radix-2^32 representation is injective: equal low-M values force equal
   --  low-M limbs (top digit = value / 2^(32(M-1)), then recurse).
   procedure Lemma_Val_Inj_Up (A, B : F; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 8 and then Val_Up (A, M) = Val_Up (B, M),
          Post => (for all I in 0 .. M - 1 => A (I) = B (I))
   is
      P : Big.Big_Integer;
   begin
      if M > 0 then
         P := Pw2 (32 * (M - 1));
         Lemma_Val_Up_Bound (A, M - 1);       --  0 <= Val_Up(.,M-1) < P
         Lemma_Val_Up_Bound (B, M - 1);
         Lemma_Val_Unfold (A, M - 1);         --  Val_Up(.,M) = Val_Up(.,M-1) + .(M-1)*P
         Lemma_Val_Unfold (B, M - 1);
         Lemma_Div_Add_Mult (Val_Up (A, M - 1),
                             To_Bi (Long_Long_Integer (A (M - 1))), P);
         Lemma_Div_Small (Val_Up (A, M - 1), P);
         Lemma_Div_Add_Mult (Val_Up (B, M - 1),
                             To_Bi (Long_Long_Integer (B (M - 1))), P);
         Lemma_Div_Small (Val_Up (B, M - 1), P);
         --  top digit: A(M-1) = Val_Up(.,M)/P = B(M-1)
         pragma Assert
           (To_Bi (Long_Long_Integer (A (M - 1)))
            = To_Bi (Long_Long_Integer (B (M - 1))));
         pragma Assert (A (M - 1) = B (M - 1));
         pragma Assert (Val_Up (A, M - 1) = Val_Up (B, M - 1));
         Lemma_Val_Inj_Up (A, B, M - 1);
      end if;
   end Lemma_Val_Inj_Up;

   procedure Lemma_Val_Inj (A, B : F)
     with Ghost, Pre => Val (A) = Val (B),
          Post => (for all I in FI => A (I) = B (I))
   is
   begin
      Lemma_Val_Inj_Up (A, B, 8);
   end Lemma_Val_Inj;

   procedure Lemma_Mod_Zero_Exact (A, D : Big.Big_Integer)
     with Ghost,
          Pre  => A >= Big.To_Big_Integer (0) and then D > Big.To_Big_Integer (0)
                  and then A mod D = Big.To_Big_Integer (0),
          Post => A = (A / D) * D
   is
   begin
      null;
   end Lemma_Mod_Zero_Exact;

   procedure Lemma_DivMod_Id (X, D : Big.Big_Integer)
     with Ghost,
          Pre  => X >= Big.To_Big_Integer (0) and then D > Big.To_Big_Integer (0),
          Post => X = (X / D) * D + X mod D
   is
   begin
      null;
   end Lemma_DivMod_Id;

   procedure Lemma_Mult_Mod_Zero (K, D : Big.Big_Integer)
     with Ghost,
          Pre  => K >= Big.To_Big_Integer (0) and then D > Big.To_Big_Integer (0),
          Post => (K * D) mod D = Big.To_Big_Integer (0)
   is
   begin
      Lemma_Div_Add_Mult (Big.To_Big_Integer (0), K, D);
      pragma Assert ((K * D) / D = K);
   end Lemma_Mult_Mod_Zero;

   procedure Lemma_Mod_Add_Zero (A, B, D : Big.Big_Integer)
     with Ghost,
          Pre  => A >= Big.To_Big_Integer (0) and then B >= Big.To_Big_Integer (0)
                  and then D > Big.To_Big_Integer (0)
                  and then A mod D = Big.To_Big_Integer (0)
                  and then B mod D = Big.To_Big_Integer (0),
          Post => (A + B) mod D = Big.To_Big_Integer (0)
   is
      Ka : constant Big.Big_Integer := A / D;
      Kb : constant Big.Big_Integer := B / D;
   begin
      pragma Assert (A = Ka * D);
      pragma Assert (B = Kb * D);
      Lemma_Distrib2 (D, Ka, Kb);
      pragma Assert (A + B = (Ka + Kb) * D);
      Lemma_Mult_Mod_Zero (Ka + Kb, D);
   end Lemma_Mod_Add_Zero;

   procedure Lemma_Mod2_Even (Z, K : Big.Big_Integer)
     with Ghost,
          Pre  => Z >= Big.To_Big_Integer (0) and then K >= Big.To_Big_Integer (0),
          Post => (Z + K * To_Bi (2)) mod To_Bi (2) = Z mod To_Bi (2)
   is
   begin
      Lemma_Div_Add_Mult (Z, K, To_Bi (2));
   end Lemma_Mod2_Even;

   procedure Lemma_Shr1_Div2 (Y : U32)
     with Ghost,
          Post => To_Bi (Long_Long_Integer (Shift_Right (Y, 1)))
                  = To_Bi (Long_Long_Integer (Y)) / To_Bi (2)
   is
   begin
      pragma Assert (Shift_Right (Y, 1) = Y / 2);
      Lemma_Div2 (Y);
   end Lemma_Shr1_Div2;

   procedure Lemma_Shr_Div (X : U32; B : Natural)
     with Ghost, Subprogram_Variant => (Decreases => B),
          Pre  => B <= 31,
          Post => To_Bi (Long_Long_Integer (Shift_Right (X, B)))
                  = To_Bi (Long_Long_Integer (X)) / Pw2 (B)
   is
   begin
      if B = 0 then
         pragma Assert (Shift_Right (X, 0) = X);
         pragma Assert (Pw2 (0) = To_Bi (1));
      else
         pragma Assert
           (Shift_Right (X, B) = Shift_Right (Shift_Right (X, B - 1), 1));
         Lemma_Shr_Div (X, B - 1);
         Lemma_Shr1_Div2 (Shift_Right (X, B - 1));
         Lemma_Div_Compose (To_Bi (Long_Long_Integer (X)), Pw2 (B - 1));
         pragma Assert (Pw2 (B) = Pw2 (B - 1) * To_Bi (2));
      end if;
   end Lemma_Shr_Div;

   procedure Lemma_Mod2 (Y : U32)
     with Ghost,
          Post => To_Bi (Long_Long_Integer (Y and 1))
                  = To_Bi (Long_Long_Integer (Y)) mod To_Bi (2)
   is
   begin
      pragma Assert ((Y and 1) = Y mod 2);
   end Lemma_Mod2;

   --  Limbs J..M-1 contribute a non-negative multiple of 2^(32J).
   procedure Lemma_DVal_High_Mult (T : DF; J, M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => J <= M and then M <= 16,
          Post => DVal_Up (T, M) >= DVal_Up (T, J)
                  and then (DVal_Up (T, M) - DVal_Up (T, J)) mod Pw2 (32 * J)
                           = Big.To_Big_Integer (0)
   is
      Tm : Big.Big_Integer;
   begin
      if M > J then
         Lemma_DVal_High_Mult (T, J, M - 1);
         Tm := To_Bi (Long_Long_Integer (T (M - 1))) * Pw2 (32 * (M - 1));
         Lemma_Pw2_Split (32 * J, 32 * (M - 1) - 32 * J);
         pragma Assert (32 * J + (32 * (M - 1) - 32 * J) = 32 * (M - 1));
         pragma Assert
           (Tm = (To_Bi (Long_Long_Integer (T (M - 1)))
                  * Pw2 (32 * (M - 1) - 32 * J)) * Pw2 (32 * J));
         Lemma_Mult_Mod_Zero
           (To_Bi (Long_Long_Integer (T (M - 1)))
            * Pw2 (32 * (M - 1) - 32 * J), Pw2 (32 * J));
         pragma Assert
           (DVal_Up (T, M) - DVal_Up (T, J)
            = (DVal_Up (T, M - 1) - DVal_Up (T, J)) + Tm);
         Lemma_Mod_Add_Zero
           (DVal_Up (T, M - 1) - DVal_Up (T, J), Tm, Pw2 (32 * J));
      end if;
   end Lemma_DVal_High_Mult;

   --  (TL + Mm*2^32) and TL have the same bit B (< 32): isolated for context.
   procedure Lemma_Bit_Final
     (TL, Mm, P32, PB, P32mB, P31mB : Big.Big_Integer)
     with Ghost,
          Pre  => TL >= Big.To_Big_Integer (0)
                  and then Mm >= Big.To_Big_Integer (0)
                  and then PB > Big.To_Big_Integer (0)
                  and then P31mB >= Big.To_Big_Integer (0)
                  and then P32 = PB * P32mB
                  and then P32mB = To_Bi (2) * P31mB,
          Post => ((TL + Mm * P32) / PB) mod To_Bi (2)
                  = (TL / PB) mod To_Bi (2)
   is
      W : constant Big.Big_Integer := TL + Mm * P32;
   begin
      Lemma_Reassoc (Mm, PB, P32mB);
      pragma Assert (W = TL + (Mm * P32mB) * PB);
      Lemma_Div_Add_Mult (TL, Mm * P32mB, PB);
      pragma Assert (W / PB = TL / PB + Mm * P32mB);
      Lemma_Reassoc (Mm, To_Bi (2), P31mB);
      pragma Assert (Mm * P32mB = (Mm * P31mB) * To_Bi (2));
      Lemma_Mod2_Even (TL / PB, Mm * P31mB);
   end Lemma_Bit_Final;

   --  ---- conversions ------------------------------------------------------

   --  Load up to 32 big-endian octets into a field element.
   function Load32 (B : Byte_Array) return F
     with Pre => B'Length <= 32
   is
      X   : F := (others => 0);
      Pos : Natural;
      L   : FI;
      Sh  : Natural;
   begin
      for I in B'Range loop
         Pos := B'Last - I;                            --  0 = least significant
         pragma Assert (Pos <= 31);
         L  := Pos / 4;
         Sh := (Pos mod 4) * 8;
         X (L) := X (L) or Shift_Left (U32 (B (I)), Sh);
      end loop;
      return X;
   end Load32;

   --  Widen a field element to double width (high limbs zero): same value.
   function To_DF (A : F) return DF
     with Post => DVal (To_DF'Result) = Val (A)
                  and then (for all K in 0 .. 7 => To_DF'Result (K) = A (K))
   is
      R : DF := (others => 0);
   begin
      for I in FI loop
         R (I) := A (I);
         pragma Loop_Invariant (for all K in 0 .. I => R (K) = A (K));
         pragma Loop_Invariant (for all K in I + 1 .. 15 => R (K) = 0);
      end loop;
      Lemma_DVal_High_Zero (R, 8, 16);     --  high limbs 8..15 are 0
      Lemma_DF_F_Eq (R, A, 8);             --  low 8 limbs match A
      return R;
   end To_DF;

   --  Low 8 limbs of a double-width value (its value mod 2^256).
   function Low8 (X : DF) return F
     with Post => Val (Low8'Result) = DVal_Up (X, 8)
   is
      R : F := (others => 0);
   begin
      for I in FI loop
         R (I) := X (I);
         pragma Loop_Invariant (for all K in 0 .. I => R (K) = X (K));
      end loop;
      Lemma_DF_F_Eq (X, R, 8);             --  Val_Up(R,8) = DVal_Up(X,8)
      return R;
   end Low8;

   --  ---- plain (non-modular) helpers --------------------------------------

   function Eq (A, B : F) return Boolean
     with Post => Eq'Result = (for all I in FI => A (I) = B (I))
   is
   begin
      for I in FI loop
         if A (I) /= B (I) then
            return False;
         end if;
         pragma Loop_Invariant (for all K in 0 .. I => A (K) = B (K));
      end loop;
      return True;
   end Eq;

   function Is_Zero (A : F) return Boolean is (Eq (A, Zero_F));

   --  A >= B (single width).
   function Geq_F (A, B : F) return Boolean
     with Post => Geq_F'Result = (Val (A) >= Val (B))
   is
   begin
      for I in reverse FI loop
         if A (I) /= B (I) then
            Lemma_Val_High_Eq (A, B, I + 1, 8);
            Lemma_Val_Up_Bound (A, I);
            Lemma_Val_Up_Bound (B, I);
            pragma Assert
              (Val_Up (A, I + 1)
               = Val_Up (A, I)
                 + To_Bi (Long_Long_Integer (A (I))) * Pw2 (32 * I));
            pragma Assert
              (Val_Up (B, I + 1)
               = Val_Up (B, I)
                 + To_Bi (Long_Long_Integer (B (I))) * Pw2 (32 * I));
            if A (I) > B (I) then
               Lemma_Mul_Mono
                 (To_Bi (Long_Long_Integer (A (I))),
                  To_Bi (Long_Long_Integer (B (I))) + 1, Pw2 (32 * I));
               Lemma_Distrib2
                 (Pw2 (32 * I), To_Bi (Long_Long_Integer (B (I))),
                  Big.To_Big_Integer (1));
               pragma Assert (Val (A) > Val (B));
            else
               Lemma_Mul_Mono
                 (To_Bi (Long_Long_Integer (B (I))),
                  To_Bi (Long_Long_Integer (A (I))) + 1, Pw2 (32 * I));
               Lemma_Distrib2
                 (Pw2 (32 * I), To_Bi (Long_Long_Integer (A (I))),
                  Big.To_Big_Integer (1));
               pragma Assert (Val (A) < Val (B));
            end if;
            return A (I) > B (I);
         end if;
         pragma Loop_Invariant (for all K in I .. 7 => A (K) = B (K));
      end loop;
      Lemma_Val_High_Eq (A, B, 0, 8);
      return True;
   end Geq_F;

   --  A - B mod 2**256:  A-B when A >= B, else A-B+2^256 (the borrow wraps).
   function Sub_F (A, B : F) return F
     with Post => (if Val (A) >= Val (B)
                   then Val (Sub_F'Result) = Val (A) - Val (B)
                   else Val (Sub_F'Result) = Val (A) - Val (B) + Pw2 (32 * 8))
   is
      Borrow : U64 := 0;
      D      : U64;
      R      : F := (others => 0);
      Bin    : U64;
      Av, Bv : U32;
      Rpre   : F with Ghost;
      Dprev  : Big.Big_Integer with Ghost;
   begin
      for I in FI loop
         Dprev := Val_Up (R, I);
         Av    := A (I);
         Bv    := B (I);
         Bin   := Borrow;
         pragma Assert
           (Dprev = Val_Up (A, I) - Val_Up (B, I)
                    + To_Bi (Long_Long_Integer (Bin)) * Pw2 (32 * I));
         D      := (U64 (Av) - U64 (Bv) - Bin) and 16#FFFF_FFFF_FFFF_FFFF#;
         Borrow := Shift_Right (D, 63) and 1;
         Rpre   := R;
         R (I)  := U32 (D and Mask32);
         Lemma_Sub_Step (Av, Bv, Bin, D, R (I), Borrow);
         Lemma_Val_Set (Rpre, R, I, I + 1);
         Lemma_Pw2_Split (32, 32 * I);
         pragma Assert (32 + 32 * I = 32 * (I + 1));
         pragma Assert (Val_Up (Rpre, I) = Dprev);
         Lemma_Val_Unfold (Rpre, I);
         pragma Assert
           (Val_Up (R, I + 1)
            = Dprev + To_Bi (Long_Long_Integer (R (I))) * Pw2 (32 * I));
         pragma Assert
           (To_Bi (Long_Long_Integer (R (I)))
            = To_Bi (Long_Long_Integer (A (I)))
              - To_Bi (Long_Long_Integer (B (I)))
              - To_Bi (Long_Long_Integer (Bin))
              + To_Bi (Long_Long_Integer (Borrow)) * Pw2 (32));
         pragma Assert (Pw2 (32 * (I + 1)) = Pw2 (32) * Pw2 (32 * I));
         Lemma_Sub_Col
           (Val_Up (R, I + 1), Dprev, Val_Up (A, I),
            To_Bi (Long_Long_Integer (A (I))),
            Val_Up (B, I), To_Bi (Long_Long_Integer (B (I))),
            To_Bi (Long_Long_Integer (Bin)), To_Bi (Long_Long_Integer (Borrow)),
            To_Bi (Long_Long_Integer (R (I))),
            Pw2 (32 * I), Pw2 (32 * (I + 1)), Pw2 (32));
         --  unfold Val_Up one step so Sub_Col's Post matches the invariant.
         Lemma_Val_Unfold (A, I);
         Lemma_Val_Unfold (B, I);
         pragma Loop_Invariant (Borrow <= 1);
         pragma Loop_Invariant
           (Val_Up (R, I + 1)
            = Val_Up (A, I + 1) - Val_Up (B, I + 1)
              + To_Bi (Long_Long_Integer (Borrow)) * Pw2 (32 * (I + 1)));
      end loop;
      --  Val(R) = Val(A)-Val(B)+Borrow*2^256, 0<=Val(R)<2^256, Borrow in {0,1}:
      --  the sign of Val(A)-Val(B) pins Borrow (and the wrap).
      Lemma_Val_Up_Bound (R, 8);
      Lemma_Val_Up_Bound (A, 8);
      Lemma_Val_Up_Bound (B, 8);
      return R;
   end Sub_F;

   --  A + B (full sum): the low 256 bits in R, the carry-out (0/1) in Carry.
   procedure Add_Raw (A, B : F; R : out F; Carry : out U32)
     with Post => Carry <= 1
                  and then Val (R) + To_Bi (Long_Long_Integer (Carry)) * Pw2 (32 * 8)
                           = Val (A) + Val (B)
   is
      S     : U64;
      C     : U64 := 0;
      Av, Bv : U32;
      Cin   : U64;
      Rpre  : F with Ghost;
      Dprev : Big.Big_Integer with Ghost;
   begin
      R := (others => 0);
      for I in FI loop
         Dprev := Val_Up (R, I);
         Av    := A (I);
         Bv    := B (I);
         Cin   := C;
         pragma Assert
           (Dprev = Val_Up (A, I) + Val_Up (B, I)
                    - To_Bi (Long_Long_Integer (Cin)) * Pw2 (32 * I));
         S     := U64 (Av) + U64 (Bv) + Cin;
         Rpre  := R;
         R (I) := U32 (S and Mask32);
         C     := Shift_Right (S, 32);
         Lemma_Add_Step (Av, Bv, Cin, S, R (I), C);
         Lemma_Val_Set (Rpre, R, I, I + 1);
         Lemma_Pw2_Split (32, 32 * I);
         pragma Assert (32 + 32 * I = 32 * (I + 1));
         pragma Assert (Val_Up (Rpre, I) = Dprev);
         Lemma_Val_Unfold (Rpre, I);
         pragma Assert
           (Val_Up (R, I + 1)
            = Dprev + To_Bi (Long_Long_Integer (R (I))) * Pw2 (32 * I));
         pragma Assert
           (To_Bi (Long_Long_Integer (R (I)))
            = To_Bi (Long_Long_Integer (A (I)))
              + To_Bi (Long_Long_Integer (B (I)))
              + To_Bi (Long_Long_Integer (Cin))
              - To_Bi (Long_Long_Integer (C)) * Pw2 (32));
         pragma Assert (Pw2 (32 * (I + 1)) = Pw2 (32) * Pw2 (32 * I));
         Lemma_Add_Col
           (Val_Up (R, I + 1), Dprev, Val_Up (A, I),
            To_Bi (Long_Long_Integer (A (I))),
            Val_Up (B, I), To_Bi (Long_Long_Integer (B (I))),
            To_Bi (Long_Long_Integer (Cin)), To_Bi (Long_Long_Integer (C)),
            To_Bi (Long_Long_Integer (R (I))),
            Pw2 (32 * I), Pw2 (32 * (I + 1)), Pw2 (32));
         Lemma_Val_Unfold (A, I);
         Lemma_Val_Unfold (B, I);
         pragma Loop_Invariant (C <= 1);
         pragma Loop_Invariant
           (Val_Up (R, I + 1)
            = Val_Up (A, I + 1) + Val_Up (B, I + 1)
              - To_Bi (Long_Long_Integer (C)) * Pw2 (32 * (I + 1)));
      end loop;
      Carry := U32 (C and 1);
      pragma Assert (To_Bi (Long_Long_Integer (Carry)) = To_Bi (Long_Long_Integer (C)));
   end Add_Raw;

   --  ---- double-width reduction -------------------------------------------

   function Geq_DF (A, B : DF) return Boolean
     with Post => Geq_DF'Result = (DVal (A) >= DVal (B))
   is
   begin
      for I in reverse DI loop
         if A (I) /= B (I) then
            Lemma_DVal_High_Eq (A, B, I + 1, 16);
            Lemma_DVal_Up_Bound (A, I);
            Lemma_DVal_Up_Bound (B, I);
            pragma Assert
              (DVal_Up (A, I + 1)
               = DVal_Up (A, I)
                 + To_Bi (Long_Long_Integer (A (I))) * Pw2 (32 * I));
            pragma Assert
              (DVal_Up (B, I + 1)
               = DVal_Up (B, I)
                 + To_Bi (Long_Long_Integer (B (I))) * Pw2 (32 * I));
            if A (I) > B (I) then
               Lemma_Mul_Mono
                 (To_Bi (Long_Long_Integer (A (I))),
                  To_Bi (Long_Long_Integer (B (I))) + 1, Pw2 (32 * I));
               Lemma_Distrib2
                 (Pw2 (32 * I), To_Bi (Long_Long_Integer (B (I))),
                  Big.To_Big_Integer (1));
               pragma Assert (DVal (A) > DVal (B));
            else
               Lemma_Mul_Mono
                 (To_Bi (Long_Long_Integer (B (I))),
                  To_Bi (Long_Long_Integer (A (I))) + 1, Pw2 (32 * I));
               Lemma_Distrib2
                 (Pw2 (32 * I), To_Bi (Long_Long_Integer (A (I))),
                  Big.To_Big_Integer (1));
               pragma Assert (DVal (A) < DVal (B));
            end if;
            return A (I) > B (I);
         end if;
         pragma Loop_Invariant (for all K in I .. 15 => A (K) = B (K));
      end loop;
      Lemma_DVal_High_Eq (A, B, 0, 16);
      return True;
   end Geq_DF;

   --  A := A - B (borrow subtraction), given A >= B.
   procedure Sub_DF (A : in out DF; B : DF)
     with Pre  => DVal (A) >= DVal (B),
          Post => DVal (A) = DVal (A)'Old - DVal (B)
   is
      A0     : constant DF := A with Ghost;
      Borrow : U64 := 0;
      D      : U64;
      Bout   : U64;
      Bin    : U64;
      Av, Bv : U32;
      Apre   : DF with Ghost;
      Dprev  : Big.Big_Integer with Ghost;
   begin
      for I in DI loop
         pragma Assert (A (I) = A0 (I));
         Dprev := DVal_Up (A, I);
         Av    := A (I);
         Bv    := B (I);
         Bin   := Borrow;
         pragma Assert
           (Dprev = DVal_Up (A0, I) - DVal_Up (B, I)
                    + To_Bi (Long_Long_Integer (Bin)) * Pw2 (32 * I));
         D     := (U64 (Av) - U64 (Bv) - Bin) and 16#FFFF_FFFF_FFFF_FFFF#;
         Bout  := Shift_Right (D, 63) and 1;
         Apre  := A;
         A (I) := U32 (D and Mask32);
         Lemma_Sub_Step (Av, Bv, Bin, D, A (I), Bout);
         Lemma_DVal_Set (Apre, A, I, I + 1);
         Lemma_Pw2_Split (32, 32 * I);
         pragma Assert (32 + 32 * I = 32 * (I + 1));
         pragma Assert
           (To_Bi (Long_Long_Integer (Apre (I)))
            = To_Bi (Long_Long_Integer (Av)));
         pragma Assert
           (To_Bi (Long_Long_Integer (Av))
            = To_Bi (Long_Long_Integer (A0 (I))));
         pragma Assert (DVal_Up (Apre, I) = Dprev);
         pragma Assert
           (DVal_Up (A, I + 1)
            = Dprev + To_Bi (Long_Long_Integer (A (I))) * Pw2 (32 * I));
         pragma Assert
           (To_Bi (Long_Long_Integer (A (I)))
            = To_Bi (Long_Long_Integer (A0 (I)))
              - To_Bi (Long_Long_Integer (B (I)))
              - To_Bi (Long_Long_Integer (Bin))
              + To_Bi (Long_Long_Integer (Bout)) * Pw2 (32));
         pragma Assert (Pw2 (32 * (I + 1)) = Pw2 (32) * Pw2 (32 * I));
         Lemma_Sub_Col
           (DVal_Up (A, I + 1), Dprev, DVal_Up (A0, I),
            To_Bi (Long_Long_Integer (A0 (I))),
            DVal_Up (B, I), To_Bi (Long_Long_Integer (B (I))),
            To_Bi (Long_Long_Integer (Bin)), To_Bi (Long_Long_Integer (Bout)),
            To_Bi (Long_Long_Integer (A (I))),
            Pw2 (32 * I), Pw2 (32 * (I + 1)), Pw2 (32));
         Borrow := Bout;
         pragma Loop_Invariant (Borrow <= 1);
         pragma Loop_Invariant
           (for all K in I + 1 .. 15 => A (K) = A0 (K));
         pragma Loop_Invariant
           (DVal_Up (A, I + 1)
            = DVal_Up (A0, I + 1) - DVal_Up (B, I + 1)
              + To_Bi (Long_Long_Integer (Borrow)) * Pw2 (32 * (I + 1)));
      end loop;
      Lemma_DVal_Up_Bound (A, 16);
      pragma Assert (Borrow = 0);
      pragma Assert (DVal (A) = DVal (A0) - DVal (B));
   end Sub_DF;

   --  A := 2*A mod 2^512 (the high carry-out is discarded = the quotient bit).
   procedure Shl1_DF (A : in out DF)
     with Post => DVal (A) = (2 * DVal (A)'Old) mod Pw2 (16 * 32)
   is
      A0    : constant DF := A with Ghost;
      Carry : U32 := 0;
      Cin   : U32;
      Cout  : U32;
      Aiv   : U32;
      Apre  : DF with Ghost;
      Dprev : Big.Big_Integer with Ghost;
   begin
      for I in DI loop
         pragma Assert (A (I) = A0 (I));
         Dprev := DVal_Up (A, I);
         Aiv   := A (I);
         Cin   := Carry;
         pragma Assert
           (Dprev = 2 * DVal_Up (A0, I)
                    - To_Bi (Long_Long_Integer (Cin)) * Pw2 (32 * I));
         Cout  := Shift_Right (Aiv, 31);
         Apre  := A;
         A (I) := Shift_Left (Aiv, 1) or Cin;
         Lemma_Shl_Step (Aiv, Cin, A (I), Cout);
         Lemma_DVal_Set (Apre, A, I, I + 1);
         Lemma_Pw2_Split (32, 32 * I);
         pragma Assert (32 + 32 * I = 32 * (I + 1));
         pragma Assert
           (To_Bi (Long_Long_Integer (Apre (I)))
            = To_Bi (Long_Long_Integer (Aiv)));
         pragma Assert
           (To_Bi (Long_Long_Integer (Aiv))
            = To_Bi (Long_Long_Integer (A0 (I))));
         pragma Assert (DVal_Up (Apre, I) = Dprev);
         pragma Assert
           (DVal_Up (A, I + 1)
            = Dprev + To_Bi (Long_Long_Integer (A (I))) * Pw2 (32 * I));
         pragma Assert
           (To_Bi (Long_Long_Integer (A (I)))
            = 2 * To_Bi (Long_Long_Integer (A0 (I)))
              + To_Bi (Long_Long_Integer (Cin))
              - To_Bi (Long_Long_Integer (Cout)) * Pw2 (32));
         pragma Assert (Pw2 (32 * (I + 1)) = Pw2 (32) * Pw2 (32 * I));
         Lemma_Shl_Col
           (DVal_Up (A, I + 1), Dprev, DVal_Up (A0, I),
            To_Bi (Long_Long_Integer (A0 (I))), To_Bi (Long_Long_Integer (Cin)),
            To_Bi (Long_Long_Integer (Cout)), To_Bi (Long_Long_Integer (A (I))),
            Pw2 (32 * I), Pw2 (32 * (I + 1)), Pw2 (32));
         Carry := Cout;
         pragma Loop_Invariant (Carry <= 1);
         pragma Loop_Invariant
           (for all K in I + 1 .. 15 => A (K) = A0 (K));
         pragma Loop_Invariant
           (DVal_Up (A, I + 1)
            = 2 * DVal_Up (A0, I + 1)
              - To_Bi (Long_Long_Integer (Carry)) * Pw2 (32 * (I + 1)));
      end loop;
      Lemma_DVal_Up_Bound (A, 16);
      pragma Assert
        (2 * DVal (A0)
         = DVal (A) + To_Bi (Long_Long_Integer (Carry)) * Pw2 (16 * 32));
      Lemma_Mod_Plus_Mult
        (DVal (A), To_Bi (Long_Long_Integer (Carry)), Pw2 (16 * 32));
      Lemma_Mod_Small (DVal (A), Pw2 (16 * 32));
      pragma Assert (DVal (A) = (2 * DVal (A0)) mod Pw2 (16 * 32));
   end Shl1_DF;

   function Bit_DF (T : DF; I : Natural) return U32
     with Post => Bit_DF'Result <= 1
                  and then Bit_DF'Result =
                    (if I / 32 <= 15
                     then (Shift_Right (T (I / 32), I mod 32) and 1) else 0)
   is
      L : constant Natural := I / 32;
      B : constant Natural := I mod 32;
   begin
      if L <= 15 then
         return Shift_Right (T (L), B) and 1;
      else
         return 0;
      end if;
   end Bit_DF;

   --  The scanned bit equals the corresponding bit of its limb on the value
   --  model: Bit_DF(T,I) = (T(L) / 2^B) mod 2 (L = I/32, B = I mod 32).
   procedure Lemma_Bit_Limb (T : DF; I : Natural)
     with Ghost, Pre => I <= 511,
          Post => To_Bi (Long_Long_Integer (Bit_DF (T, I)))
                  = (To_Bi (Long_Long_Integer (T (I / 32))) / Pw2 (I mod 32))
                    mod To_Bi (2)
   is
      L : constant Natural := I / 32;
      B : constant Natural := I mod 32;
   begin
      pragma Assert (Bit_DF (T, I) = (Shift_Right (T (L), B) and 1));
      Lemma_Mod2 (Shift_Right (T (L), B));
      Lemma_Shr_Div (T (L), B);
   end Lemma_Bit_Limb;

   --  The scanned bit is bit I of the value model: lower limbs floor away under
   --  /2^I; higher limbs are an even multiple at bit I < 32(L+1).
   procedure Lemma_Bit_Value (T : DF; I : Natural)
     with Ghost, Pre => I <= 511,
          Post => To_Bi (Long_Long_Integer (Bit_DF (T, I)))
                  = (DVal (T) / Pw2 (I)) mod To_Bi (2)
   is
      L    : constant Natural := I / 32;
      B    : constant Natural := I mod 32;
      TL   : constant Big.Big_Integer := To_Bi (Long_Long_Integer (T (L)));
      P32L : constant Big.Big_Integer := Pw2 (32 * L);
      PB   : constant Big.Big_Integer := Pw2 (B);
      HP   : constant Big.Big_Integer := DVal (T) - DVal_Up (T, L + 1);
      Mm   : constant Big.Big_Integer := HP / Pw2 (32 * (L + 1));
      W    : constant Big.Big_Integer := DVal (T) / P32L;
   begin
      pragma Assert (32 * L + B = I);
      Lemma_Bit_Limb (T, I);
      Lemma_DVal_High_Mult (T, L + 1, 16);
      Lemma_DVal_Up_Bound (T, L);
      Lemma_Pw2_Split (32 * L, 32);
      pragma Assert (32 * L + 32 = 32 * (L + 1));
      Lemma_Pw2_Split (32 * L, B);
      Lemma_Pw2_Split (B, 32 - B);
      pragma Assert (B + (32 - B) = 32);
      pragma Assert (TL >= Big.To_Big_Integer (0));
      pragma Assert (HP >= Big.To_Big_Integer (0));
      pragma Assert (Mm >= Big.To_Big_Integer (0));
      pragma Assert (Mm * Pw2 (32 - B) >= Big.To_Big_Integer (0));
      pragma Assert (Mm * Pw2 (31 - B) >= Big.To_Big_Integer (0));
      Lemma_DVal_Up_Bound (T, 16);
      pragma Assert (DVal (T) = DVal_Up (T, 16));
      pragma Assert (DVal (T) >= Big.To_Big_Integer (0));
      pragma Assert (PB > Big.To_Big_Integer (0));
      pragma Assert (P32L > Big.To_Big_Integer (0));
      pragma Assert (Pw2 (32 * (L + 1)) > Big.To_Big_Integer (0));
      pragma Assert (HP mod Pw2 (32 * (L + 1)) = Big.To_Big_Integer (0));
      Lemma_Mod_Zero_Exact (HP, Pw2 (32 * (L + 1)));
      pragma Assert (HP = Mm * Pw2 (32 * (L + 1)));
      pragma Assert (HP = Mm * (P32L * Pw2 (32)));
      Lemma_Reassoc (Mm, P32L, Pw2 (32));
      pragma Assert (HP = (Mm * Pw2 (32)) * P32L);
      pragma Assert (DVal_Up (T, L + 1) = DVal_Up (T, L) + TL * P32L);
      Lemma_Distrib2 (P32L, TL, Mm * Pw2 (32));
      pragma Assert
        (DVal (T) = DVal_Up (T, L) + (TL + Mm * Pw2 (32)) * P32L);
      pragma Assert (Mm * Pw2 (32) >= Big.To_Big_Integer (0));
      Lemma_Div_Add_Mult (DVal_Up (T, L), TL + Mm * Pw2 (32), P32L);
      Lemma_Div_Small (DVal_Up (T, L), P32L);
      pragma Assert (W = TL + Mm * Pw2 (32));
      Lemma_Div_Compose_Gen (DVal (T), P32L, PB);
      pragma Assert (DVal (T) / Pw2 (I) = W / PB);
      Lemma_Pw2_Split (1, 31 - B);
      pragma Assert (1 + (31 - B) = 32 - B);
      pragma Assert (Pw2 (32) = PB * Pw2 (32 - B));
      pragma Assert (Pw2 (32 - B) = To_Bi (2) * Pw2 (31 - B));
      Lemma_Bit_Final (TL, Mm, Pw2 (32), PB, Pw2 (32 - B), Pw2 (31 - B));
   end Lemma_Bit_Value;

   --  ---- Mod_M long-division support ---------------------------------------

   --  Pw2 is monotone.
   procedure Lemma_Pw2_Mono (A, B : Natural)
     with Ghost,
          Pre  => A <= B and then B <= 2 ** 20,
          Post => Pw2 (A) <= Pw2 (B)
   is
   begin
      Lemma_Pw2_Split (A, B - A);   --  Pw2(B) = Pw2(A)*Pw2(B-A), Pw2(B-A) >= 1
   end Lemma_Pw2_Mono;

   --  One bit peeled off a shift: X/2^I = 2*(X/2^(I+1)) + (X/2^I) mod 2.
   procedure Lemma_Div_Bit (X : Big.Big_Integer; I : Natural)
     with Ghost,
          Pre  => X >= Big.To_Big_Integer (0) and then I <= 511,
          Post => X / Pw2 (I)
                  = To_Bi (2) * (X / Pw2 (I + 1)) + (X / Pw2 (I)) mod To_Bi (2)
   is
   begin
      Lemma_Pw2_Split (I, 1);
      pragma Assert (Pw2 (I + 1) = Pw2 (I) * To_Bi (2));
      Lemma_Div_Compose_Gen (X, Pw2 (I), To_Bi (2));
      pragma Assert (X / Pw2 (I + 1) = (X / Pw2 (I)) / To_Bi (2));
   end Lemma_Div_Bit;

   --  A single conditional subtraction reduces S in [0, 2N) modulo N.
   procedure Lemma_Mod_Once (S, N : Big.Big_Integer)
     with Ghost,
          Pre  => S >= Big.To_Big_Integer (0) and then N > Big.To_Big_Integer (0)
                  and then S < N + N,
          Post => (if S >= N then S - N else S) = S mod N
   is
   begin
      if S >= N then
         Lemma_Mod_Small (S - N, N);                  --  0 <= S-N < N
         Lemma_Mod_Plus_Mult (S - N, To_Bi (1), N);
         pragma Assert ((S - N) + N = S);
      else
         Lemma_Mod_Small (S, N);
      end if;
   end Lemma_Mod_Once;

   --  A value in [-N, 0) reduces modulo N by adding N once (Euclidean instance:
   --  floor(S/N) = -1, so S mod N = S - N*(-1) = S + N).
   procedure Lemma_Mod_Neg_Once (S, N : Big.Big_Integer)
     with Ghost,
          Pre  => N > Big.To_Big_Integer (0)
                  and then S >= -N and then S < Big.To_Big_Integer (0),
          Post => S mod N = S + N
   is
   begin
      null;
   end Lemma_Mod_Neg_Once;

   --  An even value has a clear low bit in limb 0.
   procedure Lemma_Even_Limb0 (R : DF)
     with Ghost,
          Pre  => DVal (R) mod To_Bi (2) = To_Bi (0),
          Post => (R (0) and 1) = 0
   is
   begin
      Lemma_Bit_Value (R, 0);                         --  To_Bi(Bit) = DVal/1 mod 2
      pragma Assert (Pw2 (0) = To_Bi (1));
      pragma Assert (DVal (R) / Pw2 (0) = DVal (R));
      pragma Assert (Bit_DF (R, 0) = (R (0) and 1));  --  Bit_DF Post at I=0
      pragma Assert (To_Bi (Long_Long_Integer (Bit_DF (R, 0))) = To_Bi (0));
   end Lemma_Even_Limb0;

   --  OR-ing bit B (<= 1) into a clear low bit adds B to the value.
   procedure Lemma_Or_Bit0 (R0, R1 : DF; B : U32)
     with Ghost,
          Pre  => B <= 1 and then (R0 (0) and 1) = 0
                  and then R1 (0) = (R0 (0) or B)
                  and then (for all K in 1 .. 15 => R1 (K) = R0 (K)),
          Post => DVal (R1) = DVal (R0) + To_Bi (Long_Long_Integer (B))
   is
   begin
      pragma Assert (R0 (0) <= 16#FFFF_FFFE#);         --  even (bit 0 clear)
      pragma Assert ((R0 (0) or B) = R0 (0) + B);     --  bit 0 clear, B <= 1
      pragma Assert (R1 (0) = R0 (0) + B);
      pragma Assert
        (Long_Long_Integer (R1 (0))
         = Long_Long_Integer (R0 (0)) + Long_Long_Integer (B));   --  no overflow
      Lemma_DVal_Set (R0, R1, 0, 16);
      pragma Assert (Pw2 (32 * 0) = To_Bi (1));
      pragma Assert
        (To_Bi (Long_Long_Integer (R1 (0)))
         - To_Bi (Long_Long_Integer (R0 (0)))
         = To_Bi (Long_Long_Integer (B)));
   end Lemma_Or_Bit0;

   --  A value below 2^256 is captured by its low 8 limbs.
   procedure Lemma_DVal_Fits (R : DF)
     with Ghost,
          Pre  => DVal (R) < Pw2 (32 * 8),
          Post => DVal_Up (R, 8) = DVal (R)
   is
      HP : constant Big.Big_Integer := DVal (R) - DVal_Up (R, 8);
   begin
      Lemma_DVal_High_Mult (R, 8, 16);     --  high part is a multiple of 2^256
      Lemma_DVal_Up_Bound (R, 8);
      pragma Assert (DVal (R) = DVal_Up (R, 16));
      pragma Assert (HP >= Big.To_Big_Integer (0));
      pragma Assert (HP < Pw2 (32 * 8));
      pragma Assert (HP mod Pw2 (32 * 8) = Big.To_Big_Integer (0));
      Lemma_Mod_Small (HP, Pw2 (32 * 8));
   end Lemma_DVal_Fits;

   --  The condition under which Mod_M is correct: a positive modulus below
   --  2^256 (always true of To_DF (M) when M /= 0).
   function Mod_OK (N : DF) return Boolean
     is (DVal (N) > To_Bi (0) and then DVal (N) < Pw2 (32 * 8)) with Ghost;

   --  Base case (R = 0): R = floor(DVal(T)/2^512) mod N = 0.  The conditional
   --  reasoning lives in a ghost procedure (SPARK forbids a ghost `if` in a
   --  non-ghost body).
   procedure Prove_Base (T, N, R : DF)
     with Ghost,
          Pre  => (for all K in 0 .. 15 => R (K) = 0),
          Post => (if Mod_OK (N)
                   then DVal (R) = (DVal (T) / Pw2 (512)) mod DVal (N)
                        and then DVal (R) < DVal (N))
   is
   begin
      if Mod_OK (N) then
         Lemma_DVal_Up_Bound (T, 16);              --  DVal(T) < 2^512
         Lemma_DVal_Zero (R, 16);                  --  DVal(R) = 0
         Lemma_Div_Small (DVal (T), Pw2 (512));    --  DVal(T)/2^512 = 0
         Lemma_Mod_Small (To_Bi (0), DVal (N));    --  0 mod N = 0
      end if;
   end Prove_Base;

   --  Inductive step: from R = floor(DVal(T)/2^(I+1)) mod N, after one shift-
   --  and-subtract, R = floor(DVal(T)/2^I) mod N.  Rin/Rsh/Rar are R before Shl1
   --  / after Shl1 / after the OR; the Geq/Sub outcome is supplied unconditionally.
   procedure Prove_Step
     (T, N, Rin, Rsh, Rar, R : DF; BitI : U32; I : Natural)
     with Ghost,
          Pre  => I <= 511
                  and then BitI = Bit_DF (T, I)
                  and then DVal (Rsh) = (2 * DVal (Rin)) mod Pw2 (512)
                  and then Rar (0) = (Rsh (0) or BitI)
                  and then (for all K in 1 .. 15 => Rar (K) = Rsh (K))
                  and then DVal (R)
                           = (if DVal (Rar) >= DVal (N) then DVal (Rar) - DVal (N)
                              else DVal (Rar))
                  and then
                    (if Mod_OK (N)
                     then DVal (Rin) = (DVal (T) / Pw2 (I + 1)) mod DVal (N)
                          and then DVal (Rin) < DVal (N)),
          Post => (if Mod_OK (N)
                   then DVal (R) = (DVal (T) / Pw2 (I)) mod DVal (N)
                        and then DVal (R) < DVal (N))
   is
      Qx : Big.Big_Integer;
   begin
      if Mod_OK (N) then
         Lemma_DVal_Up_Bound (T, 16);
         pragma Assert (DVal (Rin) = (DVal (T) / Pw2 (I + 1)) mod DVal (N));
         pragma Assert (DVal (Rin) < DVal (N));
         Qx := (DVal (T) / Pw2 (I + 1)) / DVal (N);
         Lemma_DVal_Up_Bound (Rin, 16);
         pragma Assert (DVal (T) / Pw2 (I + 1) >= Big.To_Big_Integer (0));
         pragma Assert (Qx >= Big.To_Big_Integer (0));
         --  Shl1 exact: DVal(Rsh) = 2*DVal(Rin) (< 2^512).
         Lemma_Pw2_Split (256, 1);
         pragma Assert (Pw2 (257) = Pw2 (256) * To_Bi (2));
         pragma Assert (DVal (Rin) < Pw2 (256));
         pragma Assert (2 * DVal (Rin) < Pw2 (257));
         Lemma_Pw2_Mono (257, 512);
         Lemma_Mod_Small (2 * DVal (Rin), Pw2 (512));
         pragma Assert (DVal (Rsh) = 2 * DVal (Rin));
         --  even low limb, then OR bit I: DVal(Rar) = 2*DVal(Rin) + BitI.
         Lemma_Mult_Mod_Zero (DVal (Rin), To_Bi (2));
         pragma Assert (DVal (Rsh) mod To_Bi (2) = To_Bi (0));
         Lemma_Even_Limb0 (Rsh);
         Lemma_Or_Bit0 (Rsh, Rar, BitI);
         pragma Assert
           (DVal (Rar) = 2 * DVal (Rin) + To_Bi (Long_Long_Integer (BitI)));
         pragma Assert (DVal (Rar) >= Big.To_Big_Integer (0));
         pragma Assert (DVal (Rar) < DVal (N) + DVal (N));
         --  one conditional subtraction -> DVal(Rar) mod N.
         Lemma_Mod_Once (DVal (Rar), DVal (N));
         pragma Assert (DVal (R) = DVal (Rar) mod DVal (N));
         pragma Assert (DVal (R) < DVal (N));
         --  DVal(Rar) mod N = (DVal(T)/2^I) mod N (bit decomposition + congruence).
         Lemma_Div_Bit (DVal (T), I);
         Lemma_Bit_Value (T, I);
         pragma Assert
           (DVal (T) / Pw2 (I)
            = To_Bi (2) * (DVal (T) / Pw2 (I + 1))
              + To_Bi (Long_Long_Integer (BitI)));
         Lemma_DivMod_Id (DVal (T) / Pw2 (I + 1), DVal (N));
         pragma Assert
           (DVal (T) / Pw2 (I + 1) = (DVal (T) / Pw2 (I + 1)) / DVal (N) * DVal (N)
                                     + DVal (Rin));
         pragma Assert
           (DVal (T) / Pw2 (I + 1) = Qx * DVal (N) + DVal (Rin));
         Lemma_Distrib2 (To_Bi (2), Qx * DVal (N), DVal (Rin));
         Lemma_Reassoc (To_Bi (2), DVal (N), Qx);
         pragma Assert
           (DVal (T) / Pw2 (I) = DVal (Rar) + (To_Bi (2) * Qx) * DVal (N));
         Lemma_Mod_Plus_Mult (DVal (Rar), To_Bi (2) * Qx, DVal (N));
         pragma Assert (DVal (R) = (DVal (T) / Pw2 (I)) mod DVal (N));
      end if;
   end Prove_Step;

   --  Final: Result = Low8(R) captures R (< N < 2^256); with the I=0 invariant
   --  this is DVal(T) mod N.
   procedure Prove_Final (T, N, R : DF; Result : F)
     with Ghost,
          Pre  => Val (Result) = DVal_Up (R, 8)
                  and then
                    (if Mod_OK (N)
                     then DVal (R) = (DVal (T) / Pw2 (0)) mod DVal (N)
                          and then DVal (R) < DVal (N)),
          Post => (if Mod_OK (N) then Val (Result) = DVal (T) mod DVal (N))
   is
   begin
      if Mod_OK (N) then
         Lemma_DVal_Fits (R);                  --  DVal_Up(R,8) = DVal(R)
         pragma Assert (DVal (T) / Pw2 (0) = DVal (T));
      end if;
   end Prove_Final;

   --  T mod M (M /= 0), classic shift-and-subtract long division scanning the
   --  low 512 bits.  Correctness is conditional (no precondition, so callers keep
   --  their AoRTE) on M /= 0.  Model: Val(Mod_M'Result) = DVal(T) mod Val(M).
   function Mod_M (T : DF; M : F) return F
     with Post => (if Val (M) > To_Bi (0)
                   then Val (Mod_M'Result) = DVal (T) mod Val (M))
   is
      Mw   : constant DF := To_DF (M);
      R    : DF := (others => 0);
      Rin  : DF with Ghost;
      Rsh  : DF with Ghost;
      Rar  : DF with Ghost;
      BitI : U32;
      Res  : F;
   begin
      Prove_Base (T, Mw, R);
      for I in reverse 0 .. 511 loop
         Rin := R;
         Shl1_DF (R);
         Rsh := R;
         BitI := Bit_DF (T, I);
         R (0) := R (0) or BitI;
         Rar := R;
         if Geq_DF (R, Mw) then
            Sub_DF (R, Mw);
         end if;
         Prove_Step (T, Mw, Rin, Rsh, Rar, R, BitI, I);
         pragma Loop_Invariant
           (if Mod_OK (Mw)
            then DVal (R) = (DVal (T) / Pw2 (I)) mod DVal (Mw)
                 and then DVal (R) < DVal (Mw));
      end loop;
      Res := Low8 (R);
      Prove_Final (T, Mw, R, Res);
      --  bridge Mod_OK(Mw) to the caller-visible guard Val(M) > 0.
      pragma Assert (DVal (Mw) = Val (M));         --  To_DF Post
      Lemma_Val_Up_Bound (M, 8);                   --  Val(M) < 2^256
      pragma Assert (if Val (M) > To_Bi (0) then Mod_OK (Mw));
      return Res;
   end Mod_M;

   function Mod_F (A : F; M : F) return F is (Mod_M (To_DF (A), M));

   --  ---- modular field/scalar arithmetic ----------------------------------

   --  Add_M / Sub_M reduce with a single conditional add/subtract, which is
   --  correct only for already-reduced inputs (Val(A), Val(B) < Val(M)).  The
   --  guarantee is therefore a CONDITIONAL post (no precondition), so callers
   --  keep their AoRTE; the guarded reasoning lives in ghost procedures (SPARK
   --  forbids a ghost `if` in a non-ghost body).  D = 2^256.

   --  After Add_Raw + the single conditional subtract, the result is the modular
   --  sum whenever the inputs are reduced.
   procedure Prove_Add_M (A, B, M, R0, R : F; Carry : U32)
     with Ghost,
          Pre  => Carry <= 1
                  and then Val (R0)
                           + To_Bi (Long_Long_Integer (Carry)) * Pw2 (32 * 8)
                           = Val (A) + Val (B)
                  and then
                    (if Carry = 1 or else Val (R0) >= Val (M)
                     then (if Val (R0) >= Val (M)
                           then Val (R) = Val (R0) - Val (M)
                           else Val (R) = Val (R0) - Val (M) + Pw2 (32 * 8))
                     else Val (R) = Val (R0)),
          Post => (if Val (M) > To_Bi (0) and then Val (A) < Val (M) and then Val (B) < Val (M)
                   then Val (R) = (Val (A) + Val (B)) mod Val (M))
   is
      S : constant Big.Big_Integer := Val (A) + Val (B);
   begin
      if Val (A) < Val (M) and then Val (B) < Val (M) then
         Lemma_Val_Up_Bound (R0, 8);
         Lemma_Val_Up_Bound (M, 8);
         pragma Assert (Val (M) > To_Bi (0));
         pragma Assert (S < Val (M) + Val (M));
         pragma Assert (Val (M) < Pw2 (32 * 8));
         pragma Assert (if Carry = 1 then Val (R0) = S - Pw2 (32 * 8));
         pragma Assert (if Carry = 1 then Val (R0) < Val (M));
         pragma Assert (Val (R) = (if S >= Val (M) then S - Val (M) else S));
         Lemma_Mod_Once (S, Val (M));
      end if;
   end Prove_Add_M;

   function Add_M (A, B : F; M : F) return F
     with Post => (if Val (M) > To_Bi (0) and then Val (A) < Val (M) and then Val (B) < Val (M)
                   then Val (Add_M'Result) = (Val (A) + Val (B)) mod Val (M))
   is
      R     : F;
      Carry : U32;
      R0    : F with Ghost;
   begin
      Add_Raw (A, B, R, Carry);
      R0 := R;
      if Carry = 1 or else Geq_F (R, M) then
         R := Sub_F (R, M);            --  R = R0 here (snapshot unchanged)
      end if;
      Prove_Add_M (A, B, M, R0, R, Carry);
      return R;
   end Add_M;

   --  After Sub_F + (when A < B) one conditional add of the modulus, the result
   --  is the modular difference whenever the inputs are reduced.
   procedure Prove_Sub_M (A, B, M, R0, R : F; C : U32)
     with Ghost,
          Pre  => (if Val (A) >= Val (B)
                   then Val (R0) = Val (A) - Val (B)
                        and then Val (R) = Val (R0)
                   else Val (R0) = Val (A) - Val (B) + Pw2 (32 * 8)
                        and then C <= 1
                        and then Val (R)
                                 + To_Bi (Long_Long_Integer (C)) * Pw2 (32 * 8)
                                 = Val (R0) + Val (M)),
          Post => (if Val (M) > To_Bi (0) and then Val (A) < Val (M) and then Val (B) < Val (M)
                   then Val (R) = (Val (A) - Val (B)) mod Val (M))
   is
      X : constant Big.Big_Integer := Val (A) - Val (B);
   begin
      if Val (A) < Val (M) and then Val (B) < Val (M) then
         Lemma_Val_Up_Bound (A, 8);
         Lemma_Val_Up_Bound (B, 8);
         Lemma_Val_Up_Bound (M, 8);
         if Val (A) >= Val (B) then
            Lemma_Mod_Small (X, Val (M));            --  X in [0, M)
         else
            Lemma_Val_Up_Bound (R, 8);               --  0 <= Val(R) < D forces C = 1
            pragma Assert (X >= -Val (M));
            pragma Assert (Val (R) = X + Val (M));
            Lemma_Mod_Neg_Once (X, Val (M));         --  X in [-M, 0)
         end if;
      end if;
   end Prove_Sub_M;

   function Sub_M (A, B : F; M : F) return F
     with Post => (if Val (M) > To_Bi (0) and then Val (A) < Val (M) and then Val (B) < Val (M)
                   then Val (Sub_M'Result) = (Val (A) - Val (B)) mod Val (M))
   is
      R  : F := Sub_F (A, B);
      R0 : constant F := R with Ghost;
      T  : F := (others => 0);
      C  : U32 := 0;
   begin
      if not Geq_F (A, B) then          --  A < B: borrow, so add the modulus
         Add_Raw (R, M, T, C);          --  R = R0 here (snapshot unchanged)
         R := T;
      end if;
      Prove_Sub_M (A, B, M, R0, R, C);
      return R;
   end Sub_M;

   --  The U64 column step lifted to Big.
   procedure Lemma_Mul_Step (P0v, Av, Bv, Lo, Hi : U32; Cin : U64)
     with Ghost,
          Pre  => Cin <= Mask32
                  and then U64 (Lo) + U64 (Hi) * 16#1_0000_0000#
                           = U64 (P0v) + U64 (Av) * U64 (Bv) + Cin,
          Post => To_Bi (Long_Long_Integer (Lo))
                  + To_Bi (Long_Long_Integer (Hi)) * Pw2 (32)
                  = To_Bi (Long_Long_Integer (P0v))
                    + To_Bi (Long_Long_Integer (Av))
                      * To_Bi (Long_Long_Integer (Bv))
                    + To_Bi (Long_Long_Integer (Cin))
   is
   begin
      Lemma_Pw2_32;
   end Lemma_Mul_Step;

   --  The schoolbook column identity, in abstract Big terms.
   procedure Lemma_Col_Value
     (Dagg, De, Dp, Ai, VBj, VBj1, Bj, Lo, Pold, Cold, Hi,
      PI, PJ, PIJ, PIJ1, P32 : Big.Big_Integer)
     with Ghost,
          Pre  => Dagg = Dp + (Lo - Pold) * PIJ
                  and then Dp + Cold * PIJ = De + Ai * VBj * PI
                  and then Lo - Pold = Ai * Bj + Cold - Hi * P32
                  and then VBj1 = VBj + Bj * PJ
                  and then PIJ = PI * PJ
                  and then PIJ1 = PIJ * P32,
          Post => Dagg + Hi * PIJ1 = De + Ai * VBj1 * PI
   is
   begin
      Lemma_Distrib2 (Ai * PI, VBj, Bj * PJ);
      Lemma_Distrib2 (PIJ, Ai * Bj + Cold, -(Hi * P32));
      Lemma_Distrib2 (PIJ, Ai * Bj, Cold);
      pragma Assert (Hi * PIJ1 = Hi * P32 * PIJ);
      pragma Assert (Ai * VBj1 * PI = Ai * PI * VBj + Ai * PI * (Bj * PJ));
      pragma Assert (Ai * Bj * PIJ = Ai * PI * (Bj * PJ));
   end Lemma_Col_Value;

   --  Schoolbook 8x8 -> 16-limb product: DVal(Mul_Raw(A,B)) = Val(A)*Val(B).
   function Mul_Raw (A, B : F) return DF
     with Post => DVal (Mul_Raw'Result) = Val (A) * Val (B)
   is
      P     : DF := (others => 0);
      Carry : U64;
      Acc   : U64;
      De    : Big.Big_Integer with Ghost;   --  DVal of the current row-entry P
      Dp    : Big.Big_Integer with Ghost;   --  DVal of P just before a limb write
      Ppre  : DF with Ghost;                --  P just before a limb write
   begin
      Lemma_DVal_Zero (P, 16);
      for I in FI loop
         Carry := 0;
         De    := DVal (P);
         pragma Assert (De = Val_Up (A, I) * Val (B));
         for J in FI loop
            Acc := U64 (P (I + J)) + U64 (A (I)) * U64 (B (J)) + Carry;
            declare
               Pold : constant U32 := P (I + J);
               Cold : constant U64 := Carry;
               Lo   : constant U32 := U32 (Acc and Mask32);
               Hi   : constant U32 := U32 (Shift_Right (Acc, 32));
            begin
               pragma Assert (U64 (Lo) + U64 (Hi) * 16#1_0000_0000# = Acc);
               Lemma_Mul_Step (Pold, A (I), B (J), Lo, Hi, Cold);
               Lemma_Pw2_Split (32 * (I + J), 32);
               Lemma_Pw2_Split (32 * I, 32 * J);
               pragma Assert (32 * (I + J) + 32 = 32 * (I + J + 1));
               pragma Assert (32 * I + 32 * J = 32 * (I + J));
               pragma Assert
                 (Pw2 (32 * (I + J + 1)) = Pw2 (32 * (I + J)) * Pw2 (32));
               pragma Assert
                 (Pw2 (32 * (I + J)) = Pw2 (32 * I) * Pw2 (32 * J));
               pragma Assert
                 (Val_Up (B, J + 1)
                  = Val_Up (B, J)
                    + To_Bi (Long_Long_Integer (B (J))) * Pw2 (32 * J));
               Ppre := P;
               Dp   := DVal (P);
               P (I + J) := Lo;
               Carry     := U64 (Hi);
               Lemma_DVal_Set (Ppre, P, I + J, 16);
               pragma Assert
                 (To_Bi (Long_Long_Integer (P (I + J)))
                  = To_Bi (Long_Long_Integer (Lo)));
               pragma Assert
                 (To_Bi (Long_Long_Integer (Ppre (I + J)))
                  = To_Bi (Long_Long_Integer (Pold)));
               pragma Assert
                 (DVal (P)
                  = Dp + (To_Bi (Long_Long_Integer (Lo))
                          - To_Bi (Long_Long_Integer (Pold)))
                         * Pw2 (32 * (I + J)));
               Lemma_Col_Value
                 (DVal (P), De, Dp, To_Bi (Long_Long_Integer (A (I))),
                  Val_Up (B, J), Val_Up (B, J + 1),
                  To_Bi (Long_Long_Integer (B (J))),
                  To_Bi (Long_Long_Integer (Lo)),
                  To_Bi (Long_Long_Integer (Pold)),
                  To_Bi (Long_Long_Integer (Cold)),
                  To_Bi (Long_Long_Integer (Hi)), Pw2 (32 * I), Pw2 (32 * J),
                  Pw2 (32 * (I + J)), Pw2 (32 * (I + J + 1)), Pw2 (32));
            end;
            pragma Loop_Invariant (Carry <= Mask32);
            pragma Loop_Invariant
              (for all K in I + J + 1 .. 15 => P (K) = P'Loop_Entry (K));
            pragma Loop_Invariant
              (DVal (P)
               + To_Bi (Long_Long_Integer (Carry)) * Pw2 (32 * (I + J + 1))
               = De
                 + To_Bi (Long_Long_Integer (A (I))) * Val_Up (B, J + 1)
                   * Pw2 (32 * I));
         end loop;
         pragma Assert (P (I + 8) = 0);
         Lemma_Pw2_Split (32 * I, 32 * 8);
         pragma Assert (32 * I + 32 * 8 = 32 * (I + 8));
         pragma Assert (Val (B) = Val_Up (B, 8));
         pragma Assert
           (DVal (P)
            + To_Bi (Long_Long_Integer (Carry)) * Pw2 (32 * (I + 8))
            = De + To_Bi (Long_Long_Integer (A (I))) * Val (B) * Pw2 (32 * I));
         Ppre := P;
         Dp   := DVal (P);
         P (I + 8) := U32 ((U64 (P (I + 8)) + Carry) and Mask32);
         Lemma_DVal_Set (Ppre, P, I + 8, 16);
         pragma Assert (Ppre (I + 8) = 0);
         pragma Assert (P (I + 8) = U32 (Carry));
         Lemma_U32_Of_U64 (Carry);
         pragma Assert
           (To_Bi (Long_Long_Integer (P (I + 8)))
            = To_Bi (Long_Long_Integer (Carry)));
         pragma Assert
           (To_Bi (Long_Long_Integer (Ppre (I + 8)))
            = To_Bi (Long_Long_Integer (0)));
         pragma Assert
           (DVal (P)
            = Dp + To_Bi (Long_Long_Integer (Carry)) * Pw2 (32 * (I + 8)));
         pragma Assert
           (DVal (P)
            = De + To_Bi (Long_Long_Integer (A (I))) * Val (B) * Pw2 (32 * I));
         Lemma_Distrib2
           (Val (B), Val_Up (A, I),
            To_Bi (Long_Long_Integer (A (I))) * Pw2 (32 * I));
         pragma Assert
           (Val_Up (A, I + 1)
            = Val_Up (A, I) + To_Bi (Long_Long_Integer (A (I))) * Pw2 (32 * I));
         pragma Assert
           (Val_Up (A, I + 1) * Val (B)
            = Val_Up (A, I) * Val (B)
              + To_Bi (Long_Long_Integer (A (I))) * Val (B) * Pw2 (32 * I));
         pragma Assert (DVal (P) = Val_Up (A, I + 1) * Val (B));
         pragma Loop_Invariant (DVal (P) = Val_Up (A, I + 1) * Val (B));
         pragma Loop_Invariant
           (for all K in I + 9 .. 15 => P (K) = 0);
      end loop;
      pragma Assert (DVal (P) = Val_Up (A, 8) * Val (B));
      pragma Assert (Val (A) = Val_Up (A, 8));
      pragma Assert (DVal (P) = Val (A) * Val (B));
      return P;
   end Mul_Raw;

   function Mul_M (A, B : F; M : F) return F is (Mod_M (Mul_Raw (A, B), M))
     with Post => (if Val (M) > To_Bi (0)
                   then Val (Mul_M'Result) = (Val (A) * Val (B)) mod Val (M));

   --  small multiples mod M (reduced when the input is reduced)
   function Mul2 (A : F; M : F) return F is (Add_M (A, A, M))
     with Post => (if Val (M) > To_Bi (0) and then Val (A) < Val (M)
                   then Val (Mul2'Result) < Val (M));
   function Mul3 (A : F; M : F) return F is (Add_M (Mul2 (A, M), A, M))
     with Post => (if Val (M) > To_Bi (0) and then Val (A) < Val (M)
                   then Val (Mul3'Result) < Val (M));
   function Mul4 (A : F; M : F) return F is (Mul2 (Mul2 (A, M), M))
     with Post => (if Val (M) > To_Bi (0) and then Val (A) < Val (M)
                   then Val (Mul4'Result) < Val (M));
   function Mul8 (A : F; M : F) return F is (Mul2 (Mul4 (A, M), M))
     with Post => (if Val (M) > To_Bi (0) and then Val (A) < Val (M)
                   then Val (Mul8'Result) < Val (M));

   --  Bit I of a field element (0 = least significant).
   function Bit_F (A : F; I : Natural) return U32
     with Post => Bit_F'Result <= 1
                  and then Bit_F'Result =
                    (if I / 32 <= 7
                     then (Shift_Right (A (I / 32), I mod 32) and 1) else 0)
   is
      L : constant Natural := I / 32;
      B : constant Natural := I mod 32;
   begin
      if L <= 7 then
         return Shift_Right (A (L), B) and 1;
      else
         return 0;
      end if;
   end Bit_F;

   --  ---- Pow_M support (square-and-multiply correctness) ------------------

   --  The scanned exponent bit is bit I of the exponent value (reuse the DF
   --  bit-value lemma via To_DF; Bit_F(E,I) = Bit_DF(To_DF(E),I) for I <= 255).
   procedure Lemma_Bit_F_Value (E : F; I : Natural)
     with Ghost, Pre => I <= 255,
          Post => To_Bi (Long_Long_Integer (Bit_F (E, I)))
                  = (Val (E) / Pw2 (I)) mod To_Bi (2)
   is
      ED : constant DF := To_DF (E);
   begin
      pragma Assert (E (I / 32) = ED (I / 32));      --  To_DF low-limb equality
      pragma Assert (Bit_F (E, I) = Bit_DF (ED, I)); --  same shifted-masked limb bit
      Lemma_Bit_Value (ED, I);
      pragma Assert (DVal (ED) = Val (E));           --  To_DF Post
   end Lemma_Bit_F_Value;

   procedure Lemma_Prod_Decomp (Qa, Ra, Qb, Rb, N : Big.Big_Integer)
     with Ghost,
          Post => (Qa * N + Ra) * (Qb * N + Rb)
                  = Ra * Rb + (Qa * Qb * N + Qa * Rb + Ra * Qb) * N
   is
   begin
      null;
   end Lemma_Prod_Decomp;

   --  (A*B) mod N = ((A mod N)*(B mod N)) mod N.
   procedure Lemma_Mul_Mod (A, B, N : Big.Big_Integer)
     with Ghost,
          Pre  => A >= Big.To_Big_Integer (0) and then B >= Big.To_Big_Integer (0)
                  and then N > Big.To_Big_Integer (0),
          Post => (A * B) mod N = ((A mod N) * (B mod N)) mod N
   is
      Ra : constant Big.Big_Integer := A mod N;
      Rb : constant Big.Big_Integer := B mod N;
      Qa : constant Big.Big_Integer := A / N;
      Qb : constant Big.Big_Integer := B / N;
      K  : constant Big.Big_Integer := Qa * Qb * N + Qa * Rb + Ra * Qb;
   begin
      Lemma_DivMod_Id (A, N);                       --  A = Qa*N + Ra
      Lemma_DivMod_Id (B, N);                       --  B = Qb*N + Rb
      Lemma_Prod_Decomp (Qa, Ra, Qb, Rb, N);
      pragma Assert (A * B = Ra * Rb + K * N);
      Lemma_Mul_Mono (Qa, Big.To_Big_Integer (0), Qb * N);   --  K >= 0
      pragma Assert (K >= Big.To_Big_Integer (0));
      Lemma_Mod_Plus_Mult (Ra * Rb, K, N);
   end Lemma_Mul_Mod;

   --  A ** E for a Big_Integer exponent E >= 0 (the exponent exceeds Natural).
   function Big_Pow (A, E : Big.Big_Integer) return Big.Big_Integer
     is (if E <= Big.To_Big_Integer (0) then Big.To_Big_Integer (1)
         else A * Big_Pow (A, E - Big.To_Big_Integer (1)))
     with Ghost, Pre => E >= Big.To_Big_Integer (0),
          Subprogram_Variant => (Decreases => E);

   procedure Lemma_Big_Pow_Add (A, P, K : Big.Big_Integer)
     with Ghost,
          Pre  => P >= Big.To_Big_Integer (0) and then K >= Big.To_Big_Integer (0),
          Subprogram_Variant => (Decreases => K),
          Post => Big_Pow (A, P + K) = Big_Pow (A, P) * Big_Pow (A, K)
   is
   begin
      if K > Big.To_Big_Integer (0) then
         Lemma_Big_Pow_Add (A, P, K - Big.To_Big_Integer (1));
      end if;
   end Lemma_Big_Pow_Add;

   procedure Lemma_Big_Pow_Sq (A, P : Big.Big_Integer)
     with Ghost, Pre => P >= Big.To_Big_Integer (0),
          Post => Big_Pow (A, 2 * P) = Big_Pow (A, P) * Big_Pow (A, P)
   is
   begin
      Lemma_Big_Pow_Add (A, P, P);
   end Lemma_Big_Pow_Sq;

   --  One square-and-multiply step: A^(2P+B) = (A^P)^2 * A^B, B in {0,1}.
   procedure Lemma_Big_Pow_Step (A, P, B : Big.Big_Integer)
     with Ghost,
          Pre  => P >= Big.To_Big_Integer (0)
                  and then (B = Big.To_Big_Integer (0) or B = Big.To_Big_Integer (1)),
          Post => Big_Pow (A, 2 * P + B)
                  = Big_Pow (A, P) * Big_Pow (A, P) * Big_Pow (A, B)
   is
   begin
      Lemma_Big_Pow_Add (A, 2 * P, B);
      Lemma_Big_Pow_Sq (A, P);
   end Lemma_Big_Pow_Step;

   procedure Lemma_Big_Pow_Nonneg (A, E : Big.Big_Integer)
     with Ghost,
          Pre  => A >= Big.To_Big_Integer (0) and then E >= Big.To_Big_Integer (0),
          Subprogram_Variant => (Decreases => E),
          Post => Big_Pow (A, E) >= Big.To_Big_Integer (0)
   is
   begin
      if E > Big.To_Big_Integer (0) then
         Lemma_Big_Pow_Nonneg (A, E - Big.To_Big_Integer (1));
      end if;
   end Lemma_Big_Pow_Nonneg;

   --  One iteration: from R = Base^Eold (mod M), after square (Rsq) and an
   --  optional multiply by Base, the new R = Base^(2*Eold+Bit) (mod M).  The
   --  guarded reasoning lives here (Mul_M's post is conditional on Val(M) > 0).
   procedure Prove_Pow_Step
     (Rin, Rsq, R, Base, M : F; Bit : U32; Eold : Big.Big_Integer)
     with Ghost,
          Pre  => (Bit = 0 or else Bit = 1)
                  and then Eold >= To_Bi (0)
                  and then
                    (if Val (M) > To_Bi (0)
                     then Val (Rin) mod Val (M)
                          = Big_Pow (Val (Base), Eold) mod Val (M)
                          and then Val (Rsq) = (Val (Rin) * Val (Rin)) mod Val (M)
                          and then (if Bit = 1
                                    then Val (R) = (Val (Rsq) * Val (Base)) mod Val (M)
                                    else Val (R) = Val (Rsq))),
          Post => (if Val (M) > To_Bi (0)
                   then Val (R) < Val (M)
                        and then Val (R) mod Val (M)
                                 = Big_Pow (Val (Base),
                                            2 * Eold + To_Bi (Long_Long_Integer (Bit)))
                                   mod Val (M))
   is
      Vn : constant Big.Big_Integer := Val (M);
      Bv : constant Big.Big_Integer := Val (Base);
   begin
      if Vn > To_Bi (0) then
         Lemma_Val_Up_Bound (Rin, 8);
         Lemma_Val_Up_Bound (Rsq, 8);
         Lemma_Val_Up_Bound (Base, 8);
         Lemma_Big_Pow_Nonneg (Bv, Eold);
         --  square: Val(Rsq) mod Vn = Big_Pow(Bv, 2*Eold) mod Vn.
         Lemma_Mul_Mod (Val (Rin), Val (Rin), Vn);
         pragma Assert (Val (Rsq) < Vn);
         Lemma_Mod_Small (Val (Rsq), Vn);
         Lemma_Mul_Mod (Big_Pow (Bv, Eold), Big_Pow (Bv, Eold), Vn);
         Lemma_Big_Pow_Sq (Bv, Eold);
         pragma Assert (Val (Rsq) mod Vn = Big_Pow (Bv, 2 * Eold) mod Vn);
         if Bit = 1 then
            --  multiply: Val(R) mod Vn = Big_Pow(Bv, 2*Eold + 1) mod Vn.
            Lemma_Mul_Mod (Val (Rsq), Bv, Vn);
            pragma Assert (Val (R) < Vn);
            Lemma_Mod_Small (Val (R), Vn);
            Lemma_Mul_Mod (Big_Pow (Bv, 2 * Eold), Bv, Vn);
            Lemma_Big_Pow_Step (Bv, Eold, To_Bi (1));
            pragma Assert (Big_Pow (Bv, To_Bi (1)) = Bv);
            pragma Assert
              (Big_Pow (Bv, 2 * Eold + To_Bi (1)) = Big_Pow (Bv, 2 * Eold) * Bv);
         else
            pragma Assert (Val (R) < Vn);
            Lemma_Big_Pow_Step (Bv, Eold, To_Bi (0));
            pragma Assert
              (Big_Pow (Bv, 2 * Eold + To_Bi (0)) = Big_Pow (Bv, 2 * Eold));
         end if;
      end if;
   end Prove_Pow_Step;

   --  Final: with the I=0 invariant (Val(R) < M and Val(R) mod M = Base^Val(E)
   --  mod M), R itself is the reduced result.
   procedure Prove_Pow_Final (R, Base, M : F; Ev : Big.Big_Integer)
     with Ghost,
          Pre  => Ev >= To_Bi (0)
                  and then
                    (if Val (M) > To_Bi (0)
                     then Val (R) < Val (M)
                          and then Val (R) mod Val (M)
                                   = Big_Pow (Val (Base), Ev) mod Val (M)),
          Post => (if Val (M) > To_Bi (0)
                   then Val (R) = Big_Pow (Val (Base), Ev) mod Val (M))
   is
   begin
      if Val (M) > To_Bi (0) then
         Lemma_Val_Up_Bound (R, 8);
         Lemma_Mod_Small (Val (R), Val (M));
      end if;
   end Prove_Pow_Final;

   --  Base ** Val(E) mod M (square-and-multiply, MSB first).  The partial
   --  exponent after scanning bits 255..I is Val(E)/2^I (Lemma_Div_Bit links a
   --  square-then-conditional-multiply step to the bit decomposition).
   function Pow_M (Base, E : F; M : F) return F
     with Post => (if Val (M) > To_Bi (0)
                   then Val (Pow_M'Result)
                        = Big_Pow (Val (Base), Val (E)) mod Val (M))
   is
      R   : F := One_F;
      Rin : F with Ghost;
      Rsq : F with Ghost;
      Bit : U32;
   begin
      Lemma_Val_Up_Bound (E, 8);              --  0 <= Val(E) < 2^256
      Lemma_Div_Small (Val (E), Pw2 (256));   --  Val(E)/2^256 = 0
      pragma Assert (Val (E) / Pw2 (256) = To_Bi (0));
      pragma Assert (Big_Pow (Val (Base), Val (E) / Pw2 (256)) = To_Bi (1));
      Lemma_Val_High_Zero (R, 1, 8);          --  Val(One_F) = 1
      pragma Assert (Val (R) = To_Bi (1));
      --  base (R = 1): only the mod fact is needed to feed the first step's Pre
      --  (Val(R) < M is re-established per iteration by Prove_Pow_Step, and
      --  1 < M need not hold when M = 1).
      pragma Assert
        (if Val (M) > To_Bi (0)
         then Val (R) mod Val (M)
              = Big_Pow (Val (Base), Val (E) / Pw2 (256)) mod Val (M));
      for I in reverse 0 .. 255 loop
         Rin := R;
         R   := Mul_M (R, R, M);
         Rsq := R;
         Bit := Bit_F (E, I);
         if Bit = 1 then
            R := Mul_M (R, Base, M);
         end if;
         Lemma_Val_Up_Bound (E, 8);
         Prove_Pow_Step (Rin, Rsq, R, Base, M, Bit, Val (E) / Pw2 (I + 1));
         --  2*(Val(E)/2^(I+1)) + Bit = Val(E)/2^I.
         Lemma_Div_Bit (Val (E), I);
         Lemma_Bit_F_Value (E, I);
         pragma Assert
           (To_Bi (2) * (Val (E) / Pw2 (I + 1))
            + To_Bi (Long_Long_Integer (Bit))
            = Val (E) / Pw2 (I));
         pragma Loop_Invariant
           (if Val (M) > To_Bi (0)
            then Val (R) < Val (M)
                 and then Val (R) mod Val (M)
                          = Big_Pow (Val (Base), Val (E) / Pw2 (I)) mod Val (M));
      end loop;
      --  I = 0: exponent Val(E)/2^0 = Val(E); Val(R) < M so R = R mod M.
      pragma Assert (Pw2 (0) = To_Bi (1));
      pragma Assert (Val (E) / Pw2 (0) = Val (E));
      Prove_Pow_Final (R, Base, M, Val (E));
      return R;
   end Pow_M;

   --  Modular inverse via Fermat: A**(M-2) mod M.  Value-level only -- that this
   --  is the multiplicative inverse needs M prime (a number-theoretic fact out of
   --  scope here).
   function Inv_M (A : F; M : F) return F
     with Post => (if Val (M) >= To_Bi (2)
                   then Val (Inv_M'Result)
                        = Big_Pow (Val (A), Val (M) - To_Bi (2)) mod Val (M))
   is
      Two : constant F := (0 => 2, others => 0);
      Exp : constant F := Sub_F (M, Two);
   begin
      Lemma_Val_High_Zero (Two, 1, 8);                  --  Val(Two) = Val_Up(Two,1)
      pragma Assert (Val (Two) = To_Bi (2));            --  2 in limb 0
      --  Sub_F then-branch (M >= Two): Exp = M - 2.
      pragma Assert (if Val (M) >= To_Bi (2) then Val (M) >= Val (Two));
      pragma Assert
        (if Val (M) >= To_Bi (2) then Val (Exp) = Val (M) - To_Bi (2));
      return Pow_M (A, Exp, M);
   end Inv_M;

   --  The domain moduli are large (a tight lower bound suffices: their low
   --  limb alone exceeds 1), so the field-op value posts apply with M = P_Mod
   --  or N_Ord and every reduction lands below the modulus.
   procedure Lemma_P_Mod_Pos
     with Ghost, Post => Val (P_Mod) > To_Bi (1)
   is
   begin
      Lemma_Val_Up_Mono (P_Mod, 1, 8);            --  Val(P_Mod) >= Val_Up(P_Mod,1)
      pragma Assert (Val_Up (P_Mod, 1) = To_Bi (16#FFFF_FFFF#));
   end Lemma_P_Mod_Pos;

   procedure Lemma_N_Ord_Pos
     with Ghost, Post => Val (N_Ord) > To_Bi (1)
   is
   begin
      Lemma_Val_Up_Mono (N_Ord, 1, 8);
      pragma Assert (Val_Up (N_Ord, 1) = To_Bi (16#FC63_2551#));
   end Lemma_N_Ord_Pos;

   --  ---- Jacobian point arithmetic over Fp (Z = 0 is infinity) -----------

   type Point is record
      X, Y, Z : F;
   end record;

   --  A Jacobian point is reduced when every coordinate is below the field
   --  modulus -- the well-formedness invariant the group operations preserve.
   function Reduced (Pt : Point) return Boolean
     is (Val (Pt.X) < Val (P_Mod) and then Val (Pt.Y) < Val (P_Mod)
         and then Val (Pt.Z) < Val (P_Mod))
     with Ghost;

   Infinity : constant Point := (X => One_F, Y => One_F, Z => Zero_F);

   function Is_Inf (Pt : Point) return Boolean is (Is_Zero (Pt.Z));

   procedure Lemma_Reduced_Infinity
     with Ghost, Post => Reduced (Infinity)
   is
   begin
      Lemma_P_Mod_Pos;
      Lemma_Val_High_Zero (One_F, 1, 8);          --  Val(One_F) = 1
      Lemma_Val_High_Zero (Zero_F, 0, 8);         --  Val(Zero_F) = 0
   end Lemma_Reduced_Infinity;

   --  Point doubling (formulas for a = -3, EFD dbl-2001-b).  The result is
   --  reduced (all coordinates below p) whenever the input is.
   function Dbl (Pt : Point) return Point
     with Post => (if Reduced (Pt) then Reduced (Dbl'Result))
   is
   begin
      Lemma_P_Mod_Pos;
      if Is_Inf (Pt) then
         Lemma_Reduced_Infinity;
         return Infinity;
      end if;
      declare
         Delta_V : constant F := Mul_M (Pt.Z, Pt.Z, P_Mod);          --  Z^2
         Gamma   : constant F := Mul_M (Pt.Y, Pt.Y, P_Mod);          --  Y^2
         Beta    : constant F := Mul_M (Pt.X, Gamma, P_Mod);         --  X*gamma
         Alpha   : constant F :=
           Mul3 (Mul_M (Sub_M (Pt.X, Delta_V, P_Mod),
                        Add_M (Pt.X, Delta_V, P_Mod), P_Mod), P_Mod);
         X3 : constant F :=
           Sub_M (Mul_M (Alpha, Alpha, P_Mod), Mul8 (Beta, P_Mod), P_Mod);
         YZ : constant F := Add_M (Pt.Y, Pt.Z, P_Mod);
         Z3 : constant F :=
           Sub_M (Sub_M (Mul_M (YZ, YZ, P_Mod), Gamma, P_Mod), Delta_V, P_Mod);
         G2 : constant F := Mul_M (Gamma, Gamma, P_Mod);
         Y3 : constant F :=
           Sub_M (Mul_M (Alpha, Sub_M (Mul4 (Beta, P_Mod), X3, P_Mod), P_Mod),
                  Mul8 (G2, P_Mod), P_Mod);
      begin
         return (X => X3, Y => Y3, Z => Z3);
      end;
   end Dbl;

   --  Point addition (Jacobian, EFD add-2007-bl).  Reduced inputs -> reduced
   --  result.
   function Add (P1, P2 : Point) return Point
     with Post => (if Reduced (P1) and then Reduced (P2)
                   then Reduced (Add'Result))
   is
   begin
      Lemma_P_Mod_Pos;
      if Is_Inf (P1) then
         return P2;
      elsif Is_Inf (P2) then
         return P1;
      end if;
      declare
         Z1Z1 : constant F := Mul_M (P1.Z, P1.Z, P_Mod);
         Z2Z2 : constant F := Mul_M (P2.Z, P2.Z, P_Mod);
         U1   : constant F := Mul_M (P1.X, Z2Z2, P_Mod);
         U2   : constant F := Mul_M (P2.X, Z1Z1, P_Mod);
         S1   : constant F :=
           Mul_M (Mul_M (P1.Y, P2.Z, P_Mod), Z2Z2, P_Mod);
         S2   : constant F :=
           Mul_M (Mul_M (P2.Y, P1.Z, P_Mod), Z1Z1, P_Mod);
         HH   : constant F := Sub_M (U2, U1, P_Mod);
         Rr   : constant F := Mul2 (Sub_M (S2, S1, P_Mod), P_Mod);
      begin
         if Is_Zero (HH) then
            if Is_Zero (Rr) then
               return Dbl (P1);
            else
               Lemma_Reduced_Infinity;
               return Infinity;
            end if;
         end if;
         declare
            I_V : constant F := Mul_M (Mul2 (HH, P_Mod), Mul2 (HH, P_Mod), P_Mod);
            J_V : constant F := Mul_M (HH, I_V, P_Mod);
            V_V : constant F := Mul_M (U1, I_V, P_Mod);
            X3  : constant F :=
              Sub_M (Sub_M (Mul_M (Rr, Rr, P_Mod), J_V, P_Mod),
                     Mul2 (V_V, P_Mod), P_Mod);
            Y3  : constant F :=
              Sub_M (Mul_M (Rr, Sub_M (V_V, X3, P_Mod), P_Mod),
                     Mul2 (Mul_M (S1, J_V, P_Mod), P_Mod), P_Mod);
            ZZ  : constant F :=
              Sub_M (Sub_M (Mul_M (Add_M (P1.Z, P2.Z, P_Mod),
                                   Add_M (P1.Z, P2.Z, P_Mod), P_Mod),
                            Z1Z1, P_Mod), Z2Z2, P_Mod);
            Z3  : constant F := Mul_M (ZZ, HH, P_Mod);
         begin
            return (X => X3, Y => Y3, Z => Z3);
         end;
      end;
   end Add;

   --  Scalar multiplication K * Pt (double-and-add, MSB first).  Reduced input
   --  -> reduced result.
   function Scalar_Mul (K : F; Pt : Point) return Point
     with Post => (if Reduced (Pt) then Reduced (Scalar_Mul'Result))
   is
      R : Point := Infinity;
   begin
      Lemma_Reduced_Infinity;
      for I in reverse 0 .. 255 loop
         R := Dbl (R);
         if Bit_F (K, I) = 1 then
            R := Add (R, Pt);
         end if;
         pragma Loop_Invariant (if Reduced (Pt) then Reduced (R));
      end loop;
      return R;
   end Scalar_Mul;

   --  Affine x-coordinate of a (non-infinite) Jacobian point: X / Z^2 mod p.
   --  Always reduced (Mul_M reduces modulo p).
   function Affine_X (Pt : Point) return F
     with Post => Val (Affine_X'Result) < Val (P_Mod)
   is
      ZI  : constant F := Inv_M (Pt.Z, P_Mod);
      ZI2 : constant F := Mul_M (ZI, ZI, P_Mod);
   begin
      Lemma_P_Mod_Pos;
      return Mul_M (Pt.X, ZI2, P_Mod);
   end Affine_X;

   --  ---- on-curve check ---------------------------------------------------

   --  Is_Zero is exactly the zero value (radix injectivity, both directions).
   procedure Lemma_Is_Zero_Iff (V : F)
     with Ghost, Post => Is_Zero (V) = (Val (V) = To_Bi (0))
   is
   begin
      Lemma_Val_High_Zero (Zero_F, 0, 8);          --  Val(Zero_F) = 0
      if Is_Zero (V) then
         Lemma_Val_Cong (V, Zero_F, 8);            --  all limbs 0 -> Val = 0
      elsif Val (V) = To_Bi (0) then
         Lemma_Val_Inj (V, Zero_F);                --  Val = 0 -> all limbs 0 (contra)
      end if;
   end Lemma_Is_Zero_Iff;

   --  Geq plus a limb-difference is a strict value inequality.
   procedure Lemma_Neq_Lt (A, B : F)
     with Ghost,
          Pre  => Val (B) >= Val (A)
                  and then not (for all I in FI => A (I) = B (I)),
          Post => Val (A) < Val (B)
   is
   begin
      if Val (A) = Val (B) then
         Lemma_Val_Inj (A, B);                     --  forces all limbs equal (contra)
      end if;
   end Lemma_Neq_Lt;

   --  y^2 == x^3 - 3x + b  (mod p), with x,y < p (affine).
   function On_Curve (Qx, Qy : F) return Boolean
     with Post => (if On_Curve'Result
                   then Val (Qx) < Val (P_Mod) and then Val (Qy) < Val (P_Mod))
   is
      X3   : constant F := Mul_M (Mul_M (Qx, Qx, P_Mod), Qx, P_Mod);
      Lhs  : constant F := Mul_M (Qy, Qy, P_Mod);
      Rhs  : constant F :=
        Add_M (Sub_M (X3, Mul3 (Qx, P_Mod), P_Mod), B_Crv, P_Mod);
      Result : constant Boolean :=
        Geq_F (P_Mod, Qx) and then not Eq (P_Mod, Qx)
        and then Geq_F (P_Mod, Qy) and then not Eq (P_Mod, Qy)
        and then Eq (Lhs, Rhs);
   begin
      if Result then
         Lemma_Neq_Lt (Qx, P_Mod);    --  P_Mod >= Qx and P_Mod /= Qx -> Qx < P_Mod
         Lemma_Neq_Lt (Qy, P_Mod);
      end if;
      return Result;
   end On_Curve;

   --  ---- the verification core --------------------------------------------

   --  1 <= V < N
   function In_1_N (V : F) return Boolean
     with Post => In_1_N'Result =
                    (Val (V) >= To_Bi (1) and then Val (V) < Val (N_Ord))
   is
   begin
      Lemma_Is_Zero_Iff (V);
      Lemma_Val_Up_Bound (V, 8);          --  Val(V) >= 0
      return not Is_Zero (V) and then not Geq_F (V, N_Ord);
   end In_1_N;

   function Verify_Core
     (Qx, Qy, R_Sig, S_Sig, E : F) return Boolean
   is
   begin
      if not In_1_N (R_Sig) or else not In_1_N (S_Sig) then
         return False;
      end if;
      if not On_Curve (Qx, Qy) then
         return False;
      end if;
      declare
         Q  : constant Point := (X => Qx, Y => Qy, Z => One_F);
         W  : constant F := Inv_M (S_Sig, N_Ord);              --  s^-1 mod n
         Z  : constant F := Mod_F (E, N_Ord);                  --  e mod n
         U1 : constant F := Mul_M (Z, W, N_Ord);
         U2 : constant F := Mul_M (R_Sig, W, N_Ord);
         Pt : constant Point :=
           Add (Scalar_Mul (U1, (X => G_X, Y => G_Y, Z => One_F)),
                Scalar_Mul (U2, Q));
      begin
         if Is_Inf (Pt) then
            return False;
         end if;
         declare
            Vx : constant F := Mod_F (Affine_X (Pt), N_Ord);   --  x mod n
         begin
            return Eq (Vx, R_Sig);
         end;
      end;
   end Verify_Core;

   --  ---- public entry points ----------------------------------------------

   function Verify_SHA256
     (Qx, Qy, R, S, Message : Byte_Array) return Boolean
   is
      H : Byte_Array (1 .. 32);
   begin
      SPARK.Crypto.SHA2.SHA256 (Message, H);
      return Verify_Core (Load32 (Qx), Load32 (Qy),
                          Load32 (R), Load32 (S), Load32 (H));
   end Verify_SHA256;

   --  Read one DER INTEGER at Idx into a field element; advance Idx.  Sig is a
   --  1-based, <=150-octet local copy (see Verify_DER_SHA256), so all index
   --  arithmetic is small and provably in range.
   procedure Read_Int
     (Sig : Byte_Array; Idx : in out Natural; Val : out F; Ok : out Boolean)
     with Pre  => Sig'First = 1 and then Sig'Last in 1 .. 150
                  and then Idx in 1 .. Sig'Last,
          Post => Idx in 1 .. Sig'Last + 1
   is
      Len   : Natural;
      Start : Natural;
      Hi    : Natural;
   begin
      Val := (others => 0);
      Ok  := False;
      if Sig (Idx) /= 16#02# then
         return;
      end if;
      if Idx = Sig'Last then                       --  need a length octet
         return;
      end if;
      Len := Natural (Sig (Idx + 1));
      Start := Idx + 2;
      if Len = 0 or else Len > 33 then
         return;
      end if;
      if Start > Sig'Last then
         return;
      end if;
      if Len > Sig'Last - Start + 1 then
         return;
      end if;
      Hi := Start + Len - 1;                        --  last content octet
      --  strip a single leading 0x00 (sign byte) if present
      if Sig (Start) = 16#00# then
         Start := Start + 1;
      end if;
      if Hi < Start or else Hi - Start + 1 > 32 then
         return;
      end if;
      Val := Load32 (Sig (Start .. Hi));
      Idx := Hi + 1;
      Ok  := True;
   end Read_Int;

   function Verify_DER_SHA256
     (Pub, Sig, Message : Byte_Array) return Boolean
   is
      SS    : constant Byte_Array (1 .. Sig'Length) := Sig;  --  1-based copy
      Idx   : Natural;
      R_Sig : F;
      S_Sig : F;
      Ok    : Boolean;
   begin
      if Pub (Pub'First) /= 16#04# then
         return False;
      end if;
      --  SEQUENCE header; the outer length is not needed (we walk the TLVs).
      Idx := 1;
      if SS (Idx) /= 16#30# then
         return False;
      end if;
      if Idx = SS'Last then
         return False;
      end if;
      Idx := Idx + 1;
      if SS (Idx) = 16#81# then                     --  one-octet long form
         if Idx = SS'Last then
            return False;
         end if;
         Idx := Idx + 1;
      end if;
      if Idx = SS'Last then
         return False;
      end if;
      Idx := Idx + 1;
      Read_Int (SS, Idx, R_Sig, Ok);
      if not Ok or else Idx > SS'Last then
         return False;
      end if;
      Read_Int (SS, Idx, S_Sig, Ok);
      if not Ok then
         return False;
      end if;

      declare
         H  : Byte_Array (1 .. 32);
         Qx : constant F := Load32 (Pub (Pub'First + 1 .. Pub'First + 32));
         Qy : constant F := Load32 (Pub (Pub'First + 33 .. Pub'First + 64));
      begin
         SPARK.Crypto.SHA2.SHA256 (Message, H);
         return Verify_Core (Qx, Qy, R_Sig, S_Sig, Load32 (H));
      end;
   end Verify_DER_SHA256;

end SPARK.Crypto.ECDSA_P256;
