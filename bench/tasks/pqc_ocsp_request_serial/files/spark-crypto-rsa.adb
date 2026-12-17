with Interfaces;          use Interfaces;
with SPARK.Crypto.SHA2;
with Ada.Numerics.Big_Numbers.Big_Integers;

package body SPARK.Crypto.RSA
  with SPARK_Mode => On
is
   use type Byte;

   subtype U32 is Unsigned_32;
   subtype U64 is Unsigned_64;

   Limbs : constant := Max_Modulus_Bytes / 4;          --  128 (4096-bit)

   subtype Limb_Index  is Natural range 0 .. Limbs - 1;
   subtype DLimb_Index is Natural range 0 .. 2 * Limbs - 1;

   type BN  is array (Limb_Index)  of U32;             --  < 2**(Limbs*32)
   type DBN is array (DLimb_Index) of U32;             --  double width

   Mask32 : constant U64 := 16#FFFF_FFFF#;

   --  ====================================================================
   --  Ghost value model: limbs / big-endian octets <-> mathematical integers
   --  (Ada.Numerics.Big_Numbers.Big_Integers, the same idiom as Curve25519).
   --  A reviewer reads these against RFC 8017 directly: a BN is the radix-2**32
   --  little-endian integer sum_i X(i)*2**(32 i); BE_Val is OS2IP (RFC 8017
   --  Section 4.2), the big-endian octet-string-to-integer primitive.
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

   --  Integer value of the low M limbs of a single-width number (radix 2**32).
   function Val_Up (X : BN; M : Natural) return Big.Big_Integer
     is (if M = 0 then Big.To_Big_Integer (0)
         else Val_Up (X, M - 1) + To_Bi (Long_Long_Integer (X (M - 1)))
                                  * Pw2 (32 * (M - 1)))
     with Ghost, Pre => M <= Limbs, Subprogram_Variant => (Decreases => M);

   function Val (X : BN) return Big.Big_Integer is (Val_Up (X, Limbs)) with Ghost;

   --  Integer value of the low M limbs of a double-width number.
   function DVal_Up (X : DBN; M : Natural) return Big.Big_Integer
     is (if M = 0 then Big.To_Big_Integer (0)
         else DVal_Up (X, M - 1) + To_Bi (Long_Long_Integer (X (M - 1)))
                                   * Pw2 (32 * (M - 1)))
     with Ghost, Pre => M <= 2 * Limbs, Subprogram_Variant => (Decreases => M);

   function DVal (X : DBN) return Big.Big_Integer is (DVal_Up (X, 2 * Limbs))
     with Ghost;

   --  OS2IP (RFC 8017 Section 4.2): the integer of the big-endian octet string
   --  B, i.e. sum_{i} B(i) * 256**(B'Last - i).  BE_Up takes the first M octets
   --  (the most significant), folding MSB-first.
   function BE_Up (B : Byte_Array; M : Natural) return Big.Big_Integer
     is (if M = 0 then Big.To_Big_Integer (0)
         else BE_Up (B, M - 1) * 256
              + To_Bi (Long_Long_Integer (B (B'First + (M - 1)))))
     with Ghost, Pre => M <= B'Length, Subprogram_Variant => (Decreases => M);

   function BE_Val (B : Byte_Array) return Big.Big_Integer is (BE_Up (B, B'Length))
     with Ghost;

   --  Single- and double-width values agree on limbs they share (induction on M).
   procedure Lemma_DVal_Eq_Val (R : DBN; X : BN; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= Limbs
                  and then (for all I in 0 .. M - 1 => R (I) = X (I)),
          Post => DVal_Up (R, M) = Val_Up (X, M)
   is
   begin
      if M > 0 then
         Lemma_DVal_Eq_Val (R, X, M - 1);
      end if;
   end Lemma_DVal_Eq_Val;

   --  Limbs Limbs .. M-1 being zero do not change the double-width value.
   procedure Lemma_DVal_High_Zero (R : DBN; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M in Limbs .. 2 * Limbs
                  and then (for all I in Limbs .. M - 1 => R (I) = 0),
          Post => DVal_Up (R, M) = DVal_Up (R, Limbs)
   is
   begin
      if M > Limbs then
         Lemma_DVal_High_Zero (R, M - 1);
      end if;
   end Lemma_DVal_High_Zero;

   --  An all-zero double-width number has value 0 (induction on M).
   procedure Lemma_DVal_Zero (Z : DBN; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 2 * Limbs
                  and then (for all I in 0 .. M - 1 => Z (I) = 0),
          Post => DVal_Up (Z, M) = Big.To_Big_Integer (0)
   is
   begin
      if M > 0 then
         Lemma_DVal_Zero (Z, M - 1);
      end if;
   end Lemma_DVal_Zero;

   --  Two double-width numbers that agree on their low M limbs have equal low-M
   --  value (induction on M).
   procedure Lemma_DVal_Cong (P1, P2 : DBN; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 2 * Limbs
                  and then (for all I in 0 .. M - 1 => P1 (I) = P2 (I)),
          Post => DVal_Up (P1, M) = DVal_Up (P2, M)
   is
   begin
      if M > 0 then
         Lemma_DVal_Cong (P1, P2, M - 1);
      end if;
   end Lemma_DVal_Cong;

   --  Changing exactly the limb at Pos shifts the value by (delta) * 2**(32 Pos).
   procedure Lemma_DVal_Set (P1, P2 : DBN; Pos : DLimb_Index; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 2 * Limbs and then Pos < M
                  and then (for all I in 0 .. M - 1 =>
                              (if I /= Pos then P1 (I) = P2 (I))),
          Post => DVal_Up (P2, M)
                  = DVal_Up (P1, M)
                    + (To_Bi (Long_Long_Integer (P2 (Pos)))
                       - To_Bi (Long_Long_Integer (P1 (Pos)))) * Pw2 (32 * Pos)
   is
   begin
      if M = Pos + 1 then
         Lemma_DVal_Cong (P1, P2, Pos);    --  P1, P2 agree on 0 .. Pos-1
      else
         Lemma_DVal_Set (P1, P2, Pos, M - 1);
      end if;
   end Lemma_DVal_Set;

   --  2**(A+B) = 2**A * 2**B (induction on B).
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

   --  Ring distribution (the nonlinear step gnatprove does not do inline):
   --  W*(X+Y) = W*X + W*Y.
   procedure Lemma_Distrib2 (W, X, Y : Big.Big_Integer)
     with Ghost, Post => W * (X + Y) = W * X + W * Y
   is
   begin
      null;
   end Lemma_Distrib2;

   --  Ring reassociation/commutation: X*(Y*Z) = (X*Z)*Y.
   procedure Lemma_Reassoc (X, Y, Z : Big.Big_Integer)
     with Ghost, Post => X * (Y * Z) = (X * Z) * Y
   is
   begin
      null;
   end Lemma_Reassoc;

   --  Four-term ring distribution: W*(A-B-C+Dd) = W*A - W*B - W*C + W*Dd.
   procedure Lemma_Distrib4 (W, A, B, C, Dd : Big.Big_Integer)
     with Ghost,
          Post => W * (A - B - C + Dd) = W * A - W * B - W * C + W * Dd
   is
   begin
      null;
   end Lemma_Distrib4;

   --  One borrow-subtract column step as pure Big_Integer algebra: given the
   --  single-limb value step (Dnew), the previous invariant (Dprev), the limb
   --  identity (AI_v, from Lemma_Sub_Step) and the power split, derive the next
   --  invariant for the post-write value.  Dnew/Dprev = post-write / row-entry
   --  low values; the borrow-in term Bin_v cancels.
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

   --  Monotonicity of multiplication by a non-negative factor (the nonlinear
   --  step that starves in a large axiom context — confine it to a lemma).
   procedure Lemma_Mul_Mono (X, Y, Z : Big.Big_Integer)
     with Ghost,
          Pre  => X >= Y and then Z >= Big.To_Big_Integer (0),
          Post => X * Z >= Y * Z
   is
   begin
      null;
   end Lemma_Mul_Mono;

   --  One schoolbook column step, as pure Big_Integer algebra (so gnatprove's
   --  weak inline nonlinear reasoning is replaced by clean abstract terms +
   --  Distrib2).  Dp/De/Dagg are the column-entry / row-entry / post-write
   --  values; the Pre packages the single-limb value step (Dagg), the previous
   --  invariant, the carry-digit identity (Mul_Step), the Val_Up unfold, and the
   --  two power splits.  Post = the next invariant for the post-write value.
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
      Lemma_Distrib2 (Ai * PI, VBj, Bj * PJ);   --  Ai PI (VBj+Bj PJ)
      Lemma_Distrib2 (PIJ, Ai * Bj + Cold, -(Hi * P32));   --  (...)*PIJ split
      Lemma_Distrib2 (PIJ, Ai * Bj, Cold);
      pragma Assert (Hi * PIJ1 = Hi * P32 * PIJ);
      pragma Assert (Ai * VBj1 * PI = Ai * PI * VBj + Ai * PI * (Bj * PJ));
      pragma Assert (Ai * Bj * PIJ = Ai * PI * (Bj * PJ));
   end Lemma_Col_Value;

   --  2**32 as a Big_Integer literal (built from splits so the prover need not
   --  unfold Pw2 32 deep).
   procedure Lemma_Pw2_32
     with Ghost, Post => Pw2 (32) = To_Bi (16#1_0000_0000#)
   is
   begin
      Lemma_Pw2_Split (16, 16);   --  Pw2(32) = Pw2(16)*Pw2(16) = 65536**2
      Lemma_Pw2_Split (8, 8);     --  Pw2(16) = Pw2(8)*Pw2(8)   = 256**2
      Lemma_Pw2_Split (4, 4);     --  Pw2(8)  = Pw2(4)*Pw2(4)   = 16**2
   end Lemma_Pw2_32;

   --  The schoolbook column identity in Big_Integers: if the U64 accumulator
   --  splits as Lo + Hi*2**32 = P0 + A*B + Cin (no overflow), then the same holds
   --  over the integers.  (P0/A/B/Lo/Hi are limbs; Cin a carry < 2**32.)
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

   --  A U64 value that fits in 32 bits converts losslessly through U32 (the
   --  scalar U32<->U64 value bridge, confined to a lemma so its small VC does
   --  not have to compete with the whole-unit axiom context).
   procedure Lemma_U32_Of_U64 (C : U64)
     with Ghost,
          Pre  => C <= Mask32,
          Post => To_Bi (Long_Long_Integer (U32 (C)))
                  = To_Bi (Long_Long_Integer (C))
   is
   begin
      null;
   end Lemma_U32_Of_U64;

   --  ---- big-endian <-> limb conversions ---------------------------------
   --  (Load_BE / Store_BE are defined further down, just before Recover, so
   --  their functional postconditions Val(.)=BE_Val(.) / BE_Val(.)=Val(.) can
   --  use the byte-value model and value lemmas that follow.)

   function To_Wide (X : BN) return DBN
     with Post => DVal (To_Wide'Result) = Val (X)
   is
      R : DBN := (others => 0);
   begin
      for I in Limb_Index loop
         R (I) := X (I);
         pragma Loop_Invariant (for all J in 0 .. I => R (J) = X (J));
         pragma Loop_Invariant
           (for all J in I + 1 .. 2 * Limbs - 1 => R (J) = 0);
      end loop;
      Lemma_DVal_Eq_Val (R, X, Limbs);          --  DVal_Up(R,Limbs) = Val(X)
      Lemma_DVal_High_Zero (R, 2 * Limbs);      --  high limbs zero
      return R;
   end To_Wide;

   --  Value of the low Limbs limbs (the high half is discarded).
   function Low (X : DBN) return BN
     with Post => Val (Low'Result) = DVal_Up (X, Limbs)
   is
      R : BN := (others => 0);
   begin
      for I in Limb_Index loop
         R (I) := X (I);
         pragma Loop_Invariant (for all J in 0 .. I => R (J) = X (J));
      end loop;
      Lemma_DVal_Eq_Val (X, R, Limbs);   --  DVal_Up(X,Limbs) = Val(R) = Val(Low)
      return R;
   end Low;

   --  ---- big-number primitives -------------------------------------------

   --  Schoolbook product of two < 2**(Limbs*32) numbers (fits in 2*Limbs).
   --  Proved to compute the integer product:  DVal (Mul) = Val (A) * Val (B).
   function Mul (A, B : BN) return DBN
     with Post => DVal (Mul'Result) = Val (A) * Val (B)
   is
      P     : DBN := (others => 0);
      Carry : U64;
      Acc   : U64;
      De    : Big.Big_Integer with Ghost;   --  DVal of the current row-entry P
      Dp    : Big.Big_Integer with Ghost;   --  DVal of P just before a limb write
      Ppre  : DBN with Ghost;               --  P just before a limb write
   begin
      Lemma_DVal_Zero (P, 2 * Limbs);       --  DVal (initial P) = 0
      for I in Limb_Index loop
         Carry := 0;
         De    := DVal (P);                  --  row entry value (= P'Loop_Entry)
         pragma Assert (De = Val_Up (A, I) * Val (B));   --  outer invariant
         for J in Limb_Index loop
            Acc := U64 (P (I + J)) + U64 (A (I)) * U64 (B (J)) + Carry;
            declare
               Pold : constant U32 := P (I + J);   --  scalar (allowed)
               Cold : constant U64 := Carry;       --  scalar
               Lo   : constant U32 := U32 (Acc and Mask32);
               Hi   : constant U32 := U32 (Shift_Right (Acc, 32));
            begin
               pragma Assert (U64 (Lo) + U64 (Hi) * 16#1_0000_0000# = Acc);
               --  Establish the Big-Integer facts the column-step lemma needs,
               --  then let the lemma do the pure ring algebra.  The pre-write P is
               --  snapshotted (Ppre) so the post-write value relates to it by the
               --  element-wise Lemma_DVal_Set (no aggregate term to match).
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
               Ppre := P;             --  snapshot column-entry P
               Dp   := DVal (P);      --  = DVal (Ppre)
               P (I + J) := Lo;
               Carry     := U64 (Hi);
               Lemma_DVal_Set (Ppre, P, I + J, 2 * Limbs);  --  DVal(P)=Dp+(Lo-Pold)*..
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
              (for all K in I + J + 1 .. 2 * Limbs - 1 => P (K) = P'Loop_Entry (K));
            pragma Loop_Invariant
              (DVal (P)
               + To_Bi (Long_Long_Integer (Carry)) * Pw2 (32 * (I + J + 1))
               = De
                 + To_Bi (Long_Long_Integer (A (I))) * Val_Up (B, J + 1)
                   * Pw2 (32 * I));
         end loop;
         --  final carry lands in the (zero) limb I+Limbs (= 0 + Carry).
         pragma Assert (P (I + Limbs) = 0);
         Lemma_Pw2_Split (32 * I, 32 * Limbs);
         pragma Assert (32 * I + 32 * Limbs = 32 * (I + Limbs));
         pragma Assert (Val (B) = Val_Up (B, Limbs));
         --  inner-loop exit invariant (J = Limbs-1), with Val(B) = Val_Up(B,Limbs):
         pragma Assert
           (DVal (P)
            + To_Bi (Long_Long_Integer (Carry)) * Pw2 (32 * (I + Limbs))
            = De + To_Bi (Long_Long_Integer (A (I))) * Val (B) * Pw2 (32 * I));
         Ppre := P;
         Dp   := DVal (P);
         P (I + Limbs) := U32 ((U64 (P (I + Limbs)) + Carry) and Mask32);
         Lemma_DVal_Set (Ppre, P, I + Limbs, 2 * Limbs);
         pragma Assert (Ppre (I + Limbs) = 0);           --  pre-write limb was 0
         pragma Assert (P (I + Limbs) = U32 (Carry));    --  0 + Carry, Carry<=Mask32
         --  bridge the U32 limb to the U64 carry (confined lemma), then To_Bi.
         Lemma_U32_Of_U64 (Carry);
         pragma Assert
           (To_Bi (Long_Long_Integer (P (I + Limbs)))
            = To_Bi (Long_Long_Integer (Carry)));
         pragma Assert
           (To_Bi (Long_Long_Integer (Ppre (I + Limbs)))
            = To_Bi (Long_Long_Integer (0)));
         pragma Assert
           (DVal (P)
            = Dp
              + To_Bi (Long_Long_Integer (Carry)) * Pw2 (32 * (I + Limbs)));
         --  Dp + Carry*2^.. = De + A(I)*Val(B)*2^32I; De = Val_Up(A,I)*Val(B).
         pragma Assert
           (DVal (P)
            = De
              + To_Bi (Long_Long_Integer (A (I))) * Val (B) * Pw2 (32 * I));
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
           (for all K in I + 1 + Limbs .. 2 * Limbs - 1 => P (K) = 0);
      end loop;
      pragma Assert (DVal (P) = Val_Up (A, Limbs) * Val (B));   --  exit (I=Limbs-1)
      pragma Assert (Val (A) = Val_Up (A, Limbs));              --  definition of Val
      pragma Assert (DVal (P) = Val (A) * Val (B));
      return P;
   end Mul;

   --  The low M limbs hold a value strictly below 2**(32*M) (induction on M:
   --  the new top limb is <= 2^32-1, the rest < 2^(32(M-1)) by hypothesis).
   procedure Lemma_DVal_Up_Bound (X : DBN; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 2 * Limbs,
          Post => DVal_Up (X, M) >= Big.To_Big_Integer (0)
                  and then DVal_Up (X, M) < Pw2 (32 * M)
   is
      P1 : Big.Big_Integer;   --  Pw2 (32*(M-1))
   begin
      if M = 0 then
         return;   --  DVal_Up (X,0) = 0 < 1 = Pw2 (0)
      end if;
      Lemma_DVal_Up_Bound (X, M - 1);          --  DVal_Up (X,M-1) < Pw2 (32(M-1))
      Lemma_Pw2_32;                            --  Pw2 (32) = 2^32
      Lemma_Pw2_Split (32, 32 * (M - 1));      --  Pw2 (32M) = Pw2(32)*Pw2(32(M-1))
      pragma Assert (32 + 32 * (M - 1) = 32 * M);
      P1 := Pw2 (32 * (M - 1));
      pragma Assert (Pw2 (32 * M) = Pw2 (32) * P1);
      pragma Assert (To_Bi (Long_Long_Integer (X (M - 1))) <= Pw2 (32) - 1);
      pragma Assert
        (To_Bi (Long_Long_Integer (X (M - 1))) * P1 <= (Pw2 (32) - 1) * P1);
      Lemma_Distrib2 (P1, Pw2 (32), -Big.To_Big_Integer (1));
      pragma Assert ((Pw2 (32) - 1) * P1 = Pw2 (32) * P1 - P1);
   end Lemma_DVal_Up_Bound;

   --  If A and B agree on limbs J .. M-1, their high parts contribute equally:
   --  DVal_Up(A,M) - DVal_Up(B,M) = DVal_Up(A,J) - DVal_Up(B,J) (induction on M).
   procedure Lemma_DVal_High_Eq (A, B : DBN; J, M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => J <= M and then M <= 2 * Limbs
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

   --  A >= B over the full double width — and this matches the integer order.
   function Geq (A, B : DBN) return Boolean
     with Post => Geq'Result = (DVal (A) >= DVal (B))
   is
   begin
      for I in reverse DLimb_Index loop
         if A (I) /= B (I) then
            --  high limbs (I+1 ..) agree, so the order is decided at limb I.
            Lemma_DVal_High_Eq (A, B, I + 1, 2 * Limbs);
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
               pragma Assert
                 (To_Bi (Long_Long_Integer (A (I)))
                  >= To_Bi (Long_Long_Integer (B (I))) + 1);
               Lemma_Mul_Mono
                 (To_Bi (Long_Long_Integer (A (I))),
                  To_Bi (Long_Long_Integer (B (I))) + 1, Pw2 (32 * I));
               Lemma_Distrib2
                 (Pw2 (32 * I), To_Bi (Long_Long_Integer (B (I))),
                  Big.To_Big_Integer (1));
               pragma Assert (DVal_Up (A, I + 1) > DVal_Up (B, I + 1));
               pragma Assert (DVal (A) > DVal (B));
            else
               pragma Assert
                 (To_Bi (Long_Long_Integer (B (I)))
                  >= To_Bi (Long_Long_Integer (A (I))) + 1);
               Lemma_Mul_Mono
                 (To_Bi (Long_Long_Integer (B (I))),
                  To_Bi (Long_Long_Integer (A (I))) + 1, Pw2 (32 * I));
               Lemma_Distrib2
                 (Pw2 (32 * I), To_Bi (Long_Long_Integer (A (I))),
                  Big.To_Big_Integer (1));
               pragma Assert (DVal_Up (B, I + 1) > DVal_Up (A, I + 1));
               pragma Assert (DVal (A) < DVal (B));
            end if;
            return A (I) > B (I);
         end if;
         pragma Loop_Invariant
           (for all K in I .. 2 * Limbs - 1 => A (K) = B (K));
      end loop;
      Lemma_DVal_High_Eq (A, B, 0, 2 * Limbs);
      pragma Assert (DVal (A) = DVal (B));
      return True;
   end Geq;

   --  Lift a non-wrapping borrow-subtract limb identity to the value model
   --  (cf. Lemma_Mul_Step): from the U64 equation to the Big_Integer one.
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

   --  One borrow-subtract limb step.  D is the wrapped 64-bit difference; its
   --  low 32 bits Lo and its sign bit Bout satisfy the integer identity
   --  Lo = Av - Bv - Bin + Bout*2^32, with Bout in {0,1}.  The bit-vector solver
   --  proves the non-wrapping U64 form; Lemma_Sub_Lift carries it to To_Bi.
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

   --  A := A - B.  Borrow-propagating subtraction; proved to realise integer
   --  subtraction on the value model (the final borrow must vanish since
   --  DVal(A) >= DVal(B)).
   procedure Sub (A : in out DBN; B : DBN)
     with Pre  => DVal (A) >= DVal (B),
          Post => DVal (A) = DVal (A)'Old - DVal (B)
   is
      A0     : constant DBN := A with Ghost;   --  entry snapshot (= A'Old)
      Borrow : U64 := 0;
      D      : U64;
      Bout   : U64;
      Bin    : U64;
      Av, Bv : U32;
      Apre   : DBN with Ghost;
      Dprev  : Big.Big_Integer with Ghost;   --  DVal_Up (A, I) at row entry
   begin
      for I in DLimb_Index loop
         pragma Assert (A (I) = A0 (I));   --  limb I untouched so far
         Dprev := DVal_Up (A, I);
         Av    := A (I);
         Bv    := B (I);
         Bin   := Borrow;
         --  capture the previous invariant in Bin terms (Borrow is reassigned):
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
           (for all K in I + 1 .. 2 * Limbs - 1 => A (K) = A0 (K));
         pragma Loop_Invariant
           (DVal_Up (A, I + 1)
            = DVal_Up (A0, I + 1) - DVal_Up (B, I + 1)
              + To_Bi (Long_Long_Integer (Borrow)) * Pw2 (32 * (I + 1)));
      end loop;
      Lemma_DVal_Up_Bound (A, 2 * Limbs);
      pragma Assert (Borrow = 0);   --  else DVal(A) >= 2^(64*Limbs), impossible
      pragma Assert (DVal (A) = DVal (A0) - DVal (B));
   end Sub;

   --  Lift a non-wrapping shift limb identity to the value model.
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

   --  One shift-left-by-1 limb step: NewA = (Aiv<<1) or Cin, Cout = Aiv>>31.
   --  Non-wrapping in 64 bits: NewA + Cout*2^32 = 2*Aiv + Cin.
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

   --  One shift column step as pure Big_Integer algebra: the carry-in term
   --  cancels against the previous invariant, leaving 2 * (low part of A0).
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

   --  A := A << 1.  Realises doubling modulo 2^(64*Limbs) on the value model
   --  (the top carry-out bit is discarded).  Callers that keep A small enough
   --  (e.g. Mod_DBN, where A < N) get exact doubling.
   procedure Shl1 (A : in out DBN)
     with Post => DVal (A) = (2 * DVal (A)'Old) mod Pw2 (2 * Limbs * 32)
   is
      A0    : constant DBN := A with Ghost;   --  entry snapshot (= A'Old)
      Carry : U32 := 0;
      Cin   : U32;
      Cout  : U32;
      Aiv   : U32;
      Apre  : DBN with Ghost;
      Dprev : Big.Big_Integer with Ghost;
   begin
      for I in DLimb_Index loop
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
           (for all K in I + 1 .. 2 * Limbs - 1 => A (K) = A0 (K));
         pragma Loop_Invariant
           (DVal_Up (A, I + 1)
            = 2 * DVal_Up (A0, I + 1)
              - To_Bi (Long_Long_Integer (Carry)) * Pw2 (32 * (I + 1)));
      end loop;
      --  DVal(A) = 2*DVal(A0) - Carry*2^(64Limbs) with 0 <= DVal(A) < 2^(64Limbs)
      --  and Carry in {0,1}: Carry is exactly the quotient bit, DVal(A) the
      --  remainder, so DVal(A) = (2*DVal(A0)) mod 2^(64Limbs).
      Lemma_DVal_Up_Bound (A, 2 * Limbs);
      pragma Assert
        (2 * DVal (A0)
         = DVal (A) + To_Bi (Long_Long_Integer (Carry)) * Pw2 (2 * Limbs * 32));
      pragma Assert
        (DVal (A) = (2 * DVal (A0)) mod Pw2 (2 * Limbs * 32));
   end Shl1;

   --  Bit I of T (0 = least significant); 0 when out of range.
   --  To_Bi commutes with integer division by 2 (the conversion preserves
   --  Euclidean division).
   procedure Lemma_Div2 (Y : U32)
     with Ghost,
          Post => To_Bi (Long_Long_Integer (Y / 2))
                  = To_Bi (Long_Long_Integer (Y)) / To_Bi (2)
   is
   begin
      null;
   end Lemma_Div2;

   --  Big-integer division composition: (A / C) / D = A / (C * D).  Proved by
   --  Euclidean uniqueness: writing A = Q1*C + r1 and Q1 = Q2*D + b gives
   --  A = Q2*(C*D) + (b*C + r1) with 0 <= b*C+r1 < C*D, so A/(C*D) = Q2.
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
      pragma Assert (R1 >= Big.To_Big_Integer (0) and then R1 < C);
      pragma Assert (Q1 = Q2 * D + Bb);
      pragma Assert (Bb >= Big.To_Big_Integer (0) and then Bb < D);
      Lemma_Distrib2 (C, Q2 * D, Bb);
      pragma Assert (C * Q2 * D = Q2 * M);       --  reassociate to Q2 * (C*D)
      pragma Assert (A = Q2 * M + Rmd);
      --  0 <= Rmd < M = C*D: Bb <= D-1 so Bb*C <= (D-1)*C = C*D - C, R1 < C.
      Lemma_Mul_Mono (D - To_Bi (1), Bb, C);
      Lemma_Distrib2 (C, D, -To_Bi (1));         --  C*(D-1) = C*D - C
      pragma Assert (Rmd >= Big.To_Big_Integer (0));
      pragma Assert (Rmd < M);
      pragma Assert (A / M = Q2);                --  Euclidean uniqueness
   end Lemma_Div_Compose_Gen;

   --  (A / C) / 2 = A / (C * 2) (the D = 2 instance, used by Lemma_Shr_Div).
   procedure Lemma_Div_Compose (A, C : Big.Big_Integer)
     with Ghost,
          Pre  => A >= Big.To_Big_Integer (0) and then C > Big.To_Big_Integer (0),
          Post => (A / C) / To_Bi (2) = A / (C * To_Bi (2))
   is
   begin
      Lemma_Div_Compose_Gen (A, C, To_Bi (2));
   end Lemma_Div_Compose;

   --  Division distributes over an exact multiple of the divisor:
   --  (Y + K*D) / D = Y / D + K.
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
      pragma Assert (R >= Big.To_Big_Integer (0) and then R < D);
      Lemma_Distrib2 (D, Q, K);                  --  D*(Q+K) = D*Q + D*K
      pragma Assert (Y + K * D = (Q + K) * D + R);
   end Lemma_Div_Add_Mult;

   --  A non-negative value below the divisor has quotient 0.
   procedure Lemma_Div_Small (Y, D : Big.Big_Integer)
     with Ghost,
          Pre  => Y >= Big.To_Big_Integer (0) and then Y < D,
          Post => Y / D = Big.To_Big_Integer (0)
   is
   begin
      null;
   end Lemma_Div_Small;

   --  A value congruent to 0 modulo D is an exact multiple of D.
   procedure Lemma_Mod_Zero_Exact (A, D : Big.Big_Integer)
     with Ghost,
          Pre  => A >= Big.To_Big_Integer (0) and then D > Big.To_Big_Integer (0)
                  and then A mod D = Big.To_Big_Integer (0),
          Post => A = (A / D) * D
   is
   begin
      null;
   end Lemma_Mod_Zero_Exact;

   --  The division-remainder identity (confined to a lemma so it is available
   --  in a small context, where the inline form would starve).
   procedure Lemma_DivMod_Id (X, D : Big.Big_Integer)
     with Ghost,
          Pre  => X >= Big.To_Big_Integer (0) and then D > Big.To_Big_Integer (0),
          Post => X = (X / D) * D + X mod D
   is
   begin
      null;
   end Lemma_DivMod_Id;

   --  An exact multiple of D is congruent to 0 modulo D.
   procedure Lemma_Mult_Mod_Zero (K, D : Big.Big_Integer)
     with Ghost,
          Pre  => K >= Big.To_Big_Integer (0) and then D > Big.To_Big_Integer (0),
          Post => (K * D) mod D = Big.To_Big_Integer (0)
   is
   begin
      Lemma_Div_Add_Mult (Big.To_Big_Integer (0), K, D);
      pragma Assert ((K * D) / D = K);
   end Lemma_Mult_Mod_Zero;

   --  The sum of two multiples of D is a multiple of D.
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

   --  Adding an even number does not change a value modulo 2.
   procedure Lemma_Mod2_Even (Z, K : Big.Big_Integer)
     with Ghost,
          Pre  => Z >= Big.To_Big_Integer (0) and then K >= Big.To_Big_Integer (0),
          Post => (Z + K * To_Bi (2)) mod To_Bi (2) = Z mod To_Bi (2)
   is
   begin
      Lemma_Div_Add_Mult (Z, K, To_Bi (2));   --  (Z + K*2)/2 = Z/2 + K
   end Lemma_Mod2_Even;

   --  Shift-right-by-1 is division by 2 on the value model.
   procedure Lemma_Shr1_Div2 (Y : U32)
     with Ghost,
          Post => To_Bi (Long_Long_Integer (Shift_Right (Y, 1)))
                  = To_Bi (Long_Long_Integer (Y)) / To_Bi (2)
   is
   begin
      pragma Assert (Shift_Right (Y, 1) = Y / 2);
      Lemma_Div2 (Y);
   end Lemma_Shr1_Div2;

   --  Shift-right-by-B is division by 2**B (induction on B): peel one shift,
   --  Shr(X,B) = Shr(Shr(X,B-1),1), and compose the divisions.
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
         Lemma_Shr_Div (X, B - 1);                          --  IH
         Lemma_Shr1_Div2 (Shift_Right (X, B - 1));
         Lemma_Div_Compose (To_Bi (Long_Long_Integer (X)), Pw2 (B - 1));
         pragma Assert (Pw2 (B) = Pw2 (B - 1) * To_Bi (2));
      end if;
   end Lemma_Shr_Div;

   --  To_Bi commutes with "and 1" = mod 2.
   procedure Lemma_Mod2 (Y : U32)
     with Ghost,
          Post => To_Bi (Long_Long_Integer (Y and 1))
                  = To_Bi (Long_Long_Integer (Y)) mod To_Bi (2)
   is
   begin
      pragma Assert ((Y and 1) = Y mod 2);
   end Lemma_Mod2;

   function Bit (T : DBN; I : Natural) return U32
     with Post => Bit'Result <= 1
                  and then Bit'Result =
                    (if I / 32 <= 2 * Limbs - 1
                     then (Shift_Right (T (I / 32), I mod 32) and 1) else 0)
   is
      L : constant Natural := I / 32;
      B : constant Natural := I mod 32;
   begin
      if L <= 2 * Limbs - 1 then
         return Shift_Right (T (L), B) and 1;
      else
         return 0;
      end if;
   end Bit;

   --  The scanned bit equals the corresponding bit of its limb on the value
   --  model: Bit(T,I) = (T(L) / 2**B) mod 2, with L = I/32, B = I mod 32.
   procedure Lemma_Bit_Limb (T : DBN; I : Natural)
     with Ghost,
          Pre  => I <= 2 * Limbs * 32 - 1,
          Post => To_Bi (Long_Long_Integer (Bit (T, I)))
                  = (To_Bi (Long_Long_Integer (T (I / 32))) / Pw2 (I mod 32))
                    mod To_Bi (2)
   is
      L : constant Natural := I / 32;
      B : constant Natural := I mod 32;
   begin
      pragma Assert (Bit (T, I) = (Shift_Right (T (L), B) and 1));
      Lemma_Mod2 (Shift_Right (T (L), B));
      Lemma_Shr_Div (T (L), B);
   end Lemma_Bit_Limb;

   --  The limbs J .. M-1 contribute a non-negative multiple of 2**(32*J) to the
   --  value (each term To_Bi(T(k))*2^(32k), k >= J, is such a multiple).
   procedure Lemma_DVal_High_Mult (T : DBN; J, M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => J <= M and then M <= 2 * Limbs,
          Post => DVal_Up (T, M) >= DVal_Up (T, J)
                  and then (DVal_Up (T, M) - DVal_Up (T, J)) mod Pw2 (32 * J)
                           = Big.To_Big_Integer (0)
   is
      Tm : Big.Big_Integer;   --  the top term To_Bi(T(M-1)) * 2^(32(M-1))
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

   --  The bit-B value of W = TL + Mm*2^32 equals that of TL, as pure
   --  Big_Integer algebra (Mm*2^32 contributes an even amount at bit B < 32):
   --  (W / 2^B) mod 2 = (TL / 2^B) mod 2.  Isolated from Lemma_Bit_Value so its
   --  context stays small (the inline version starves).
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
      Lemma_Reassoc (Mm, PB, P32mB);               --  Mm*P32 = (Mm*P32mB)*PB
      pragma Assert (W = TL + (Mm * P32mB) * PB);
      Lemma_Div_Add_Mult (TL, Mm * P32mB, PB);
      pragma Assert (W / PB = TL / PB + Mm * P32mB);
      Lemma_Reassoc (Mm, To_Bi (2), P31mB);        --  Mm*P32mB = (Mm*P31mB)*2
      pragma Assert (Mm * P32mB = (Mm * P31mB) * To_Bi (2));
      Lemma_Mod2_Even (TL / PB, Mm * P31mB);
   end Lemma_Bit_Final;

   --  The scanned bit equals the I-th bit of the value model: with L = I/32,
   --  B = I mod 32, bit B of limb L is bit I of DVal(T).  Lower limbs are
   --  < 2^(32L) (floor away under /2^I); higher limbs are a multiple of
   --  2^(32(L+1)), hence even at bit I < 32(L+1).
   procedure Lemma_Bit_Value (T : DBN; I : Natural)
     with Ghost,
          Pre  => I <= 2 * Limbs * 32 - 1,
          Post => To_Bi (Long_Long_Integer (Bit (T, I)))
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
      Lemma_Bit_Limb (T, I);                       --  To_Bi(Bit) = (TL/PB) mod 2
      Lemma_DVal_High_Mult (T, L + 1, 2 * Limbs);  --  HP >= 0, HP mod P32L1 = 0
      Lemma_DVal_Up_Bound (T, L);                  --  0 <= DVal_Up(T,L) < P32L
      Lemma_Pw2_Split (32 * L, 32);                --  Pw2(32(L+1)) = P32L*Pw2(32)
      pragma Assert (32 * L + 32 = 32 * (L + 1));
      Lemma_Pw2_Split (32 * L, B);                 --  Pw2(I) = P32L * PB
      Lemma_Pw2_Split (B, 32 - B);                 --  Pw2(32) = PB * Pw2(32-B)
      pragma Assert (B + (32 - B) = 32);
      pragma Assert (TL >= Big.To_Big_Integer (0));
      pragma Assert (HP >= Big.To_Big_Integer (0));
      pragma Assert (Mm >= Big.To_Big_Integer (0));      --  HP >= 0, Pw2 > 0
      pragma Assert (Mm * Pw2 (32) >= Big.To_Big_Integer (0));
      pragma Assert (Mm * Pw2 (32 - B) >= Big.To_Big_Integer (0));
      pragma Assert (Mm * Pw2 (31 - B) >= Big.To_Big_Integer (0));
      Lemma_DVal_Up_Bound (T, 2 * Limbs);          --  0 <= DVal(T)
      pragma Assert (DVal (T) = DVal_Up (T, 2 * Limbs));
      pragma Assert (DVal (T) >= Big.To_Big_Integer (0));
      pragma Assert (PB > Big.To_Big_Integer (0));
      pragma Assert (P32L > Big.To_Big_Integer (0));
      pragma Assert (Pw2 (32 * (L + 1)) > Big.To_Big_Integer (0));
      pragma Assert
        (HP mod Pw2 (32 * (L + 1)) = Big.To_Big_Integer (0));

      --  HP = Mm * Pw2(32(L+1)) = (Mm * Pw2(32)) * P32L.
      Lemma_Mod_Zero_Exact (HP, Pw2 (32 * (L + 1)));
      pragma Assert (HP = Mm * Pw2 (32 * (L + 1)));
      pragma Assert (HP = Mm * (P32L * Pw2 (32)));
      Lemma_Reassoc (Mm, P32L, Pw2 (32));
      pragma Assert (HP = (Mm * Pw2 (32)) * P32L);
      --  DVal(T) = DVal_Up(T,L) + TL*P32L + HP = DVal_Up(T,L) + (TL+Mm*Pw2(32))*P32L
      pragma Assert (DVal_Up (T, L + 1) = DVal_Up (T, L) + TL * P32L);
      Lemma_Distrib2 (P32L, TL, Mm * Pw2 (32));
      pragma Assert
        (DVal (T) = DVal_Up (T, L) + (TL + Mm * Pw2 (32)) * P32L);
      Lemma_Div_Add_Mult (DVal_Up (T, L), TL + Mm * Pw2 (32), P32L);
      Lemma_Div_Small (DVal_Up (T, L), P32L);
      pragma Assert (W = TL + Mm * Pw2 (32));      --  W = DVal(T)/P32L

      --  DVal(T)/Pw2(I) = (DVal(T)/P32L)/PB = W/PB.
      Lemma_Div_Compose_Gen (DVal (T), P32L, PB);
      pragma Assert (DVal (T) / Pw2 (I) = W / PB);

      --  (W/PB) mod 2 = (TL/PB) mod 2  (focused, with the two power splits).
      Lemma_Pw2_Split (1, 31 - B);                 --  Pw2(32-B) = 2 * Pw2(31-B)
      pragma Assert (1 + (31 - B) = 32 - B);
      pragma Assert (Pw2 (32) = PB * Pw2 (32 - B));
      pragma Assert (Pw2 (32 - B) = To_Bi (2) * Pw2 (31 - B));
      Lemma_Bit_Final (TL, Mm, Pw2 (32), PB, Pw2 (32 - B), Pw2 (31 - B));
      pragma Assert ((W / PB) mod To_Bi (2) = (TL / PB) mod To_Bi (2));
   end Lemma_Bit_Value;

   --  A value below the divisor is its own remainder.
   procedure Lemma_Mod_Small (X, D : Big.Big_Integer)
     with Ghost,
          Pre  => X >= Big.To_Big_Integer (0) and then X < D,
          Post => X mod D = X
   is
   begin
      null;
   end Lemma_Mod_Small;

   --  Adding a multiple of D does not change the remainder modulo D.
   procedure Lemma_Mod_Plus_Mult (X, K, D : Big.Big_Integer)
     with Ghost,
          Pre  => X >= Big.To_Big_Integer (0) and then K >= Big.To_Big_Integer (0)
                  and then D > Big.To_Big_Integer (0),
          Post => (X + K * D) mod D = X mod D
   is
   begin
      Lemma_Div_Add_Mult (X, K, D);   --  (X + K*D)/D = X/D + K
   end Lemma_Mod_Plus_Mult;

   --  One conditional subtraction realises the remainder when 0 <= S < 2N.
   procedure Lemma_Mod_Once (S, N : Big.Big_Integer)
     with Ghost,
          Pre  => S >= Big.To_Big_Integer (0) and then N > Big.To_Big_Integer (0)
                  and then S < N + N,
          Post => (if S >= N then S - N else S) = S mod N
   is
   begin
      if S >= N then
         Lemma_Mod_Small (S - N, N);            --  0 <= S-N < N
         Lemma_Mod_Plus_Mult (S - N, To_Bi (1), N);
         pragma Assert ((S - N) + N = S);
      else
         Lemma_Mod_Small (S, N);
      end if;
   end Lemma_Mod_Once;

   --  Bit decomposition of integer division: floor(X/2^I) = 2*floor(X/2^(I+1))
   --  + (floor(X/2^I) mod 2).
   procedure Lemma_Div_Bit (X : Big.Big_Integer; I : Natural)
     with Ghost,
          Pre  => X >= Big.To_Big_Integer (0) and then I <= 2 * Limbs * 32 - 1,
          Post => X / Pw2 (I)
                  = To_Bi (2) * (X / Pw2 (I + 1)) + (X / Pw2 (I)) mod To_Bi (2)
   is
   begin
      Lemma_Pw2_Split (I, 1);                    --  Pw2(I+1) = Pw2(I)*2
      pragma Assert (Pw2 (I + 1) = Pw2 (I) * To_Bi (2));
      Lemma_Div_Compose_Gen (X, Pw2 (I), To_Bi (2));
      pragma Assert (X / Pw2 (I + 1) = (X / Pw2 (I)) / To_Bi (2));
   end Lemma_Div_Bit;

   --  OR-ing a single bit into the (even) low limb adds it to the value.
   procedure Lemma_Or_Bit0 (R0, R1 : DBN; B : U32)
     with Ghost,
          Pre  => B <= 1 and then (R0 (0) and 1) = 0
                  and then R1 (0) = (R0 (0) or B)
                  and then (for all K in 1 .. 2 * Limbs - 1 => R1 (K) = R0 (K)),
          Post => DVal (R1) = DVal (R0) + To_Bi (Long_Long_Integer (B))
   is
   begin
      pragma Assert (R0 (0) <= 16#FFFF_FFFE#);       --  even (bit 0 clear)
      pragma Assert ((R0 (0) or B) = R0 (0) + B);   --  bit 0 clear, B <= 1
      pragma Assert (R1 (0) = R0 (0) + B);
      pragma Assert
        (Long_Long_Integer (R1 (0))
         = Long_Long_Integer (R0 (0)) + Long_Long_Integer (B));   --  no overflow
      Lemma_DVal_Set (R0, R1, 0, 2 * Limbs);
      pragma Assert (Pw2 (32 * 0) = To_Bi (1));
      pragma Assert
        (To_Bi (Long_Long_Integer (R1 (0)))
         - To_Bi (Long_Long_Integer (R0 (0)))
         = To_Bi (Long_Long_Integer (B)));
   end Lemma_Or_Bit0;

   --  An even value has a clear low bit in limb 0 (bit 0 of DVal = bit 0 of T(0)).
   procedure Lemma_Even_Limb0 (R : DBN)
     with Ghost,
          Pre  => DVal (R) mod To_Bi (2) = To_Bi (0),
          Post => (R (0) and 1) = 0
   is
   begin
      Lemma_Bit_Value (R, 0);                    --  To_Bi(Bit(R,0)) = DVal(R)/1 mod 2
      pragma Assert (Pw2 (0) = To_Bi (1));
      pragma Assert (DVal (R) / Pw2 (0) = DVal (R));
      pragma Assert (Bit (R, 0) = (R (0) and 1));   --  Bit Post at I=0
      pragma Assert (To_Bi (Long_Long_Integer (Bit (R, 0))) = To_Bi (0));
   end Lemma_Even_Limb0;

   --  A value below 2^(32*Limbs) has zero high limbs, so its low-Limbs value is
   --  the whole value (the high part is a non-negative multiple of 2^(32Limbs)
   --  that is itself < 2^(32Limbs), hence 0).
   procedure Lemma_DVal_Fits (R : DBN)
     with Ghost,
          Pre  => DVal (R) < Pw2 (32 * Limbs),
          Post => DVal_Up (R, Limbs) = DVal (R)
   is
      HP : constant Big.Big_Integer := DVal (R) - DVal_Up (R, Limbs);
   begin
      Lemma_DVal_High_Mult (R, Limbs, 2 * Limbs);
      Lemma_DVal_Up_Bound (R, Limbs);
      pragma Assert (DVal (R) = DVal_Up (R, 2 * Limbs));
      pragma Assert (HP >= Big.To_Big_Integer (0));
      pragma Assert (HP < Pw2 (32 * Limbs));
      pragma Assert (HP mod Pw2 (32 * Limbs) = Big.To_Big_Integer (0));
      Lemma_Mod_Small (HP, Pw2 (32 * Limbs));
   end Lemma_DVal_Fits;

   --  Pw2 is monotone: A <= B => 2^A <= 2^B.
   procedure Lemma_Pw2_Mono (A, B : Natural)
     with Ghost,
          Pre  => A <= B and then B <= 2 ** 20,
          Post => Pw2 (A) <= Pw2 (B)
   is
   begin
      Lemma_Pw2_Split (A, B - A);   --  Pw2(B) = Pw2(A)*Pw2(B-A), Pw2(B-A) >= 1
   end Lemma_Pw2_Mono;

   --  The shared condition under which Mod_DBN is correct: a positive,
   --  Limbs-sized modulus whose argument's bits are fully scanned.
   function Mod_Cond (T, N : DBN; HiP : Natural) return Boolean
     is (DVal (N) > Big.To_Big_Integer (0)
         and then DVal (N) < Pw2 (32 * Limbs)
         and then DVal (T) < Pw2 (HiP + 1))
     with Ghost, Pre => HiP <= 2 * Limbs * 32 - 1;

   --  Base case (R = 0): R = floor(DVal(T)/2^(Hi+1)) mod N = 0.  The conditional
   --  reasoning lives inside this ghost procedure (SPARK forbids a ghost `if` in
   --  the non-ghost Mod_DBN body).
   procedure Prove_Base (T, N, R : DBN; HiP : Natural)
     with Ghost,
          Pre  => HiP <= 2 * Limbs * 32 - 1
                  and then (for all K in 0 .. 2 * Limbs - 1 => R (K) = 0),
          Post => (if Mod_Cond (T, N, HiP)
                   then DVal (R) = (DVal (T) / Pw2 (HiP + 1)) mod DVal (N)
                        and then DVal (R) < DVal (N))
   is
   begin
      if Mod_Cond (T, N, HiP) then
         Lemma_DVal_Up_Bound (T, 2 * Limbs);
         Lemma_DVal_Zero (R, 2 * Limbs);
         Lemma_Div_Small (DVal (T), Pw2 (HiP + 1));
         Lemma_Mod_Small (Big.To_Big_Integer (0), DVal (N));
      end if;
   end Prove_Base;

   --  Inductive step: from R = floor(DVal(T)/2^(I+1)) mod N, after one
   --  shift-and-subtract, R = floor(DVal(T)/2^I) mod N.  Rin/Rsh/Rar are R before
   --  Shl1 / after Shl1 / after the OR; the Geq/Sub outcome is supplied unconditionally.
   procedure Prove_Step
     (T, N, Rin, Rsh, Rar, R : DBN; BitI : U32; I, HiP : Natural)
     with Ghost,
          Pre  => I <= HiP and then HiP <= 2 * Limbs * 32 - 1
                  and then BitI = Bit (T, I)
                  and then DVal (Rsh) = (2 * DVal (Rin)) mod Pw2 (2 * Limbs * 32)
                  and then Rar (0) = (Rsh (0) or BitI)
                  and then (for all K in 1 .. 2 * Limbs - 1 => Rar (K) = Rsh (K))
                  and then DVal (R)
                           = (if DVal (Rar) >= DVal (N) then DVal (Rar) - DVal (N)
                              else DVal (Rar))
                  and then
                    (if Mod_Cond (T, N, HiP)
                     then DVal (Rin) = (DVal (T) / Pw2 (I + 1)) mod DVal (N)
                          and then DVal (Rin) < DVal (N)),
          Post => (if Mod_Cond (T, N, HiP)
                   then DVal (R) = (DVal (T) / Pw2 (I)) mod DVal (N)
                        and then DVal (R) < DVal (N))
   is
      Qx : Big.Big_Integer;
   begin
      if Mod_Cond (T, N, HiP) then
         Lemma_DVal_Up_Bound (T, 2 * Limbs);
         pragma Assert (DVal (Rin) = (DVal (T) / Pw2 (I + 1)) mod DVal (N));
         pragma Assert (DVal (Rin) < DVal (N));
         Qx := (DVal (T) / Pw2 (I + 1)) / DVal (N);
         Lemma_DVal_Up_Bound (Rin, 2 * Limbs);
         pragma Assert (DVal (T) / Pw2 (I + 1) >= Big.To_Big_Integer (0));
         pragma Assert (Qx >= Big.To_Big_Integer (0));
         --  Shl1 exact: DVal(Rsh) = 2*DVal(Rin) (< 2^(64Limbs)).
         Lemma_Pw2_Split (32 * Limbs, 1);
         pragma Assert (Pw2 (32 * Limbs + 1) = Pw2 (32 * Limbs) * To_Bi (2));
         pragma Assert (DVal (Rin) < Pw2 (32 * Limbs));
         pragma Assert (2 * DVal (Rin) < Pw2 (32 * Limbs + 1));
         Lemma_Pw2_Mono (32 * Limbs + 1, 2 * Limbs * 32);
         Lemma_Mod_Small (2 * DVal (Rin), Pw2 (2 * Limbs * 32));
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
           (DVal (T) / Pw2 (I + 1) = Qx * DVal (N) + DVal (Rin));
         Lemma_Distrib2 (To_Bi (2), Qx * DVal (N), DVal (Rin));
         Lemma_Reassoc (To_Bi (2), DVal (N), Qx);
         pragma Assert
           (DVal (T) / Pw2 (I) = DVal (Rar) + (To_Bi (2) * Qx) * DVal (N));
         Lemma_Mod_Plus_Mult (DVal (Rar), To_Bi (2) * Qx, DVal (N));
         pragma Assert (DVal (R) = (DVal (T) / Pw2 (I)) mod DVal (N));
      end if;
   end Prove_Step;

   --  Final: Result = Low(R) captures R (< N < 2^(32Limbs)); with the I=0
   --  invariant this is DVal(T) mod N.
   procedure Prove_Final (T, N, R : DBN; Result : BN; HiP : Natural)
     with Ghost,
          Pre  => HiP <= 2 * Limbs * 32 - 1
                  and then Val (Result) = DVal_Up (R, Limbs)
                  and then
                    (if Mod_Cond (T, N, HiP)
                     then DVal (R) = (DVal (T) / Pw2 (0)) mod DVal (N)
                          and then DVal (R) < DVal (N)),
          Post => (if Mod_Cond (T, N, HiP)
                   then Val (Result) = DVal (T) mod DVal (N))
   is
   begin
      if Mod_Cond (T, N, HiP) then
         Lemma_DVal_Fits (R);
         pragma Assert (DVal (T) / Pw2 (0) = DVal (T));
      end if;
   end Prove_Final;

   --  T mod N, scanning bits High_Bit .. 0.  Classic shift-and-subtract long
   --  division.  The correctness Post is conditional (no precondition, so callers
   --  keep their AoRTE) on Mod_Cond: a positive Limbs-sized modulus whose bits T
   --  are fully scanned -- the conditions a caller (Modexp) establishes to use it.
   function Mod_DBN (T : DBN; N : DBN; High_Bit : Natural) return BN
     with Post =>
       (if Mod_Cond (T, N,
              (if High_Bit <= 2 * Limbs * 32 - 1 then High_Bit
               else 2 * Limbs * 32 - 1))
        then Val (Mod_DBN'Result) = DVal (T) mod DVal (N))
   is
      R    : DBN := (others => 0);
      Hi   : constant Natural :=
        (if High_Bit <= 2 * Limbs * 32 - 1 then High_Bit else 2 * Limbs * 32 - 1);
      Rin  : DBN with Ghost;
      Rsh  : DBN with Ghost;
      Rar  : DBN with Ghost;
      BitI : U32;
      Res  : BN;
   begin
      Prove_Base (T, N, R, Hi);
      for I in reverse 0 .. Hi loop
         Rin := R;
         Shl1 (R);
         Rsh := R;
         BitI := Bit (T, I);
         R (0) := R (0) or BitI;
         Rar := R;
         if Geq (R, N) then
            Sub (R, N);
         end if;
         Prove_Step (T, N, Rin, Rsh, Rar, R, BitI, I, Hi);
         pragma Loop_Invariant
           (if Mod_Cond (T, N, Hi)
            then DVal (R) = (DVal (T) / Pw2 (I)) mod DVal (N)
                 and then DVal (R) < DVal (N));
      end loop;
      Res := Low (R);
      Prove_Final (T, N, R, Res, Hi);
      return Res;
   end Mod_DBN;

   --  The low M limbs of a single-width number hold a value below 2^(32M).
   procedure Lemma_Val_Up_Bound (X : BN; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= Limbs,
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

   --  Zero high limbs (K .. M-1) do not change the low-M value (induction on M).
   procedure Lemma_Val_High_Zero (X : BN; K, M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => K <= M and then M <= Limbs
                  and then (for all J in K .. M - 1 => X (J) = 0),
          Post => Val_Up (X, M) = Val_Up (X, K)
   is
   begin
      if M > K then
         Lemma_Val_High_Zero (X, K, M - 1);
      end if;
   end Lemma_Val_High_Zero;

   --  2^H as a Big_Integer = the U64 1 shifted left by H (induction on H).
   procedure Lemma_Pw2_Shl (H : Natural)
     with Ghost, Subprogram_Variant => (Decreases => H),
          Pre  => H <= 32,
          Post => To_Bi (Long_Long_Integer (Shift_Left (U64'(1), H))) = Pw2 (H)
   is
   begin
      if H > 0 then
         pragma Assert
           (Shift_Left (U64'(1), H) = 2 * Shift_Left (U64'(1), H - 1));
         Lemma_Pw2_Shl (H - 1);
      end if;
   end Lemma_Pw2_Shl;

   --  Highest set bit position + 1 (the bit length); 0 for zero.  Bit_Length is
   --  tight: Val(X) < 2^Bit_Length(X) (the bound Modexp needs for its modulus).
   function Bit_Length (X : BN) return Natural
     with Post => Bit_Length'Result <= Limbs * 32
                  and then Val (X) < Pw2 (Bit_Length'Result)
                  and then (if Bit_Length'Result > 0
                            then Val (X) > Big.To_Big_Integer (0))
   is
      Hb : Natural range 0 .. 32 := 0;
   begin
      for I in reverse Limb_Index loop
         if X (I) /= 0 then
            for B in 0 .. 31 loop
               if (Shift_Right (X (I), B) and 1) = 1 then
                  Hb := B + 1;
               end if;
               pragma Loop_Invariant (Hb <= B + 1);
               pragma Loop_Invariant
                 ((U64 (X (I)) and (Shift_Left (U64'(1), B + 1) - 1))
                  < Shift_Left (U64'(1), Hb));
            end loop;
            --  X(I) < 2^Hb (all bits above Hb-1 are clear).
            pragma Assert
              ((U64 (X (I)) and (Shift_Left (U64'(1), 32) - 1)) = U64 (X (I)));
            pragma Assert (U64 (X (I)) < Shift_Left (U64'(1), Hb));
            Lemma_Pw2_Shl (Hb);
            pragma Assert (To_Bi (Long_Long_Integer (X (I))) < Pw2 (Hb));
            --  high limbs (I+1 ..) are zero, so Val(X) = Val_Up(X, I+1).
            Lemma_Val_High_Zero (X, I + 1, Limbs);
            pragma Assert (Val (X) = Val_Up (X, I + 1));
            Lemma_Val_Up_Bound (X, I);
            Lemma_Pw2_Split (32 * I, Hb);
            pragma Assert (Pw2 (32 * I + Hb) = Pw2 (32 * I) * Pw2 (Hb));
            Lemma_Distrib2 (Pw2 (32 * I), Pw2 (Hb), -Big.To_Big_Integer (1));
            pragma Assert
              (To_Bi (Long_Long_Integer (X (I))) <= Pw2 (Hb) - To_Bi (1));
            Lemma_Mul_Mono
              (Pw2 (Hb) - To_Bi (1), To_Bi (Long_Long_Integer (X (I))),
               Pw2 (32 * I));
            pragma Assert (Val (X) < Pw2 (I * 32 + Hb));
            --  X(I) /= 0 contributes a strictly positive term.
            pragma Assert
              (To_Bi (Long_Long_Integer (X (I))) * Pw2 (32 * I)
               > Big.To_Big_Integer (0));
            pragma Assert (Val (X) > Big.To_Big_Integer (0));
            return I * 32 + Hb;
         end if;
         pragma Loop_Invariant
           (for all J in I .. Limbs - 1 => X (J) = 0);
      end loop;
      Lemma_Val_High_Zero (X, 0, Limbs);   --  all limbs zero -> Val(X) = 0
      return 0;
   end Bit_Length;

   --  Expand a product of two Euclidean decompositions:
   --  (Qa*N+Ra)*(Qb*N+Rb) = Ra*Rb + (Qa*Qb*N + Qa*Rb + Ra*Qb)*N.
   procedure Lemma_Prod_Decomp (Qa, Ra, Qb, Rb, N : Big.Big_Integer)
     with Ghost,
          Post => (Qa * N + Ra) * (Qb * N + Rb)
                  = Ra * Rb + (Qa * Qb * N + Qa * Rb + Ra * Qb) * N
   is
   begin
      null;
   end Lemma_Prod_Decomp;

   --  Modular multiplication: (A*B) mod N = ((A mod N)*(B mod N)) mod N.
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
      Lemma_Mul_Mono (Qa, Big.To_Big_Integer (0), Qb * N);   --  K >= 0 (all >= 0)
      pragma Assert (Ra >= Big.To_Big_Integer (0) and then Rb >= Big.To_Big_Integer (0));
      pragma Assert (Qa >= Big.To_Big_Integer (0) and then Qb >= Big.To_Big_Integer (0));
      pragma Assert (K >= Big.To_Big_Integer (0));
      Lemma_Mod_Plus_Mult (Ra * Rb, K, N);          --  (Ra*Rb + K*N) mod N = (Ra*Rb) mod N
   end Lemma_Mul_Mod;

   --  A ** E for a Big_Integer exponent E >= 0 (the RSA exponent may exceed
   --  Natural, so the built-in ** does not apply).  Recursive ghost model.
   function Big_Pow (A, E : Big.Big_Integer) return Big.Big_Integer
     is (if E <= Big.To_Big_Integer (0) then Big.To_Big_Integer (1)
         else A * Big_Pow (A, E - Big.To_Big_Integer (1)))
     with Ghost, Pre => E >= Big.To_Big_Integer (0),
          Subprogram_Variant => (Decreases => E);

   --  Big_Pow (A, M+K) = Big_Pow (A, M) * Big_Pow (A, K) (induction on K).
   procedure Lemma_Big_Pow_Add (A, M, K : Big.Big_Integer)
     with Ghost,
          Pre  => M >= Big.To_Big_Integer (0) and then K >= Big.To_Big_Integer (0),
          Subprogram_Variant => (Decreases => K),
          Post => Big_Pow (A, M + K) = Big_Pow (A, M) * Big_Pow (A, K)
   is
   begin
      if K > Big.To_Big_Integer (0) then
         Lemma_Big_Pow_Add (A, M, K - Big.To_Big_Integer (1));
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

   --  A non-negative base raised to a non-negative exponent is non-negative.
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

   --  Bit decomposition of a byte: floor(Bt/2^B) = 2*floor(Bt/2^(B+1)) + bit B.
   procedure Lemma_Byte_Bit (Bt : Byte; B : Natural)
     with Ghost, Pre => B <= 7,
          Post => To_Bi (Long_Long_Integer (Shift_Right (Bt, B)))
                  = To_Bi (2) * To_Bi (Long_Long_Integer (Shift_Right (Bt, B + 1)))
                    + To_Bi (Long_Long_Integer (Shift_Right (Bt, B) and 1))
   is
   begin
      pragma Assert
        (Shift_Right (Bt, B)
         = 2 * Shift_Right (Bt, B + 1) + (Shift_Right (Bt, B) and 1));
   end Lemma_Byte_Bit;

   --  Shifting a byte right by 8 (or more) yields 0; by 0 is the identity.
   procedure Lemma_Byte_Edge (Bt : Byte)
     with Ghost,
          Post => Shift_Right (Bt, 8) = 0 and then Shift_Right (Bt, 0) = Bt
   is
   begin
      null;
   end Lemma_Byte_Edge;

   --  Modular square step: Rv = G (mod N) implies Rv*Rv = G*G (mod N).
   procedure Lemma_Sq_Mod (Rv, G, N : Big.Big_Integer)
     with Ghost,
          Pre  => N > Big.To_Big_Integer (0)
                  and then Rv >= Big.To_Big_Integer (0)
                  and then G >= Big.To_Big_Integer (0)
                  and then Rv mod N = G mod N,
          Post => (Rv * Rv) mod N = (G * G) mod N
   is
   begin
      Lemma_Mul_Mod (Rv, Rv, N);
      Lemma_Mul_Mod (G, G, N);
   end Lemma_Sq_Mod;

   --  Modular multiply step: Rv = G (mod N) implies Rv*Bv = G*Bv (mod N).
   procedure Lemma_Mul_Step_Mod (Rv, G, Bv, N : Big.Big_Integer)
     with Ghost,
          Pre  => N > Big.To_Big_Integer (0)
                  and then Rv >= Big.To_Big_Integer (0)
                  and then G >= Big.To_Big_Integer (0)
                  and then Bv >= Big.To_Big_Integer (0)
                  and then Rv mod N = G mod N,
          Post => (Rv * Bv) mod N = (G * Bv) mod N
   is
   begin
      Lemma_Mul_Mod (Rv, Bv, N);
      Lemma_Mul_Mod (G, Bv, N);
   end Lemma_Mul_Step_Mod;

   --  0 <= A < B implies A*A < B*B.
   procedure Lemma_Sq_Bound (A, B : Big.Big_Integer)
     with Ghost,
          Pre  => A >= Big.To_Big_Integer (0) and then A < B,
          Post => A * A < B * B
   is
   begin
      pragma Assert ((B - A) * (B + A) = B * B - A * A);
      pragma Assert ((B - A) * (B + A) > Big.To_Big_Integer (0));
   end Lemma_Sq_Bound;

   --  0 <= A < C and 0 <= B < C implies A*B < C*C.
   procedure Lemma_Prod_Lt (A, B, C : Big.Big_Integer)
     with Ghost,
          Pre  => A >= Big.To_Big_Integer (0) and then B >= Big.To_Big_Integer (0)
                  and then A < C and then B < C,
          Post => A * B < C * C
   is
   begin
      pragma Assert (C * C - A * B = (C - A) * C + A * (C - B));
      pragma Assert ((C - A) * C > Big.To_Big_Integer (0));
      pragma Assert (A * (C - B) >= Big.To_Big_Integer (0));
   end Lemma_Prod_Lt;

   --  Base ** E mod N  (E big-endian, square-and-multiply, MSB first).  Realises
   --  RSAVP1: result = Base0 ^ BE_Val(E) mod N (Base0 already reduced, s < n).
   function Modexp (Base0 : BN; E : Byte_Array; N : BN) return BN
     with Pre  => Val (N) > Big.To_Big_Integer (0)
                  and then Val (Base0) < Val (N)
                  and then E'Length >= 1,
          Post => Val (Modexp'Result)
                  = Big_Pow (Val (Base0), BE_Val (E)) mod Val (N)
   is
      Nw       : constant DBN := To_Wide (N);
      Mod_Bits : constant Natural := Bit_Length (N);
      Hi       : constant Natural := 2 * Mod_Bits;
      CHi      : constant Natural :=        --  Hi as Mod_DBN caps it
        (if Hi <= 2 * Limbs * 32 - 1 then Hi else 2 * Limbs * 32 - 1);
      Base     : constant BN := Mod_DBN (To_Wide (Base0), Nw, Hi);
      R        : BN := (0 => 1, others => 0);
      Bitset   : Boolean;
      Bv       : constant Big.Big_Integer := Val (Base) with Ghost;
      Vn       : constant Big.Big_Integer := Val (N) with Ghost;
      Exp      : Big.Big_Integer := Big.To_Big_Integer (0) with Ghost;
      Pk       : Big.Big_Integer := Big.To_Big_Integer (0) with Ghost;
      Rold     : Big.Big_Integer with Ghost;   --  Val(R) before an op
      Gold     : Big.Big_Integer with Ghost;   --  Big_Pow(Bv, Exp) before an op
   begin
      --  Mod_Bits > 0 and Base = Base0 (Base0 < N <= 2^Mod_Bits, so reduced = self).
      Lemma_Val_Up_Bound (N, Limbs);
      Lemma_Val_Up_Bound (Base0, Limbs);
      pragma Assert (Vn < Pw2 (32 * Limbs));
      pragma Assert (Pw2 (0) = To_Bi (1));
      pragma Assert (Mod_Bits > 0);
      pragma Assert (Hi <= CHi + 1 and then Mod_Bits <= CHi + 1);
      Lemma_Pw2_Mono (Mod_Bits, CHi + 1);
      pragma Assert (Val (Base0) < Pw2 (Mod_Bits));
      pragma Assert (Val (Base0) < Pw2 (CHi + 1));
      pragma Assert (DVal (To_Wide (Base0)) = Val (Base0));
      pragma Assert (DVal (Nw) = Vn);
      pragma Assert (Mod_Cond (To_Wide (Base0), Nw, CHi));
      pragma Assert (Val (Base) = Val (Base0) mod Vn);
      Lemma_Mod_Small (Val (Base0), Vn);
      Lemma_Val_Up_Bound (Base, Limbs);     --  0 <= Val(Base) = Bv
      pragma Assert (Bv = Val (Base0));
      pragma Assert (Bv < Vn and then Bv >= Big.To_Big_Integer (0));
      --  R = 1: invariants hold (1 < 2^Mod_Bits; 1 mod N = Big_Pow(Bv,0) mod N).
      Lemma_Val_High_Zero (R, 1, Limbs);
      pragma Assert (Val (R) = Big.To_Big_Integer (1));
      pragma Assert (Big_Pow (Bv, Exp) = Big.To_Big_Integer (1));
      for K in E'Range loop
         Pk := Exp;
         pragma Assert (Pk = BE_Up (E, K - E'First));   --  byte-start accumulator
         for B in reverse 0 .. 7 loop
            --  square: R := Mul(R,R) mod N, R = Big_Pow(Bv, 2*Exp) (mod N).
            Lemma_Val_Up_Bound (R, Limbs);     --  0 <= Val(R)
            Rold := Val (R);
            Gold := Big_Pow (Bv, Exp);
            Lemma_Big_Pow_Nonneg (Bv, Exp);
            Lemma_Sq_Bound (Val (R), Pw2 (Mod_Bits));
            Lemma_Pw2_Split (Mod_Bits, Mod_Bits);
            Lemma_Pw2_Mono (Hi, CHi + 1);
            pragma Assert (Val (R) * Val (R) < Pw2 (CHi + 1));
            pragma Assert (Mod_Cond (Mul (R, R), Nw, CHi));
            R := Mod_DBN (Mul (R, R), Nw, Hi);
            pragma Assert (Val (R) = (Rold * Rold) mod Vn);
            pragma Assert (Val (R) < Vn);
            Lemma_Mod_Small (Val (R), Vn);
            Lemma_Sq_Mod (Rold, Gold, Vn);
            Lemma_Big_Pow_Sq (Bv, Exp);
            pragma Assert (Val (R) mod Vn = Big_Pow (Bv, 2 * Exp) mod Vn);
            Bitset := (Shift_Right (E (K), B) and 1) = 1;
            if Bitset then
               Rold := Val (R);
               Gold := Big_Pow (Bv, 2 * Exp);
               Lemma_Big_Pow_Nonneg (Bv, 2 * Exp);
               pragma Assert (Vn < Pw2 (Mod_Bits));
               pragma Assert (Val (R) < Pw2 (Mod_Bits));
               pragma Assert (Bv < Pw2 (Mod_Bits));
               Lemma_Prod_Lt (Val (R), Bv, Pw2 (Mod_Bits));
               Lemma_Pw2_Split (Mod_Bits, Mod_Bits);
               Lemma_Pw2_Mono (Hi, CHi + 1);
               pragma Assert (Val (R) * Bv < Pw2 (CHi + 1));
               pragma Assert (Mod_Cond (Mul (R, Base), Nw, CHi));
               R := Mod_DBN (Mul (R, Base), Nw, Hi);
               pragma Assert (Val (R) = (Rold * Bv) mod Vn);
               pragma Assert (Val (R) < Vn);
               Lemma_Mod_Small (Val (R), Vn);
               Lemma_Mul_Step_Mod (Rold, Gold, Bv, Vn);
               Lemma_Big_Pow_Add (Bv, 2 * Exp, Big.To_Big_Integer (1));
               pragma Assert (Big_Pow (Bv, Big.To_Big_Integer (1)) = Bv);
               pragma Assert
                 (Big_Pow (Bv, 2 * Exp + 1) = Big_Pow (Bv, 2 * Exp) * Bv);
               pragma Assert (Val (R) mod Vn = Big_Pow (Bv, 2 * Exp + 1) mod Vn);
               pragma Assert
                 (To_Bi (Long_Long_Integer (Shift_Right (E (K), B) and 1))
                  = Big.To_Big_Integer (1));
            else
               pragma Assert
                 (To_Bi (Long_Long_Integer (Shift_Right (E (K), B) and 1))
                  = Big.To_Big_Integer (0));
            end if;
            --  unify both branches: R = Big_Pow(Bv, 2*Exp + bit) (mod N).
            pragma Assert
              (Val (R) mod Vn
               = Big_Pow
                   (Bv,
                    2 * Exp
                    + To_Bi (Long_Long_Integer (Shift_Right (E (K), B) and 1)))
                 mod Vn);
            --  exponent accumulation: Exp := 2*Exp + bit B.
            Lemma_Byte_Edge (E (K));
            Lemma_Byte_Bit (E (K), B);
            Lemma_Pw2_Split (1, 7 - B);            --  Pw2(8-B) = 2 * Pw2(7-B)
            pragma Assert (Pw2 (1) = To_Bi (2));
            pragma Assert (Pw2 (8 - B) = To_Bi (2) * Pw2 (7 - B));
            pragma Assert
              (2 * (Pk * Pw2 (7 - B)) = Pk * Pw2 (8 - B));
            pragma Assert
              (2 * To_Bi (Long_Long_Integer (Shift_Right (E (K), B + 1)))
               + To_Bi (Long_Long_Integer (Shift_Right (E (K), B) and 1))
               = To_Bi (Long_Long_Integer (Shift_Right (E (K), B))));
            Exp := 2 * Exp
                   + To_Bi (Long_Long_Integer (Shift_Right (E (K), B) and 1));
            pragma Loop_Invariant (Val (R) < Pw2 (Mod_Bits));
            pragma Loop_Invariant (Val (R) < Vn);
            pragma Loop_Invariant (Val (R) >= Big.To_Big_Integer (0));
            pragma Loop_Invariant (Exp >= Big.To_Big_Integer (0));
            pragma Loop_Invariant (Val (R) mod Vn = Big_Pow (Bv, Exp) mod Vn);
            pragma Loop_Invariant
              (Exp = Pk * Pw2 (8 - B)
                     + To_Bi (Long_Long_Integer (Shift_Right (E (K), B))));
         end loop;
         --  end of byte K: Exp = 256*Pk + E(K) = BE_Up(E, K-E'First+1).
         pragma Assert (Pw2 (8) = To_Bi (256));
         pragma Loop_Invariant (Val (R) < Pw2 (Mod_Bits));
         pragma Loop_Invariant (Val (R) < Vn);
         pragma Loop_Invariant (Val (R) >= Big.To_Big_Integer (0));
         pragma Loop_Invariant (Exp >= Big.To_Big_Integer (0));
         pragma Loop_Invariant (Val (R) mod Vn = Big_Pow (Bv, Exp) mod Vn);
         pragma Loop_Invariant (Exp = BE_Up (E, K - E'First + 1));
      end loop;
      pragma Assert (Exp = BE_Val (E));
      Lemma_Mod_Small (Val (R), Vn);
      pragma Assert (Val (R) = Big_Pow (Bv, BE_Val (E)) mod Vn);
      return R;
   end Modexp;

   --  ---- hashing helpers --------------------------------------------------

   procedure Digest256 (M : Byte_Array; Out_H : out Byte_Array)
     with Pre  => M'Length <= 2 ** 28
                  and then Out_H'First = 1 and then Out_H'Last = 32,
          Post => (for all I in 0 .. 31 =>
                     Out_H (Out_H'First + I)
                     = SPARK.Crypto.SHA2.Sha256_Digest (M) (1 + I))
   is
   begin
      SPARK.Crypto.SHA2.SHA256 (M, Out_H);
   end Digest256;

   --  DigestInfo prefix for SHA-256 (RFC 8017 §9.2 note 1), 19 octets.
   DI_SHA256 : constant Byte_Array (1 .. 19) :=
     (16#30#, 16#31#, 16#30#, 16#0d#, 16#06#, 16#09#, 16#60#, 16#86#,
      16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#02#, 16#01#, 16#05#,
      16#00#, 16#04#, 16#20#);

   --  ======================================================================
   --  Byte-value model + big-endian <-> limb conversions (Load_BE / Store_BE).
   --  Byte_At (X, P) is octet P (0 = least significant) of the limb array;
   --  BVal_Up sums the low M octets with weight 256**p.  Lemma_Val_Eq_BVal
   --  proves this octet view equals the limb value Val (X) -- the bridge that
   --  lets the octet-moving Load_BE / Store_BE talk to the value model, hence
   --  to BE_Val (OS2IP).
   --  ======================================================================

   function Byte_At (X : BN; P : Natural) return U32
     is (Shift_Right (X (P / 4), (P mod 4) * 8) and 16#FF#)
     with Ghost, Pre => P <= 4 * Limbs - 1;

   function BVal_Up (X : BN; M : Natural) return Big.Big_Integer
     is (if M = 0 then Big.To_Big_Integer (0)
         else BVal_Up (X, M - 1)
              + To_Bi (Long_Long_Integer (Byte_At (X, M - 1)))
                * Pw2 (8 * (M - 1)))
     with Ghost, Pre => M <= 4 * Limbs, Subprogram_Variant => (Decreases => M);

   --  Pw2 at the byte boundaries, as concrete Big constants.
   procedure Lemma_Pw2_Bytes
     with Ghost,
          Post => Pw2 (8) = To_Bi (256)
                  and then Pw2 (16) = To_Bi (65536)
                  and then Pw2 (24) = To_Bi (16777216)
   is
   begin
      Lemma_Pw2_Split (4, 4);     --  Pw2(8)  = Pw2(4)*Pw2(4)   = 16*16
      Lemma_Pw2_Split (8, 8);     --  Pw2(16) = Pw2(8)*Pw2(8)   = 256*256
      Lemma_Pw2_Split (8, 16);    --  Pw2(24) = Pw2(8)*Pw2(16)  = 256*65536
   end Lemma_Pw2_Bytes;

   --  W*(A+B+C+D) = W*A + W*B + W*C + W*D.
   procedure Lemma_Distrib_4Add (W, A, B, C, D : Big.Big_Integer)
     with Ghost,
          Post => W * (A + B + C + D) = W * A + W * B + W * C + W * D
   is
   begin
      null;
   end Lemma_Distrib_4Add;

   --  Multiplication congruence: A = B => A*C = B*C.
   procedure Lemma_Mul_Cong (A, B, C : Big.Big_Integer)
     with Ghost, Pre => A = B, Post => A * C = B * C
   is
   begin
      null;
   end Lemma_Mul_Cong;

   --  No zero divisors: A >= 0, B > 0, A*B = 0 => A = 0.
   procedure Lemma_Prod_Zero (A, B : Big.Big_Integer)
     with Ghost,
          Pre  => A >= Big.To_Big_Integer (0)
                  and then B > Big.To_Big_Integer (0)
                  and then A * B = Big.To_Big_Integer (0),
          Post => A = Big.To_Big_Integer (0)
   is
   begin
      if A >= Big.To_Big_Integer (1) then
         Lemma_Mul_Mono (A, Big.To_Big_Integer (1), B);   --  A*B >= B > 0: absurd
      end if;
   end Lemma_Prod_Zero;

   --  One big-endian accumulation step:
   --  given 256*W = WP, (BEn*256 + Bi)*W = BEn*WP + Bi*W.
   procedure Lemma_BE_Step (BEn, Bi, W, WP : Big.Big_Integer)
     with Ghost,
          Pre  => Big.To_Big_Integer (256) * W = WP,
          Post => (BEn * 256 + Bi) * W = BEn * WP + Bi * W
   is
   begin
      Lemma_Distrib2 (W, BEn * 256, Bi);          --  (BEn*256+Bi)*W = BEn*256*W + Bi*W
      Lemma_Mul_Cong (Big.To_Big_Integer (256) * W, WP, BEn);  --  BEn*(256*W)=BEn*WP
   end Lemma_BE_Step;

   --  One limb is its four octets, little-endian.
   procedure Lemma_Limb_Bytes (X : BN; L : Limb_Index)
     with Ghost,
          Post => To_Bi (Long_Long_Integer (X (L)))
                  = To_Bi (Long_Long_Integer (Byte_At (X, 4 * L)))
                    + To_Bi (Long_Long_Integer (Byte_At (X, 4 * L + 1))) * Pw2 (8)
                    + To_Bi (Long_Long_Integer (Byte_At (X, 4 * L + 2))) * Pw2 (16)
                    + To_Bi (Long_Long_Integer (Byte_At (X, 4 * L + 3))) * Pw2 (24)
   is
      V  : constant U32 := X (L);
      B0 : constant U32 := V and 16#FF#;
      B1 : constant U32 := Shift_Right (V, 8) and 16#FF#;
      B2 : constant U32 := Shift_Right (V, 16) and 16#FF#;
      B3 : constant U32 := Shift_Right (V, 24) and 16#FF#;
   begin
      pragma Assert (Byte_At (X, 4 * L) = B0);
      pragma Assert (Byte_At (X, 4 * L + 1) = B1);
      pragma Assert (Byte_At (X, 4 * L + 2) = B2);
      pragma Assert (Byte_At (X, 4 * L + 3) = B3);
      --  little-endian reconstruction, no wrap (each term < 2^32, sum = V)
      pragma Assert
        (U64 (V) = U64 (B0) + U64 (B1) * 256 + U64 (B2) * 65536
                   + U64 (B3) * 16777216);
      Lemma_Pw2_Bytes;
   end Lemma_Limb_Bytes;

   --  The octet view equals the limb value: Val_Up(X,M) = BVal_Up(X, 4*M).
   procedure Lemma_Val_Eq_BVal (X : BN; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= Limbs,
          Post => Val_Up (X, M) = BVal_Up (X, 4 * M)
   is
   begin
      if M = 0 then
         return;
      end if;
      Lemma_Val_Eq_BVal (X, M - 1);             --  IH: Val_Up(M-1)=BVal_Up(4(M-1))
      Lemma_Limb_Bytes (X, M - 1);
      declare
         P0  : constant Natural := 4 * (M - 1);
         G   : constant Big.Big_Integer := Pw2 (32 * (M - 1));
         B0v : constant Big.Big_Integer :=
           To_Bi (Long_Long_Integer (Byte_At (X, P0)));
         B1v : constant Big.Big_Integer :=
           To_Bi (Long_Long_Integer (Byte_At (X, P0 + 1)));
         B2v : constant Big.Big_Integer :=
           To_Bi (Long_Long_Integer (Byte_At (X, P0 + 2)));
         B3v : constant Big.Big_Integer :=
           To_Bi (Long_Long_Integer (Byte_At (X, P0 + 3)));
      begin
         --  the four octets of limb M-1 unfold from BVal_Up(X, 4*M),
         --  one definitional step at a time (P0+4 = 4*M)
         pragma Assert (P0 + 4 = 4 * M);
         pragma Assert
           (BVal_Up (X, P0 + 1) = BVal_Up (X, P0) + B0v * Pw2 (8 * P0));
         pragma Assert
           (BVal_Up (X, P0 + 2) = BVal_Up (X, P0 + 1) + B1v * Pw2 (8 * (P0 + 1)));
         pragma Assert
           (BVal_Up (X, P0 + 3) = BVal_Up (X, P0 + 2) + B2v * Pw2 (8 * (P0 + 2)));
         pragma Assert
           (BVal_Up (X, 4 * M) = BVal_Up (X, P0 + 3) + B3v * Pw2 (8 * (P0 + 3)));
         pragma Assert
           (BVal_Up (X, 4 * M)
            = BVal_Up (X, P0)
              + B0v * Pw2 (8 * P0)       + B1v * Pw2 (8 * (P0 + 1))
              + B2v * Pw2 (8 * (P0 + 2)) + B3v * Pw2 (8 * (P0 + 3)));
         --  limb value as its four octets (Lemma_Limb_Bytes)
         pragma Assert
           (To_Bi (Long_Long_Integer (X (M - 1)))
            = B0v + B1v * Pw2 (8) + B2v * Pw2 (16) + B3v * Pw2 (24));
         --  factor Pw2(32(M-1)) = G out of the four weights
         Lemma_Pw2_Split (32 * (M - 1), 0);
         Lemma_Pw2_Split (32 * (M - 1), 8);
         Lemma_Pw2_Split (32 * (M - 1), 16);
         Lemma_Pw2_Split (32 * (M - 1), 24);
         pragma Assert (8 * P0 = 32 * (M - 1));
         pragma Assert (Pw2 (8 * P0) = G);
         pragma Assert (Pw2 (8 * (P0 + 1)) = G * Pw2 (8));
         pragma Assert (Pw2 (8 * (P0 + 2)) = G * Pw2 (16));
         pragma Assert (Pw2 (8 * (P0 + 3)) = G * Pw2 (24));
         --  distribute G over the limb's four octets ...
         Lemma_Distrib_4Add (G, B0v, B1v * Pw2 (8), B2v * Pw2 (16),
                             B3v * Pw2 (24));
         pragma Assert
           (To_Bi (Long_Long_Integer (X (M - 1))) * G
            = G * B0v + G * (B1v * Pw2 (8)) + G * (B2v * Pw2 (16))
              + G * (B3v * Pw2 (24)));
         --  ... then reassociate each octet weight (3-factor)
         Lemma_Reassoc (G, B1v, Pw2 (8));    --  G*(B1v*Pw2(8)) = (G*Pw2(8))*B1v
         Lemma_Reassoc (G, B2v, Pw2 (16));
         Lemma_Reassoc (G, B3v, Pw2 (24));
         pragma Assert (B0v * Pw2 (8 * P0)       = G * B0v);
         pragma Assert (B1v * Pw2 (8 * (P0 + 1)) = G * (B1v * Pw2 (8)));
         pragma Assert (B2v * Pw2 (8 * (P0 + 2)) = G * (B2v * Pw2 (16)));
         pragma Assert (B3v * Pw2 (8 * (P0 + 3)) = G * (B3v * Pw2 (24)));
         pragma Assert
           (To_Bi (Long_Long_Integer (X (M - 1))) * G
            = B0v * Pw2 (8 * P0)       + B1v * Pw2 (8 * (P0 + 1))
              + B2v * Pw2 (8 * (P0 + 2)) + B3v * Pw2 (8 * (P0 + 3)));
      end;
   end Lemma_Val_Eq_BVal;

   --  Limbs agreeing on 0..M-1 have the same low-M value.
   procedure Lemma_Val_Cong (P1, P2 : BN; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= Limbs
                  and then (for all I in 0 .. M - 1 => P1 (I) = P2 (I)),
          Post => Val_Up (P1, M) = Val_Up (P2, M)
   is
   begin
      if M > 0 then
         Lemma_Val_Cong (P1, P2, M - 1);
      end if;
   end Lemma_Val_Cong;

   --  Changing one limb shifts the value by delta * 2^(32*Pos).
   procedure Lemma_Val_Set (P1, P2 : BN; Pos : Limb_Index; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= Limbs and then Pos < M
                  and then (for all I in 0 .. M - 1 =>
                              (if I /= Pos then P1 (I) = P2 (I))),
          Post => Val_Up (P2, M)
                  = Val_Up (P1, M)
                    + (To_Bi (Long_Long_Integer (P2 (Pos)))
                       - To_Bi (Long_Long_Integer (P1 (Pos)))) * Pw2 (32 * Pos)
   is
   begin
      if M = Pos + 1 then
         Lemma_Val_Cong (P1, P2, Pos);     --  P1, P2 agree on 0 .. Pos-1
      else
         Lemma_Val_Set (P1, P2, Pos, M - 1);
      end if;
   end Lemma_Val_Set;

   --  0 <= BVal_Up(X,M) < 2^(8M).
   procedure Lemma_BVal_Up_Bound (X : BN; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 4 * Limbs,
          Post => BVal_Up (X, M) >= Big.To_Big_Integer (0)
                  and then BVal_Up (X, M) < Pw2 (8 * M)
   is
      P1 : Big.Big_Integer;
   begin
      if M = 0 then
         return;
      end if;
      Lemma_BVal_Up_Bound (X, M - 1);
      Lemma_Pw2_Bytes;                        --  Pw2(8) = 256
      Lemma_Pw2_Split (8, 8 * (M - 1));       --  Pw2(8M) = Pw2(8)*Pw2(8(M-1))
      pragma Assert (8 + 8 * (M - 1) = 8 * M);
      P1 := Pw2 (8 * (M - 1));
      pragma Assert (Pw2 (8 * M) = Pw2 (8) * P1);
      pragma Assert (Byte_At (X, M - 1) <= 255);
      pragma Assert (To_Bi (Long_Long_Integer (Byte_At (X, M - 1))) <= Pw2 (8) - 1);
      pragma Assert
        (To_Bi (Long_Long_Integer (Byte_At (X, M - 1))) * P1 <= (Pw2 (8) - 1) * P1);
      Lemma_Distrib2 (P1, Pw2 (8), -Big.To_Big_Integer (1));
      pragma Assert ((Pw2 (8) - 1) * P1 = Pw2 (8) * P1 - P1);
   end Lemma_BVal_Up_Bound;

   --  The low M octets are the value mod 2^(8M):
   --  BVal_Up(X, Top) mod 2^(8M) = BVal_Up(X, M) mod 2^(8M).
   procedure Lemma_BVal_Mod (X : BN; M, Top : Natural)
     with Ghost, Subprogram_Variant => (Decreases => Top),
          Pre  => M <= Top and then Top <= 4 * Limbs,
          Post => BVal_Up (X, Top) mod Pw2 (8 * M)
                  = BVal_Up (X, M) mod Pw2 (8 * M)
   is
   begin
      if Top = M then
         return;
      end if;
      Lemma_BVal_Mod (X, M, Top - 1);
      declare
         D   : constant Big.Big_Integer := Pw2 (8 * M);
         Bt  : constant Big.Big_Integer :=
           To_Bi (Long_Long_Integer (Byte_At (X, Top - 1)));
         Cof : constant Big.Big_Integer := Bt * Pw2 (8 * (Top - 1 - M));
      begin
         Lemma_BVal_Up_Bound (X, Top - 1);                    --  BVal(Top-1) >= 0
         Lemma_Pw2_Split (8 * M, 8 * (Top - 1 - M));
         pragma Assert (8 * M + 8 * (Top - 1 - M) = 8 * (Top - 1));
         pragma Assert (Pw2 (8 * (Top - 1)) = D * Pw2 (8 * (Top - 1 - M)));
         pragma Assert (Bt * Pw2 (8 * (Top - 1)) = Cof * D);
         pragma Assert
           (BVal_Up (X, Top) = BVal_Up (X, Top - 1) + Cof * D);
         Lemma_Mod_Plus_Mult (BVal_Up (X, Top - 1), Cof, D);
      end;
   end Lemma_BVal_Mod;

   --  BVal_Up one-step unfold (forces expansion at a derived index).
   procedure Lemma_BVal_Unfold (X : BN; M : Natural)
     with Ghost, Pre => M in 1 .. 4 * Limbs,
          Post => BVal_Up (X, M)
                  = BVal_Up (X, M - 1)
                    + To_Bi (Long_Long_Integer (Byte_At (X, M - 1)))
                      * Pw2 (8 * (M - 1))
   is
   begin
      null;
   end Lemma_BVal_Unfold;

   --  If the value is a multiple of 2^(8(Pos+1)) then octet Pos is 0.
   procedure Lemma_Slot_Empty (X : BN; Pos : Natural; K : Big.Big_Integer)
     with Ghost,
          Pre  => Pos <= 4 * Limbs - 1
                  and then K >= Big.To_Big_Integer (0)
                  and then Val (X) = K * Pw2 (8 * (Pos + 1)),
          Post => Byte_At (X, Pos) = 0
   is
      D : constant Big.Big_Integer := Pw2 (8 * (Pos + 1));
   begin
      Lemma_Val_Eq_BVal (X, Limbs);                  --  Val(X) = BVal_Up(X,4*Limbs)
      Lemma_BVal_Mod (X, Pos + 1, 4 * Limbs);        --  Val mod D = BVal(Pos+1) mod D
      Lemma_BVal_Up_Bound (X, Pos + 1);              --  BVal(Pos+1) < D
      Lemma_Mod_Small (BVal_Up (X, Pos + 1), D);     --  BVal(Pos+1) mod D = BVal(Pos+1)
      Lemma_Mod_Small (Big.To_Big_Integer (0), D);
      Lemma_Mod_Plus_Mult (Big.To_Big_Integer (0), K, D);   --  (0+K*D) mod D = 0
      pragma Assert (Val (X) mod D = Big.To_Big_Integer (0));
      pragma Assert (BVal_Up (X, Pos + 1) = Big.To_Big_Integer (0));
      --  BVal(Pos+1) = BVal(Pos) + Byte_At(X,Pos)*2^(8Pos), both nonneg => octet 0
      Lemma_BVal_Up_Bound (X, Pos);
      pragma Assert
        (Big.To_Big_Integer (0)
         = BVal_Up (X, Pos)
           + To_Bi (Long_Long_Integer (Byte_At (X, Pos))) * Pw2 (8 * Pos));
      pragma Assert
        (To_Bi (Long_Long_Integer (Byte_At (X, Pos))) * Pw2 (8 * Pos)
         = Big.To_Big_Integer (0));
      Lemma_Prod_Zero (To_Bi (Long_Long_Integer (Byte_At (X, Pos))),
                       Pw2 (8 * Pos));
      pragma Assert (Byte_At (X, Pos) = 0);
   end Lemma_Slot_Empty;

   --  Lift a U64 octet-insertion identity to Big (isolated, like Lemma_Mul_Step).
   --  P (= 2^Sh) is a plain U64 parameter so the To_Bi product homomorphism
   --  fires on a variable rather than on a symbolic shift expression.
   procedure Lemma_Or_Lift (Res, V1, Bv : U32; P : U64; Sh : Natural)
     with Ghost,
          Pre  => P <= 16#100_0000#
                  and then To_Bi (Long_Long_Integer (P)) = Pw2 (Sh)
                  and then U64 (Res) = U64 (V1) + U64 (Bv) * P,
          Post => To_Bi (Long_Long_Integer (Res))
                  = To_Bi (Long_Long_Integer (V1))
                    + To_Bi (Long_Long_Integer (Bv)) * Pw2 (Sh)
   is
   begin
      null;
   end Lemma_Or_Lift;

   --  OR-ing an octet into an empty slot adds Bv * 2^Sh to the limb value.
   procedure Lemma_Or_Slot (V1, Bv : U32; Sh : Natural)
     with Ghost,
          Pre  => Bv <= 255 and then Sh <= 24
                  and then (Shift_Right (V1, Sh) and 16#FF#) = 0,
          Post => To_Bi (Long_Long_Integer (V1 or Shift_Left (Bv, Sh)))
                  = To_Bi (Long_Long_Integer (V1))
                    + To_Bi (Long_Long_Integer (Bv)) * Pw2 (Sh)
   is
   begin
      --  disjoint bits: (V1 or (Bv<<Sh)) = V1 + Bv*2^Sh, no wrap (BV only)
      pragma Assert
        (U64 (V1 or Shift_Left (Bv, Sh))
         = U64 (V1) + U64 (Bv) * Shift_Left (U64'(1), Sh));
      Lemma_Pw2_Shl (Sh);                    --  To_Bi(1<<Sh) = Pw2(Sh)
      Lemma_Or_Lift (V1 or Shift_Left (Bv, Sh), V1, Bv,
                     Shift_Left (U64'(1), Sh), Sh);
   end Lemma_Or_Slot;

   --  OS2IP is nonnegative.
   procedure Lemma_BE_Up_Nonneg (B : Byte_Array; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= B'Length,
          Post => BE_Up (B, M) >= Big.To_Big_Integer (0)
   is
   begin
      if M > 0 then
         Lemma_BE_Up_Nonneg (B, M - 1);
      end if;
   end Lemma_BE_Up_Nonneg;

   --  OS2IP is bounded: 0 <= BE_Up(B, M) < 2^(8M).
   procedure Lemma_BE_Up_Bound (B : Byte_Array; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= B'Length and then M <= 4 * Limbs,
          Post => BE_Up (B, M) >= Big.To_Big_Integer (0)
                  and then BE_Up (B, M) < Pw2 (8 * M)
   is
      P1 : Big.Big_Integer;
   begin
      if M = 0 then
         return;
      end if;
      Lemma_BE_Up_Bound (B, M - 1);
      Lemma_Pw2_Bytes;                        --  Pw2(8) = 256
      Lemma_Pw2_Split (8, 8 * (M - 1));       --  Pw2(8M) = Pw2(8)*Pw2(8(M-1))
      pragma Assert (8 + 8 * (M - 1) = 8 * M);
      P1 := Pw2 (8 * (M - 1));
      pragma Assert (Pw2 (8 * M) = Pw2 (8) * P1);
      pragma Assert (BE_Up (B, M - 1) <= P1 - 1);
      Lemma_Mul_Mono (P1 - 1, BE_Up (B, M - 1), Big.To_Big_Integer (256));
      pragma Assert (BE_Up (B, M - 1) * 256 <= (P1 - 1) * 256);
      Lemma_Distrib2 (Big.To_Big_Integer (256), P1, -Big.To_Big_Integer (1));
   end Lemma_BE_Up_Bound;

   --  BE_Up reads only the first M octets: agreement there => equal value.
   procedure Lemma_BE_Up_Cong (R1, R2 : Byte_Array; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => R1'First = R2'First and then M <= R1'Length
                  and then M <= R2'Length
                  and then (for all J in 0 .. M - 1 =>
                              R1 (R1'First + J) = R2 (R2'First + J)),
          Post => BE_Up (R1, M) = BE_Up (R2, M)
   is
   begin
      if M > 0 then
         Lemma_BE_Up_Cong (R1, R2, M - 1);
      end if;
   end Lemma_BE_Up_Cong;

   --  Split OS2IP at position P: BE_Up(B,K) = BE_Up(B,P) * 2^(8(K-P)) + low,
   --  with 0 <= low < 2^(8(K-P)).  (The first P octets are the high part.)
   procedure Lemma_BE_Up_Div (B : Byte_Array; P, K : Natural)
     with Ghost, Subprogram_Variant => (Decreases => K),
          Pre  => P <= K and then K <= B'Length and then K <= 4 * Limbs,
          Post => BE_Up (B, K) >= BE_Up (B, P) * Pw2 (8 * (K - P))
                  and then BE_Up (B, K) - BE_Up (B, P) * Pw2 (8 * (K - P))
                           < Pw2 (8 * (K - P))
   is
   begin
      if K = P then
         return;                                  --  Pw2(0) = 1, difference 0
      end if;
      Lemma_BE_Up_Div (B, P, K - 1);
      declare
         D1 : constant Big.Big_Integer := Pw2 (8 * (K - 1 - P));
         D  : constant Big.Big_Integer := Pw2 (8 * (K - P));
         Bv : constant Big.Big_Integer :=
           To_Bi (Long_Long_Integer (B (B'First + (K - 1))));
         R1 : constant Big.Big_Integer := BE_Up (B, K - 1) - BE_Up (B, P) * D1;
      begin
         Lemma_Pw2_Bytes;
         Lemma_Pw2_Split (8, 8 * (K - 1 - P));
         pragma Assert (8 + 8 * (K - 1 - P) = 8 * (K - P));
         pragma Assert (D = Pw2 (8) * D1);
         pragma Assert (Bv <= Pw2 (8) - 1);
         pragma Assert (BE_Up (B, K) = BE_Up (B, K - 1) * 256 + Bv);
         pragma Assert
           (BE_Up (B, K) - BE_Up (B, P) * D = 256 * R1 + Bv);
      end;
   end Lemma_BE_Up_Div;

   --  OS2IP octet extraction: octet P (1-based, MSB first) of the K-octet
   --  big-endian value is (BE_Up(B,K) / 2^(8(K-P))) mod 256.
   procedure Lemma_BE_Octet (B : Byte_Array; P, K : Natural)
     with Ghost,
          Pre  => P in 1 .. K and then K <= B'Length and then K <= 4 * Limbs,
          Post => To_Bi (Long_Long_Integer (B (B'First + (P - 1))))
                  = (BE_Up (B, K) / Pw2 (8 * (K - P)))
                    mod Big.To_Big_Integer (256)
   is
      D  : constant Big.Big_Integer := Pw2 (8 * (K - P));
      Bp : constant Big.Big_Integer := BE_Up (B, P);
      Bv : constant Big.Big_Integer :=
        To_Bi (Long_Long_Integer (B (B'First + (P - 1))));
      R1 : constant Big.Big_Integer := BE_Up (B, K) - Bp * D;
   begin
      Lemma_BE_Up_Div (B, P, K);                   --  BE_Up(B,K) = Bp*D + R1, R1 in [0,D)
      Lemma_BE_Up_Nonneg (B, P);
      Lemma_BE_Up_Nonneg (B, P - 1);
      pragma Assert (BE_Up (B, K) = R1 + Bp * D);
      Lemma_Div_Add_Mult (R1, Bp, D);              --  (R1 + Bp*D)/D = R1/D + Bp
      Lemma_Div_Small (R1, D);                     --  R1/D = 0
      pragma Assert (BE_Up (B, K) / D = Bp);
      --  Bp mod 256 = octet P:  Bp = BE_Up(B,P-1)*256 + Bv
      pragma Assert (Bp = Bv + BE_Up (B, P - 1) * 256);
      Lemma_Mod_Plus_Mult (Bv, BE_Up (B, P - 1), Big.To_Big_Integer (256));
      Lemma_Mod_Small (Bv, Big.To_Big_Integer (256));
   end Lemma_BE_Octet;

   function Load_BE (B : Byte_Array) return BN
     with Pre  => B'Length <= Max_Modulus_Bytes,
          Post => Val (Load_BE'Result) = BE_Val (B)
   is
      X     : BN := (others => 0);
      X_Old : BN := (others => 0) with Ghost;
      Pos   : Natural;
      L     : Limb_Index;
      Sh    : Natural;
   begin
      Lemma_Val_High_Zero (X, 0, Limbs);               --  Val (X) = 0
      for I in B'Range loop
         Pos := B'Last - I;                            --  0 = least significant
         pragma Assert (Pos <= Max_Modulus_Bytes - 1);
         L  := Pos / 4;
         Sh := (Pos mod 4) * 8;
         --  pre-write state (previous end invariant): top (I-B'First) octets set
         pragma Assert
           (Val (X) = BE_Up (B, I - B'First) * Pw2 (8 * (Pos + 1)));
         Lemma_BE_Up_Nonneg (B, I - B'First);
         Lemma_Slot_Empty (X, Pos, BE_Up (B, I - B'First));   --  octet Pos is 0
         X_Old := X;
         X (L) := X (L) or Shift_Left (U32 (B (I)), Sh);
         Lemma_Or_Slot (X_Old (L), U32 (B (I)), Sh);
         Lemma_Val_Set (X_Old, X, L, Limbs);
         --  the limb gained octet B(I) at shift Sh (U32 conversion is value-preserving)
         pragma Assert (X (L) = (X_Old (L) or Shift_Left (U32 (B (I)), Sh)));
         pragma Assert
           (Long_Long_Integer (U32 (B (I))) = Long_Long_Integer (B (I)));
         pragma Assert
           (To_Bi (Long_Long_Integer (X (L)))
            - To_Bi (Long_Long_Integer (X_Old (L)))
            = To_Bi (Long_Long_Integer (B (I))) * Pw2 (Sh));
         --  Pw2(Sh)*Pw2(32L) = Pw2(8*Pos);  256*Pw2(8Pos) = Pw2(8(Pos+1))
         Lemma_Pw2_Split (Sh, 32 * L);
         pragma Assert (Sh + 32 * L = 8 * Pos);
         pragma Assert (Pw2 (Sh) * Pw2 (32 * L) = Pw2 (8 * Pos));
         Lemma_Pw2_Bytes;
         Lemma_Pw2_Split (8 * Pos, 8);
         pragma Assert (8 * Pos + 8 = 8 * (Pos + 1));
         pragma Assert (256 * Pw2 (8 * Pos) = Pw2 (8 * (Pos + 1)));
         --  value step: Val(X) = Val(X_Old) + B(I) * 2^(8*Pos)
         pragma Assert
           ((To_Bi (Long_Long_Integer (B (I))) * Pw2 (Sh)) * Pw2 (32 * L)
            = To_Bi (Long_Long_Integer (B (I))) * Pw2 (8 * Pos));
         pragma Assert                              --  Lemma_Val_Set, restated
           (Val (X)
            = Val (X_Old)
              + (To_Bi (Long_Long_Integer (X (L)))
                 - To_Bi (Long_Long_Integer (X_Old (L)))) * Pw2 (32 * L));
         Lemma_Mul_Cong                             --  delta * Pw2(32L), both sides
           (To_Bi (Long_Long_Integer (X (L)))
            - To_Bi (Long_Long_Integer (X_Old (L))),
            To_Bi (Long_Long_Integer (B (I))) * Pw2 (Sh),
            Pw2 (32 * L));
         pragma Assert                              --  delta * Pw2(32L) = B(I)*Pw2(8Pos)
           ((To_Bi (Long_Long_Integer (X (L)))
             - To_Bi (Long_Long_Integer (X_Old (L)))) * Pw2 (32 * L)
            = To_Bi (Long_Long_Integer (B (I))) * Pw2 (8 * Pos));
         pragma Assert
           (Val (X)
            = Val (X_Old)
              + To_Bi (Long_Long_Integer (B (I))) * Pw2 (8 * Pos));
         pragma Assert
           (Val (X_Old) = BE_Up (B, I - B'First) * Pw2 (8 * (Pos + 1)));
         --  BE_Up unfold: BE_Up(B, n+1) = BE_Up(B,n)*256 + B(B'First+n)
         pragma Assert
           (BE_Up (B, I - B'First + 1)
            = BE_Up (B, I - B'First) * 256
              + To_Bi (Long_Long_Integer (B (I))));
         Lemma_BE_Step (BE_Up (B, I - B'First),
                        To_Bi (Long_Long_Integer (B (I))),
                        Pw2 (8 * Pos), Pw2 (8 * (Pos + 1)));
         Lemma_Mul_Cong
           (BE_Up (B, I - B'First + 1),
            BE_Up (B, I - B'First) * 256 + To_Bi (Long_Long_Integer (B (I))),
            Pw2 (8 * Pos));
         pragma Assert
           (BE_Up (B, I - B'First + 1) * Pw2 (8 * Pos)
            = BE_Up (B, I - B'First) * Pw2 (8 * (Pos + 1))
              + To_Bi (Long_Long_Integer (B (I))) * Pw2 (8 * Pos));
         pragma Loop_Invariant
           (Val (X) = BE_Up (B, I - B'First + 1) * Pw2 (8 * (B'Last - I)));
      end loop;
      pragma Assert (Val (X) = BE_Up (B, B'Length));   --  I = B'Last, Pw2(0) = 1
      return X;
   end Load_BE;

   --  Serialize X as K big-endian octets into R (1-based, R'Last = K): I2OSP
   --  (RFC 8017 §4.1) of (Val(X) mod 256**K).  An out-parameter rather than a
   --  Byte_Array result, so the caller's buffer is filled directly with no
   --  secondary stack (Muen has none).
   procedure Store_BE (X : BN; K : Natural; R : out Byte_Array)
     with Pre  => K in 1 .. Max_Modulus_Bytes
                  and then R'First = 1 and then R'Last = K,
          Post => BE_Val (R) = Val (X) mod Pw2 (8 * K)
   is
      Pos   : Natural;
      L     : Limb_Index;
      Sh    : Natural;
      R_Old : Byte_Array (R'Range) := (others => 0) with Ghost;
   begin
      R := (others => 0);
      for Idx in 1 .. K loop
         Pos := K - Idx;                               --  Idx=1 -> most signif.
         pragma Assert (Pos <= Max_Modulus_Bytes - 1);
         L  := Pos / 4;
         Sh := (Pos mod 4) * 8;
         --  previous end invariant (Idx-1), available at body top via END placement
         pragma Assert
           (Pw2 (8 * (K - (Idx - 1))) * BE_Up (R, Idx - 1)
            = BVal_Up (X, K) - BVal_Up (X, K - (Idx - 1)));
         R_Old := R;
         Lemma_BE_Up_Cong (R, R_Old, Idx - 1);         --  R = R_Old here
         pragma Assert                                 --  IH carried onto the snapshot
           (Pw2 (8 * (K - (Idx - 1))) * BE_Up (R_Old, Idx - 1)
            = BVal_Up (X, K) - BVal_Up (X, K - (Idx - 1)));
         R (Idx) := Byte (Shift_Right (X (L), Sh) and 16#FF#);
         --  R(Idx) is octet Pos of X; the prefix R(1..Idx-1) is untouched
         pragma Assert (To_Bi (Long_Long_Integer (R (Idx)))
                        = To_Bi (Long_Long_Integer (Byte_At (X, Pos))));
         Lemma_BE_Up_Cong (R_Old, R, Idx - 1);         --  BE_Up(R,Idx-1) stable
         --  BE_Up unfold: BE_Up(R, Idx) = BE_Up(R, Idx-1)*256 + R(Idx)
         pragma Assert
           (BE_Up (R, Idx)
            = BE_Up (R, Idx - 1) * 256
              + To_Bi (Long_Long_Integer (Byte_At (X, Pos))));
         --  256*Pw2(8Pos) = Pw2(8(Pos+1)) = Pw2(8(K-Idx+1))
         Lemma_Pw2_Bytes;
         Lemma_Pw2_Split (8 * Pos, 8);
         pragma Assert (8 * Pos + 8 = 8 * (Pos + 1));
         pragma Assert (Pos + 1 = K - (Idx - 1));
         --  W*BE_Up(R,Idx) = BE_Up(R,Idx-1)*WP + octet*W  (Lemma_BE_Step)
         Lemma_BE_Step (BE_Up (R, Idx - 1),
                        To_Bi (Long_Long_Integer (Byte_At (X, Pos))),
                        Pw2 (8 * Pos), Pw2 (8 * (Pos + 1)));
         Lemma_Mul_Cong (BE_Up (R, Idx),
                         BE_Up (R, Idx - 1) * 256
                         + To_Bi (Long_Long_Integer (Byte_At (X, Pos))),
                         Pw2 (8 * Pos));
         --  BVal unfold: BVal_Up(X, Pos+1) = BVal_Up(X,Pos) + octet*W
         Lemma_BVal_Unfold (X, Pos + 1);
         --  IH transferred to post-write R (BE_Up(R,Idx-1) frame-stable via Cong)
         pragma Assert
           (Pw2 (8 * (K - (Idx - 1))) * BE_Up (R, Idx - 1)
            = BVal_Up (X, K) - BVal_Up (X, K - (Idx - 1)));
         --  assemble the new invariant
         pragma Assert (K - Idx = Pos);
         pragma Assert
           (Pw2 (8 * Pos) * BE_Up (R, Idx)
            = BE_Up (R, Idx - 1) * Pw2 (8 * (Pos + 1))
              + To_Bi (Long_Long_Integer (Byte_At (X, Pos))) * Pw2 (8 * Pos));
         pragma Assert
           (Pw2 (8 * (Pos + 1)) * BE_Up (R, Idx - 1)
            = BVal_Up (X, K) - BVal_Up (X, Pos + 1));
         pragma Loop_Invariant
           (Pw2 (8 * (K - Idx)) * BE_Up (R, Idx)
            = BVal_Up (X, K) - BVal_Up (X, K - Idx));
      end loop;
      --  Idx = K: Pw2(0)*BE_Up(R,K) = BVal_Up(X,K) - BVal_Up(X,0) = BVal_Up(X,K)
      pragma Assert (BE_Up (R, K) = BVal_Up (X, K));
      Lemma_Val_Eq_BVal (X, Limbs);                    --  Val(X) = BVal_Up(X,4Limbs)
      Lemma_BVal_Mod (X, K, 4 * Limbs);                --  Val mod 2^8K = BVal(X,K) mod ..
      Lemma_BVal_Up_Bound (X, K);                      --  BVal(X,K) < 2^8K
      Lemma_Mod_Small (BVal_Up (X, K), Pw2 (8 * K));
   end Store_BE;

   --  ---- the modular exponentiation common to both schemes ---------------

   --  Compute EM = (Sig ** E) mod N as K big-endian octets, rejecting a
   --  signature that is out of range.  K = N'Length.
   procedure Recover
     (N, E, Sig : Byte_Array; EM : out Byte_Array; Ok : out Boolean)
     with Pre  => N'Length in 1 .. Max_Modulus_Bytes
                  and then E'Length in 1 .. Max_Exponent_Bytes
                  and then Sig'Length = N'Length
                  and then EM'First = 1 and then EM'Last = N'Length,
          Post => (if Ok then
                     BE_Val (N) > Big.To_Big_Integer (0)
                     and then BE_Val (E) >= Big.To_Big_Integer (0)
                     and then BE_Val (Sig) < BE_Val (N)
                     and then BE_Val (EM)
                              = Big_Pow (BE_Val (Sig), BE_Val (E)) mod BE_Val (N))
   is
      Nbn : constant BN := Load_BE (N);            --  Val(Nbn) = BE_Val(N)
      Sbn : constant BN := Load_BE (Sig);          --  Val(Sbn) = BE_Val(Sig)
      M   : BN;
   begin
      EM := (others => 0);
      Lemma_BE_Up_Nonneg (E, E'Length);            --  BE_Val(E) >= 0
      if Bit_Length (Nbn) = 0 then
         Ok := False;
         return;
      end if;
      if Geq (To_Wide (Sbn), To_Wide (Nbn)) then       --  require s < n
         Ok := False;
         return;
      end if;
      --  guards established Val(Nbn) > 0 and Val(Sbn) < Val(Nbn)
      pragma Assert (Val (Nbn) = BE_Val (N) and then Val (Nbn) > Big.To_Big_Integer (0));
      pragma Assert (Val (Sbn) = BE_Val (Sig) and then Val (Sbn) < Val (Nbn));
      M := Modexp (Sbn, E, Nbn);
      --  M = s^e mod n; it is reduced, so it fits in N'Length octets
      pragma Assert
        (Val (M) = Big_Pow (Val (Sbn), BE_Val (E)) mod Val (Nbn));
      pragma Assert (Val (M) < Val (Nbn));
      Lemma_BE_Up_Bound (N, N'Length);                 --  BE_Val(N) < 2^(8*N'Length)
      pragma Assert (Val (M) < Pw2 (8 * N'Length));
      Store_BE (M, N'Length, EM);                       --  BE_Val(EM) = Val(M) mod ..
      Lemma_Mod_Small (Val (M), Pw2 (8 * N'Length));    --  .. = Val(M)
      Ok := True;
   end Recover;

   --  ======================================================================
   --  RSASSA-PKCS1-v1_5 verify (RFC 8017 §8.2.2 / §9.2)
   --  ======================================================================

   --  The EMSA-PKCS1-v1_5 encoding (RFC 8017 §9.2) of a 32-byte hash MHash in a
   --  K-octet block, octet by octet (1-based, MSB first):
   --    00 01 FF..FF 00 || DI_SHA256(19) || MHash(32)
   --  with PS_Len = K - 54 octets of FF.  This expression function IS the
   --  reference encoding a reviewer checks against §9.2.
   function EM_PKCS1_Octet (MHash : Byte_Array; K, I : Natural) return Byte
     is (if I = 1 then 16#00#
         elsif I = 2 then 16#01#
         elsif I <= K - 52 then 16#FF#
         elsif I = K - 51 then 16#00#
         elsif I <= K - 32 then DI_SHA256 (I - (K - 51))
         else MHash (MHash'First + (I - (K - 31))))
     with Ghost,
          Pre => MHash'Length = 32 and then K >= 3 + 51 + 8 and then I in 1 .. K;

   function EM_PKCS1_Spec (MHash : Byte_Array; K : Natural) return Byte_Array
     is (for I in 1 .. K => EM_PKCS1_Octet (MHash, K, I))
     with Ghost,
          Pre  => MHash'Length = 32 and then K >= 3 + 51 + 8,
          Post => EM_PKCS1_Spec'Result'First = 1
                  and then EM_PKCS1_Spec'Result'Last = K;

   --  The encoding depends on MHash only through its 32 octets.
   procedure Lemma_EM_Octet_Cong (M1, M2 : Byte_Array; K, I : Natural)
     with Ghost,
          Pre  => M1'Length = 32 and then M2'Length = 32
                  and then K >= 3 + 51 + 8 and then I in 1 .. K
                  and then (for all J in 0 .. 31 =>
                              M1 (M1'First + J) = M2 (M2'First + J)),
          Post => EM_PKCS1_Octet (M1, K, I) = EM_PKCS1_Octet (M2, K, I)
   is
   begin
      null;
   end Lemma_EM_Octet_Cong;

   function Verify_PKCS1_SHA256
     (N, E, Sig, Message : Byte_Array) return Boolean
     with Refined_Post =>
       (if Verify_PKCS1_SHA256'Result then
          N'Length >= 3 + 51 + 8
          and then BE_Val (N) > Big.To_Big_Integer (0)
          and then BE_Val (E) >= Big.To_Big_Integer (0)
          and then BE_Val (Sig) < BE_Val (N)
          and then Big_Pow (BE_Val (Sig), BE_Val (E)) mod BE_Val (N)
                   = BE_Val (EM_PKCS1_Spec
                               (SPARK.Crypto.SHA2.Sha256_Digest (Message),
                                N'Length)))
   is
      K     : constant Natural := N'Length;
      T_Len : constant Natural := 19 + 32;             --  DigestInfo + hash
      EM    : Byte_Array (1 .. K);
      Ok    : Boolean;
      MHash : Byte_Array (1 .. 32);
      Diff  : Byte := 0;
      PS_Len : Natural;
      P      : Natural;
   begin
      --  PS must be at least 8 octets: K >= 3 + T_Len + 8.
      if K < 3 + T_Len + 8 then
         return False;
      end if;
      Recover (N, E, Sig, EM, Ok);
      if not Ok then
         return False;
      end if;
      Digest256 (Message, MHash);

      PS_Len := K - 3 - T_Len;                          --  >= 8 here

      --  Expected: 00 01 FF*PS_Len 00 DI_SHA256 MHash.  Constant comparison.
      --  Invariant: (Diff = 0) => EM matches EM_PKCS1_Octet up to the high water.
      Diff := Diff or (EM (1) xor 16#00#);
      Diff := Diff or (EM (2) xor 16#01#);
      pragma Assert (EM_PKCS1_Octet (MHash, K, 1) = 16#00#);
      pragma Assert (EM_PKCS1_Octet (MHash, K, 2) = 16#01#);
      pragma Assert
        (if Diff = 0 then
           (for all J in 1 .. 2 => EM (J) = EM_PKCS1_Octet (MHash, K, J)));
      for I in 1 .. PS_Len loop
         Diff := Diff or (EM (2 + I) xor 16#FF#);
         pragma Assert (EM_PKCS1_Octet (MHash, K, 2 + I) = 16#FF#);
         pragma Loop_Invariant
           (if Diff = 0 then
              (for all J in 1 .. 2 + I => EM (J) = EM_PKCS1_Octet (MHash, K, J)));
      end loop;
      P := 2 + PS_Len;                                  --  last FF index
      Diff := Diff or (EM (P + 1) xor 16#00#);          --  the 00 separator
      pragma Assert (EM_PKCS1_Octet (MHash, K, P + 1) = 16#00#);   --  P+1 = K-51
      pragma Assert
        (if Diff = 0 then
           (for all J in 1 .. P + 1 => EM (J) = EM_PKCS1_Octet (MHash, K, J)));
      P := P + 1;                                       --  separator index
      for I in 1 .. 19 loop
         Diff := Diff or (EM (P + I) xor DI_SHA256 (I));
         pragma Assert (EM_PKCS1_Octet (MHash, K, P + I) = DI_SHA256 (I));
         pragma Loop_Invariant
           (if Diff = 0 then
              (for all J in 1 .. P + I => EM (J) = EM_PKCS1_Octet (MHash, K, J)));
      end loop;
      P := P + 19;
      for I in 1 .. 32 loop
         Diff := Diff or (EM (P + I) xor MHash (I));
         pragma Assert (EM_PKCS1_Octet (MHash, K, P + I) = MHash (I));
         pragma Loop_Invariant
           (if Diff = 0 then
              (for all J in 1 .. P + I => EM (J) = EM_PKCS1_Octet (MHash, K, J)));
      end loop;

      --  Diff = 0  =>  EM is the PKCS#1 v1.5 encoding of MHash = SHA256(Message)
      if Diff = 0 then
         pragma Assert
           (for all J in 1 .. K => EM (J) = EM_PKCS1_Octet (MHash, K, J));
         declare
            Dg : constant Byte_Array :=
              SPARK.Crypto.SHA2.Sha256_Digest (Message) with Ghost;
            Sp : constant Byte_Array := EM_PKCS1_Spec (Dg, K) with Ghost;
         begin
            for J in 1 .. K loop
               Lemma_EM_Octet_Cong (MHash, Dg, K, J);
               pragma Loop_Invariant (for all JJ in 1 .. J => EM (JJ) = Sp (JJ));
            end loop;
            Lemma_BE_Up_Cong (EM, Sp, K);            --  BE_Val(EM) = BE_Val(Sp)
         end;
      end if;

      return Diff = 0;
   end Verify_PKCS1_SHA256;

   --  ======================================================================
   --  RSASSA-PSS verify (RFC 8017 §8.1.2 / §9.1.2), SHA-256, sLen = 32
   --  ======================================================================

   --  MGF1 (RFC 8017 §B.2.1) ghost model.  Block C of the mask is
   --  SHA-256(Seed || I2OSP(C, 4)); octet I (1-based) lives in block (I-1)/32 at
   --  position (I-1) mod 32.  MGF1_In is the 36-octet hash input for counter C.
   function MGF1_In (Seed : Byte_Array; C : U32) return Byte_Array
     is (for K in 1 .. 36 =>
           (if K <= 32 then Seed (Seed'First + (K - 1))
            elsif K = 33 then Byte (Shift_Right (C, 24) and 16#FF#)
            elsif K = 34 then Byte (Shift_Right (C, 16) and 16#FF#)
            elsif K = 35 then Byte (Shift_Right (C, 8) and 16#FF#)
            else Byte (C and 16#FF#)))
     with Ghost,
          Pre  => Seed'Length = 32,
          Post => MGF1_In'Result'First = 1 and then MGF1_In'Result'Last = 36;

   function MGF1_Octet (Seed : Byte_Array; I : Natural) return Byte
     is (SPARK.Crypto.SHA2.Sha256_Digest
           (MGF1_In (Seed, U32 ((I - 1) / 32))) (1 + (I - 1) mod 32))
     with Ghost, Pre => Seed'Length = 32 and then I >= 1;

   --  MGF1 with SHA-256: fill Mask (1-based) with Mask'Length <= Max octets.
   procedure MGF1 (Seed : Byte_Array; Mask : out Byte_Array)
     with Pre  => Seed'First = 1 and then Seed'Last = 32
                  and then Mask'First = 1
                  and then Mask'Last in 1 .. Max_Modulus_Bytes,
          Post => (for all I in 1 .. Mask'Length =>
                     Mask (Mask'First + (I - 1)) = MGF1_Octet (Seed, I))
   is
      In_Buf : Byte_Array (1 .. 36) := (others => 0);   --  seed(32) || ctr(4)
      Block  : Byte_Array (1 .. 32);
      Off    : Natural := 0;                            --  octets filled so far
      Ctr    : U32 := 0;
      N      : Natural;
   begin
      Mask := (others => 0);
      for I in 1 .. 32 loop
         In_Buf (I) := Seed (I);
         pragma Loop_Invariant (for all J in 1 .. I => In_Buf (J) = Seed (J));
      end loop;
      while Off < Mask'Length loop
         pragma Loop_Variant (Increases => Off);
         pragma Loop_Invariant (Off <= Mask'Length);
         pragma Loop_Invariant (Off mod 32 = 0);
         pragma Loop_Invariant (Ctr = U32 (Off / 32));
         pragma Loop_Invariant (for all J in 1 .. 32 => In_Buf (J) = Seed (J));
         pragma Loop_Invariant
           (for all I in 1 .. Off =>
              Mask (Mask'First + (I - 1)) = MGF1_Octet (Seed, I));
         In_Buf (33) := Byte (Shift_Right (Ctr, 24) and 16#FF#);
         In_Buf (34) := Byte (Shift_Right (Ctr, 16) and 16#FF#);
         In_Buf (35) := Byte (Shift_Right (Ctr, 8) and 16#FF#);
         In_Buf (36) := Byte (Ctr and 16#FF#);
         --  In_Buf is now exactly MGF1_In(Seed, Ctr)
         SPARK.Crypto.SHA2.Sha256_Digest_Cong (In_Buf, MGF1_In (Seed, Ctr));
         SPARK.Crypto.SHA2.SHA256 (In_Buf, Block);
         pragma Assert
           (for all J in 1 .. 32 =>
              Block (J)
              = SPARK.Crypto.SHA2.Sha256_Digest (MGF1_In (Seed, Ctr)) (J));
         N := Mask'Length - Off;
         if N > 32 then
            N := 32;
         end if;
         for I in 1 .. N loop
            Mask (Mask'First + Off + I - 1) := Block (I);
            --  the freshly written octet is MGF1_Octet(Seed, Off+I)
            pragma Assert (MGF1_Octet (Seed, Off + I) = Block (I));
            pragma Loop_Invariant (Off + I <= Mask'Length);
            pragma Loop_Invariant
              (for all J in 1 .. Off + I =>
                 Mask (Mask'First + (J - 1)) = MGF1_Octet (Seed, J));
         end loop;
         Off := Off + N;
         exit when Ctr = U32'Last;
         Ctr := Ctr + 1;
      end loop;
   end MGF1;

   --  Octet P (1-based, MSB first) of the K-octet big-endian encoding of the
   --  integer R: its P-th base-256 digit.
   function Oct (R : Big.Big_Integer; K, P : Natural) return Byte
     is (Byte (LLI_Conv.From_Big_Integer
                 ((R / Pw2 (8 * (K - P))) mod Big.To_Big_Integer (256))))
     with Ghost,
          Pre => R >= Big.To_Big_Integer (0)
                 and then K <= 4 * Limbs and then P in 1 .. K;

   --  Each octet of a K-octet big-endian array is Oct of its integer value.
   --  (Recover gives BE_Val(EM) = s^e mod n, so the recovered EM's octets are a
   --  function of the recovered integer.)
   procedure Lemma_Oct_Of_EM (EM : Byte_Array; K, P : Natural)
     with Ghost,
          Pre  => EM'First = 1 and then EM'Last = K
                  and then K in 1 .. 4 * Limbs and then P in 1 .. K,
          Post => EM (P) = Oct (BE_Val (EM), K, P)
   is
      D  : constant Big.Big_Integer := Pw2 (8 * (K - P));
      Md : constant Big.Big_Integer :=
        (BE_Val (EM) / D) mod Big.To_Big_Integer (256);
   begin
      Lemma_BE_Up_Bound (EM, K);                  --  BE_Val(EM) >= 0
      Lemma_BE_Octet (EM, P, K);                  --  To_Bi(EM(P)) = (BE_Up(EM,K)/D) mod 256
      pragma Assert (To_Bi (Long_Long_Integer (Oct (BE_Val (EM), K, P))) = Md);
      pragma Assert (To_Bi (Long_Long_Integer (EM (P))) = Md);
   end Lemma_Oct_Of_EM;

   --  Size parameters of the PSS encoding, as functions of the modulus N
   --  (Em_Len / Top_Bits are body locals; the Refined_Post needs them as
   --  functions of the input).
   function Mod_Bits_Of (N : Byte_Array) return Natural
     is (Bit_Length (Load_BE (N)))
     with Ghost, Pre => N'Length <= Max_Modulus_Bytes;

   function EmLen_Of (N : Byte_Array) return Natural
     is ((Mod_Bits_Of (N) - 1 + 7) / 8)
     with Ghost,
          Pre => N'Length <= Max_Modulus_Bytes and then Mod_Bits_Of (N) >= 1;

   function TopBits_Of (N : Byte_Array) return Natural
     is (8 * EmLen_Of (N) - (Mod_Bits_Of (N) - 1))
     with Ghost,
          Pre => N'Length <= Max_Modulus_Bytes and then Mod_Bits_Of (N) >= 1;

   --  The 32-octet H field (the MGF1 seed) of the encoding of integer R.
   function PSS_H_Arr (R : Big.Big_Integer; K : Natural) return Byte_Array
     is (for I in 1 .. 32 => Oct (R, K, K - 33 + I))
     with Ghost,
          Pre  => R >= Big.To_Big_Integer (0) and then K in 33 .. 4 * Limbs,
          Post => PSS_H_Arr'Result'First = 1 and then PSS_H_Arr'Result'Last = 32;

   --  DB octet I (1-based) after the MGF1 unmask and the top-bit clear.
   function PSS_DB (R : Big.Big_Integer; K, Em_Len, Top_Bits, I : Natural)
                    return Byte
     is (if I = 1 and then Top_Bits > 0 then
           (Oct (R, K, (K - Em_Len) + 1) xor MGF1_Octet (PSS_H_Arr (R, K), 1))
             and Byte (Shift_Right (U32 (16#FF#), Top_Bits))
         else
           Oct (R, K, (K - Em_Len) + I) xor MGF1_Octet (PSS_H_Arr (R, K), I))
     with Ghost,
          Pre => R >= Big.To_Big_Integer (0) and then K in 33 .. 4 * Limbs
                 and then Em_Len in 66 .. K and then Top_Bits <= 7
                 and then I in 1 .. Em_Len - 33;

   --  M' = 00^8 || mHash(32) || salt(32);  salt octet J = DB octet (DB_L-32+J).
   function PSS_MPrime (R : Big.Big_Integer; MHash : Byte_Array;
                        K, Em_Len, Top_Bits : Natural) return Byte_Array
     is (for I in 1 .. 72 =>
           (if I <= 8 then 16#00#
            elsif I <= 40 then MHash (MHash'First + (I - 9))
            else PSS_DB (R, K, Em_Len, Top_Bits, (Em_Len - 65) + (I - 40))))
     with Ghost,
          Pre  => R >= Big.To_Big_Integer (0) and then K in 33 .. 4 * Limbs
                  and then Em_Len in 66 .. K and then Top_Bits <= 7
                  and then MHash'Length = 32,
          Post => PSS_MPrime'Result'First = 1
                  and then PSS_MPrime'Result'Last = 72;

   --  EMSA-PSS-VERIFY acceptance (RFC 8017 §9.1.2) over the encoding of R.
   function PSS_Valid (R : Big.Big_Integer; MHash : Byte_Array;
                       K, Em_Len, Top_Bits : Natural) return Boolean
     is (Oct (R, K, K) = 16#BC#
         and then (Top_Bits = 0
                   or else (Oct (R, K, (K - Em_Len) + 1)
                            and Byte (Shift_Left (U32 (16#FF#), 8 - Top_Bits)
                                      and 16#FF#))
                            = 16#00#)
         and then (for all I in 1 .. Em_Len - 66 =>
                     PSS_DB (R, K, Em_Len, Top_Bits, I) = 16#00#)
         and then PSS_DB (R, K, Em_Len, Top_Bits, Em_Len - 65) = 16#01#
         and then (for all I in 1 .. 32 =>
                     Oct (R, K, K - 33 + I)
                     = SPARK.Crypto.SHA2.Sha256_Digest
                         (PSS_MPrime (R, MHash, K, Em_Len, Top_Bits)) (I)))
     with Ghost,
          Pre => R >= Big.To_Big_Integer (0) and then K in 33 .. 4 * Limbs
                 and then Em_Len in 66 .. K and then Top_Bits <= 7
                 and then MHash'Length = 32;

   --  MGF1 depends on its seed only through the seed's 32 octets.
   procedure Lemma_MGF1_Octet_Cong (H1, H2 : Byte_Array; I : Natural)
     with Ghost,
          Pre  => H1'Length = 32 and then H2'Length = 32 and then I >= 1
                  and then (for all J in 0 .. 31 =>
                              H1 (H1'First + J) = H2 (H2'First + J)),
          Post => MGF1_Octet (H1, I) = MGF1_Octet (H2, I)
   is
      C : constant U32 := U32 ((I - 1) / 32);
   begin
      SPARK.Crypto.SHA2.Sha256_Digest_Cong (MGF1_In (H1, C), MGF1_In (H2, C));
   end Lemma_MGF1_Octet_Cong;

   function Verify_PSS_SHA256
     (N, E, Sig, Message : Byte_Array) return Boolean
     with Refined_Post =>
       (if Verify_PSS_SHA256'Result then
          Mod_Bits_Of (N) >= 1
          and then EmLen_Of (N) in 66 .. N'Length
          and then TopBits_Of (N) <= 7
          and then BE_Val (N) > Big.To_Big_Integer (0)
          and then BE_Val (E) >= Big.To_Big_Integer (0)
          and then BE_Val (Sig) < BE_Val (N)
          and then PSS_Valid
                     (Big_Pow (BE_Val (Sig), BE_Val (E)) mod BE_Val (N),
                      SPARK.Crypto.SHA2.Sha256_Digest (Message),
                      N'Length, EmLen_Of (N), TopBits_Of (N)))
   is
      K        : constant Natural := N'Length;
      H_Len    : constant Natural := 32;
      S_Len    : constant Natural := 32;
      EM       : Byte_Array (1 .. K);
      Ok       : Boolean;
      Nbn      : constant BN := Load_BE (N);
      Mod_Bits : constant Natural := Bit_Length (Nbn);
      Em_Bits  : Natural;
      Em_Len   : Natural;
      Top_Bits : Natural;
      MHash    : Byte_Array (1 .. 32);
      R        : Big.Big_Integer := Big.To_Big_Integer (0) with Ghost;
      Dg       : Byte_Array (1 .. 32) := (others => 0) with Ghost;
   begin
      if Mod_Bits = 0 then
         return False;
      end if;
      Em_Bits := Mod_Bits - 1;
      Em_Len  := (Em_Bits + 7) / 8;
      if Em_Len < H_Len + S_Len + 2 or else Em_Len > K then
         return False;
      end if;
      Recover (N, E, Sig, EM, Ok);
      if not Ok then
         return False;
      end if;
      Digest256 (Message, MHash);
      --  recovered integer R = s^e mod n; MHash = SHA-256(Message)
      R  := BE_Val (EM);
      Dg := SPARK.Crypto.SHA2.Sha256_Digest (Message);
      --  MHash = Dg (= SHA256(Message)) octet by octet; a concrete loop with the
      --  Digest256 post pattern (MHash'First + (J-1)) forces instantiation.
      for J in 1 .. 32 loop
         pragma Assert
           (MHash (MHash'First + (J - 1))
            = SPARK.Crypto.SHA2.Sha256_Digest (Message) (1 + (J - 1)));
         pragma Loop_Invariant (for all Q in 1 .. J => MHash (Q) = Dg (Q));
      end loop;
      pragma Assert (for all J in 1 .. 32 => MHash (J) = Dg (J));
      pragma Assert (Mod_Bits = Mod_Bits_Of (N));
      pragma Assert (Em_Len = EmLen_Of (N));
      --  every octet of the recovered EM is Oct of the recovered integer
      for P in 1 .. K loop
         Lemma_Oct_Of_EM (EM, K, P);
         pragma Loop_Invariant (for all Q in 1 .. P => EM (Q) = Oct (R, K, Q));
      end loop;
      pragma Assert (for all P in 1 .. K => EM (P) = Oct (R, K, P));

      declare
         Base   : constant Natural := K - Em_Len;       --  EM is right-aligned
         DB_L   : constant Natural := Em_Len - H_Len - 1;
         H      : Byte_Array (1 .. H_Len) := (others => 0);
         Masked : Byte_Array (1 .. DB_L) := (others => 0);
         DBMask : Byte_Array (1 .. DB_L);
         DB     : Byte_Array (1 .. DB_L) := (others => 0);
         MPrime : Byte_Array (1 .. 8 + H_Len + S_Len);
         HPrime : Byte_Array (1 .. 32);
         Diff   : Byte := 0;
      begin
         Top_Bits := 8 * Em_Len - Em_Bits;              --  in 0 .. 7
         pragma Assert (Top_Bits = TopBits_Of (N) and then Top_Bits <= 7);

         if EM (Base + Em_Len) /= 16#BC# then
            return False;
         end if;
         pragma Assert (Oct (R, K, K) = 16#BC#);

         for I in 1 .. DB_L loop
            Masked (I) := EM (Base + I);
            pragma Loop_Invariant
              (for all J in 1 .. I => Masked (J) = Oct (R, K, Base + J));
         end loop;
         for I in 1 .. H_Len loop
            H (I) := EM (Base + DB_L + I);
            pragma Loop_Invariant
              (for all J in 1 .. I => H (J) = Oct (R, K, K - 33 + J));
         end loop;
         pragma Assert
           (for all J in 0 .. 31 => H (H'First + J) = PSS_H_Arr (R, K) (1 + J));

         --  the Top_Bits leftmost bits of maskedDB must be zero
         if Top_Bits > 0
           and then (Masked (1) and
                       Byte (Shift_Left (U32 (16#FF#), 8 - Top_Bits) and 16#FF#))
                       /= 0
         then
            return False;
         end if;
         pragma Assert
           (Top_Bits = 0
            or else (Oct (R, K, Base + 1)
                     and Byte (Shift_Left (U32 (16#FF#), 8 - Top_Bits)
                               and 16#FF#))
                     = 16#00#);

         MGF1 (H, DBMask);
         for I in 1 .. DB_L loop
            Lemma_MGF1_Octet_Cong (H, PSS_H_Arr (R, K), I);
            pragma Loop_Invariant
              (for all J in 1 .. I =>
                 DBMask (J) = MGF1_Octet (PSS_H_Arr (R, K), J));
         end loop;
         pragma Assert
           (for all J in 1 .. DB_L => Masked (J) = Oct (R, K, Base + J));
         pragma Assert
           (for all J in 1 .. DB_L =>
              DBMask (J) = MGF1_Octet (PSS_H_Arr (R, K), J));
         --  DB = maskedDB xor dbMask (simple invariant), then substitute
         for I in 1 .. DB_L loop
            DB (I) := Masked (I) xor DBMask (I);
            pragma Loop_Invariant
              (for all J in 1 .. I => DB (J) = (Masked (J) xor DBMask (J)));
         end loop;
         pragma Assert
           (for all I in 1 .. DB_L =>
              DB (I) = (Oct (R, K, Base + I)
                        xor MGF1_Octet (PSS_H_Arr (R, K), I)));
         if Top_Bits > 0 then
            DB (1) := DB (1) and Byte (Shift_Right (U32 (16#FF#), Top_Bits));
         end if;
         pragma Assert
           (for all I in 1 .. DB_L =>
              DB (I) = PSS_DB (R, K, Em_Len, Top_Bits, I));

         --  DB = 00..00 || 01 || salt ; PS occupies DB (1 .. DB_L-S_Len-1)
         for I in 1 .. DB_L - S_Len - 1 loop
            Diff := Diff or DB (I);
            pragma Loop_Invariant
              (if Diff = 0 then (for all J in 1 .. I => DB (J) = 16#00#));
         end loop;
         if DB (DB_L - S_Len) /= 16#01# then
            return False;
         end if;
         if Diff /= 0 then
            return False;
         end if;
         pragma Assert (for all I in 1 .. DB_L - S_Len - 1 => DB (I) = 16#00#);

         --  M' = (00)*8 || mHash || salt ; salt = last S_Len octets of DB
         MPrime := (others => 0);
         for I in 1 .. H_Len loop
            MPrime (8 + I) := MHash (I);
            pragma Loop_Invariant (for all J in 1 .. 8 => MPrime (J) = 16#00#);
            pragma Loop_Invariant
              (for all J in 1 .. I => MPrime (8 + J) = Dg (J));
         end loop;
         for I in 1 .. S_Len loop
            MPrime (8 + H_Len + I) := DB (DB_L - S_Len + I);
            pragma Loop_Invariant (for all J in 1 .. 8 => MPrime (J) = 16#00#);
            pragma Loop_Invariant
              (for all J in 1 .. H_Len => MPrime (8 + J) = Dg (J));
            pragma Loop_Invariant
              (for all J in 1 .. I =>
                 MPrime (8 + H_Len + J) = DB (DB_L - S_Len + J));
         end loop;
         --  MPrime = PSS_MPrime octet by octet (concrete loop + per-region
         --  bridge to the three MPrime fill segments: 00^8 || Dg || salt).
         for J in 0 .. 71 loop
            if J <= 7 then
               pragma Assert (MPrime (MPrime'First + J) = 16#00#);
               pragma Assert
                 (PSS_MPrime (R, Dg, K, Em_Len, Top_Bits) (1 + J) = 16#00#);
            elsif J <= 39 then
               pragma Assert (MPrime (MPrime'First + J) = Dg (J - 7));
               pragma Assert
                 (PSS_MPrime (R, Dg, K, Em_Len, Top_Bits) (1 + J) = Dg (J - 7));
            else
               pragma Assert
                 (MPrime (8 + H_Len + (J - 39))
                  = DB (DB_L - S_Len + (J - 39)));      --  fill invariant at L=J-39
               pragma Assert (MPrime'First + J = 8 + H_Len + (J - 39));
               pragma Assert
                 (MPrime (MPrime'First + J) = DB (DB_L - S_Len + (J - 39)));
               pragma Assert
                 (DB (DB_L - S_Len + (J - 39))
                  = PSS_DB (R, K, Em_Len, Top_Bits, DB_L - S_Len + (J - 39)));
               --  PSS_MPrime salt index = DB_L-S_Len+(J-39)
               pragma Assert
                 ((Em_Len - 65) + ((1 + J) - 40) = DB_L - S_Len + (J - 39));
               pragma Assert
                 (PSS_MPrime (R, Dg, K, Em_Len, Top_Bits) (1 + J)
                  = PSS_DB (R, K, Em_Len, Top_Bits,
                            (Em_Len - 65) + ((1 + J) - 40)));
               pragma Assert
                 (PSS_MPrime (R, Dg, K, Em_Len, Top_Bits) (1 + J)
                  = PSS_DB (R, K, Em_Len, Top_Bits, DB_L - S_Len + (J - 39)));
            end if;
            pragma Assert
              (MPrime (MPrime'First + J)
               = PSS_MPrime (R, Dg, K, Em_Len, Top_Bits) (1 + J));
            pragma Loop_Invariant
              (for all Q in 0 .. J =>
                 MPrime (MPrime'First + Q)
                 = PSS_MPrime (R, Dg, K, Em_Len, Top_Bits) (1 + Q));
         end loop;
         SPARK.Crypto.SHA2.Sha256_Digest_Cong
           (MPrime, PSS_MPrime (R, Dg, K, Em_Len, Top_Bits));
         SPARK.Crypto.SHA2.SHA256 (MPrime, HPrime);
         --  HPrime = SHA256(MPrime) = SHA256(PSS_MPrime); concrete loop reindexes
         --  the SHA256 post.
         for I in 1 .. 32 loop
            pragma Assert
              (HPrime (HPrime'First + (I - 1))
               = SPARK.Crypto.SHA2.Sha256_Digest (MPrime) (1 + (I - 1)));
            pragma Loop_Invariant
              (for all Q in 1 .. I =>
                 HPrime (Q)
                 = SPARK.Crypto.SHA2.Sha256_Digest
                     (PSS_MPrime (R, Dg, K, Em_Len, Top_Bits)) (Q));
         end loop;

         Diff := 0;
         for I in 1 .. H_Len loop
            Diff := Diff or (HPrime (I) xor H (I));
            pragma Loop_Invariant
              (if Diff = 0 then (for all J in 1 .. I => H (J) = HPrime (J)));
         end loop;
         if Diff = 0 then
            pragma Assert (for all I in 1 .. 32 => H (I) = HPrime (I));
            pragma Assert (PSS_Valid (R, Dg, K, Em_Len, Top_Bits));
         end if;
         return Diff = 0;
      end;
   end Verify_PSS_SHA256;

end SPARK.Crypto.RSA;
