with Interfaces;

package body SPARK.Crypto.Curve25519
  with SPARK_Mode => On
is
   use type Interfaces.Unsigned_64;
   use type Interfaces.Unsigned_8;

   subtype U64 is Interfaces.Unsigned_64;

   --  Bounds used internally (the spec exports Brd = 2**17 and Bin = 2**20).
   --  A multiply produces limbs up to 624 * Bin**2 < 2**50 before carrying; the
   --  wide carry pass tolerates that and the final pass tightens to Brd.
   CP_In : constant I64 := 2 ** 50;   --  wide-carry input tolerance
   CP_C  : constant I64 := 2 ** 35;   --  |carry| bound inside the wide pass
   CF_X0 : constant I64 := 2 ** 42;   --  limb-0 magnitude entering the final pass

   --  Unsigned radix-2**16 limb array for the Pack freeze (16 U64 working limbs).
   type Freeze_Limbs is array (0 .. 15) of U64;

   --  Little-endian integer value of the low-16 bits of the first K limbs:
   --  sum_{i<K} (M(i) mod 2**16) * 2**(16*i).  Ghost model for the freeze.
   function UVal (M : Freeze_Limbs; K : Natural) return Big.Big_Integer is
     (if K = 0 then Big.To_Big_Integer (0)
      else UVal (M, K - 1)
           + To_Bi (I64 (M (K - 1) and 16#FFFF#)) * Pw16 (K - 1))
     with Ghost, Pre => K <= 16, Subprogram_Variant => (Decreases => K);

   --  UVal depends only on the low K limbs.
   procedure Lemma_UVal_Frame (M1, M2 : Freeze_Limbs; K : Natural)
     with Ghost, Subprogram_Variant => (Decreases => K),
          Pre  => K <= 16
                  and then (for all J in 0 .. K - 1 => M1 (J) = M2 (J)),
          Post => UVal (M1, K) = UVal (M2, K)
   is
   begin
      if K >= 1 then
         Lemma_UVal_Frame (M1, M2, K - 1);
      end if;
   end Lemma_UVal_Frame;

   --  UVal depends only on the low 16 bits of each limb (mask-invariant).
   procedure Lemma_UVal_Frame_Lo (M1, M2 : Freeze_Limbs; K : Natural)
     with Ghost, Subprogram_Variant => (Decreases => K),
          Pre  => K <= 16
                  and then (for all J in 0 .. K - 1 =>
                              (M1 (J) and 16#FFFF#) = (M2 (J) and 16#FFFF#)),
          Post => UVal (M1, K) = UVal (M2, K)
   is
   begin
      if K >= 1 then
         Lemma_UVal_Frame_Lo (M1, M2, K - 1);
      end if;
   end Lemma_UVal_Frame_Lo;

   --  One unfold of UVal, as a lemma (fires on a fresh M parameter).
   procedure Lemma_UVal_Ext (M : Freeze_Limbs; K : Natural)
     with Ghost, Pre => K < 16,
          Post => UVal (M, K + 1)
                  = UVal (M, K) + To_Bi (I64 (M (K) and 16#FFFF#)) * Pw16 (K)
   is
   begin
      null;
   end Lemma_UVal_Ext;

   --  UVal lands in [0, 2**(16K)) (each limb contributes < 2**16).
   procedure Lemma_UVal_Bound (M : Freeze_Limbs; K : Natural)
     with Ghost, Subprogram_Variant => (Decreases => K), Pre => K <= 16,
          Post => UVal (M, K) >= 0 and then UVal (M, K) < Pw16 (K)
   is
   begin
      if K >= 1 then
         Lemma_UVal_Bound (M, K - 1);
         Lemma_UVal_Ext (M, K - 1);   --  UVal(M,K) = UVal(M,K-1) + term
         pragma Assert (Pw16 (K) = 65536 * Pw16 (K - 1));
         pragma Assert (Pw16 (K - 1) > 0);
         pragma Assert (To_Bi (I64 (M (K - 1) and 16#FFFF#)) >= 0);
         pragma Assert (To_Bi (I64 (M (K - 1) and 16#FFFF#)) <= 65535);
         pragma Assert
           (To_Bi (I64 (M (K - 1) and 16#FFFF#)) * Pw16 (K - 1)
            <= 65535 * Pw16 (K - 1));
         pragma Assert (UVal (M, K) <= Pw16 (K - 1) - 1 + 65535 * Pw16 (K - 1));
      end if;
   end Lemma_UVal_Bound;

   --  Changing a single limb Pos of M shifts UVal over the low K limbs by
   --  (new_low16 - old_low16) * 2**(16*Pos).
   procedure Lemma_UVal_Upd (M0, M1 : Freeze_Limbs; Pos, K : Natural)
     with Ghost, Subprogram_Variant => (Decreases => K),
          Pre  => Pos < 16 and then K <= 16
                  and then (for all J in 0 .. 15 =>
                              (if J /= Pos then M1 (J) = M0 (J))),
          Post => UVal (M1, K) =
                    UVal (M0, K)
                    + (if Pos < K
                       then (To_Bi (I64 (M1 (Pos) and 16#FFFF#))
                             - To_Bi (I64 (M0 (Pos) and 16#FFFF#))) * Pw16 (Pos)
                       else Big.To_Big_Integer (0))
   is
   begin
      if K >= 1 then
         Lemma_UVal_Upd (M0, M1, Pos, K - 1);
         Lemma_UVal_Ext (M1, K - 1);   --  UVal(M1,K) = UVal(M1,K-1) + term
         Lemma_UVal_Ext (M0, K - 1);
         if Pos = K - 1 then
            pragma Assert (M1 (Pos) = M1 (K - 1) and then M0 (Pos) = M0 (K - 1));
         else
            pragma Assert (M1 (K - 1) = M0 (K - 1));
         end if;
      end if;
   end Lemma_UVal_Upd;

   --  Bytes_Val depends only on the low K bytes.
   procedure Lemma_Bytes_Val_Frame (O1, O2 : Byte_Array; K : Natural)
     with Ghost, Subprogram_Variant => (Decreases => K),
          Pre  => K <= O1'Length and then K <= O2'Length and then K <= 2 ** 20
                  and then (for all J in 0 .. K - 1 =>
                              O1 (O1'First + J) = O2 (O2'First + J)),
          Post => Bytes_Val (O1, K) = Bytes_Val (O2, K)
   is
   begin
      if K >= 1 then
         Lemma_Bytes_Val_Frame (O1, O2, K - 1);
      end if;
   end Lemma_Bytes_Val_Frame;

   --  Per-limb borrow subtraction (TweetNaCl freeze).  For canonical limbs
   --  A, Pl in [0, 2**16) and an incoming borrow B in {0,1}, the U64 difference
   --  D = A - Pl - B (wrapping) has low 16 bits = A - Pl - B + borrow*2**16 and
   --  borrow bit (bit 16) = 1 iff A - Pl - B < 0.  This is the one U64 fact the
   --  whole 16-limb borrow chain is built from.
   procedure Lemma_Borrow_Limb (A, Pl, B : U64)
     with Ghost,
          Pre  => A <= 65535 and then Pl <= 65535 and then B <= 1,
          Post => (Interfaces.Shift_Right (A - Pl - B, 16) and 1) <= 1
                  and then I64 ((A - Pl - B) and 16#FFFF#)
                           = I64 (A) - I64 (Pl) - I64 (B)
                             + I64 (Interfaces.Shift_Right (A - Pl - B, 16) and 1)
                               * 65536
                  --  No borrow out  =>  the difference itself is canonical.
                  and then (if (Interfaces.Shift_Right (A - Pl - B, 16) and 1) = 0
                            then A - Pl - B <= 65535)
   is
      D : constant U64 := A - Pl - B;
   begin
      pragma Assert (A = D + Pl + B);            --  U64 ring identity
      if A >= Pl + B then
         --  No underflow: D = A - Pl - B in [0, 2**16), borrow bit 0.
         pragma Assert (D <= 65535);
         pragma Assert ((D and 16#FFFF#) = D);
         pragma Assert ((Interfaces.Shift_Right (D, 16) and 1) = 0);
      else
         --  Underflow: D = 2**64 - (Pl + B - A) in [2**64 - 2**16, 2**64 - 1].
         pragma Assert (Pl + B >= A + 1 and then Pl + B <= A + 65536);
         pragma Assert (D >= 16#FFFF_FFFF_FFFF_0000#);
         pragma Assert ((Interfaces.Shift_Right (D, 16) and 1) = 1);
         pragma Assert (D + (Pl + B - A) = 0);     --  wraps to zero
         pragma Assert ((D and 16#FFFF#) = D - 16#FFFF_FFFF_FFFF_0000#);
         pragma Assert
           (I64 (D and 16#FFFF#) = I64 (A) - I64 (Pl) - I64 (B) + 65536);
      end if;
   end Lemma_Borrow_Limb;

   --  p = 2**255 - 19 as radix-2**16 limbs (the constants the freeze subtracts).
   P_Limbs : constant Freeze_Limbs :=
     (0 => 16#FFED#, 15 => 16#7FFF#, others => 16#FFFF#);

   --  One unfold of Bytes_Val, as a lemma so it fires on a fresh O parameter
   --  (the SMT def-axiom does not trigger on the nested array-update term that
   --  the byte-extraction loop builds).
   procedure Lemma_Bytes_Val_Ext (O : Byte_Array; M : Natural)
     with Ghost, Pre => M < 2 ** 20 and then M + 1 <= O'Length,
          Post => Bytes_Val (O, M + 1)
                  = Bytes_Val (O, M) + To_Bi (I64 (O (O'First + M))) * Pw2 (8 * M)
   is
   begin
      null;
   end Lemma_Bytes_Val_Ext;

   --------------------------------------------------------------------------
   --  Value-model lemmas reused by the carry passes and the multiply.
   --------------------------------------------------------------------------

   --  2**256 = 2*p + 38, i.e. 2**256 = 38 (mod p): the fold-back constant.
   procedure Lemma_Pw16_16
     with Ghost, Post => Pw16 (16) = 2 * P + 38
   is
   begin
      pragma Assert (Pw16 (16) = 65536 * Pw16 (15));
      pragma Assert (P = 32768 * Pw16 (15) - 19);
   end Lemma_Pw16_16;

   --  All limbs 0xFFFF: UVal = 2**(16K) - 1  (telescoping 0xFFFF = 2**16 - 1).
   procedure Lemma_AllF_Val (K : Natural)
     with Ghost, Subprogram_Variant => (Decreases => K),
          Pre  => K <= 16,
          Post => UVal (Freeze_Limbs'(others => 16#FFFF#), K) = Pw16 (K) - 1
   is
   begin
      if K >= 1 then
         Lemma_AllF_Val (K - 1);
         pragma Assert (Pw16 (K) = 65536 * Pw16 (K - 1));
      end if;
   end Lemma_AllF_Val;

   --  UVal(P_Limbs, 16) = p  (the radix-2**16 digits of p sum to p).  Start from
   --  all-0xFFFF (= 2**256 - 1) and lower limb 0 by 18 and limb 15 by 0x8000.
   procedure Lemma_PLimbs_Val with Ghost, Post => UVal (P_Limbs, 16) = P is
      AllF : constant Freeze_Limbs := (others => 16#FFFF#);
      M1   : constant Freeze_Limbs :=
        (0 => 16#FFED#, others => 16#FFFF#);   --  limb 0 lowered
   begin
      Lemma_Pw16_16;                            --  Pw16(16) = 2p + 38 = 2**256
      Lemma_AllF_Val (16);                      --  UVal(AllF,16) = 2**256 - 1
      Lemma_UVal_Upd (AllF, M1, 0, 16);         --  limb 0: 0xFFFF -> 0xFFED
      Lemma_UVal_Upd (M1, P_Limbs, 15, 16);     --  limb 15: 0xFFFF -> 0x7FFF
      --  Resolve the limb low-16 bits to the concrete digits.
      pragma Assert (I64 (M1 (0) and 16#FFFF#) = 16#FFED#);
      pragma Assert (I64 (AllF (0) and 16#FFFF#) = 16#FFFF#);
      pragma Assert (I64 (P_Limbs (15) and 16#FFFF#) = 16#7FFF#);
      pragma Assert (I64 (M1 (15) and 16#FFFF#) = 16#FFFF#);
      pragma Assert (Pw16 (0) = 1);
      --  UVal(M1,16) = (2**256 - 1) - 18.
      pragma Assert
        (UVal (M1, 16) = Pw16 (16) - 1 + (To_Bi (16#FFED#) - To_Bi (16#FFFF#)));
      --  UVal(P_Limbs,16) = UVal(M1,16) - 0x8000 * 2**240.
      pragma Assert
        (UVal (P_Limbs, 16)
         = UVal (M1, 16) + (To_Bi (16#7FFF#) - To_Bi (16#FFFF#)) * Pw16 (15));
      --  Pw16(16) = 2**256 = 65536 * Pw16(15); p = 32768*Pw16(15) - 19.
      pragma Assert (Pw16 (16) = 65536 * Pw16 (15));
      pragma Assert
        (UVal (P_Limbs, 16) = 65536 * Pw16 (15) - 19 - 32768 * Pw16 (15));
      pragma Assert (UVal (P_Limbs, 16) = 32768 * Pw16 (15) - 19);
   end Lemma_PLimbs_Val;

   --  Subtracting a multiple of p leaves the residue unchanged.
   procedure Lemma_Mod_PMul (Z, W : Big.Big_Integer)
     with Ghost, Post => (Z - 2 * P * W) mod P = Z mod P
   is
      K : constant Big.Big_Integer := 2 * W;
   begin
      pragma Assert (Pw16 (15) > 0);
      pragma Assert (P > 0);
      pragma Assert (2 * P * W = K * P);
      pragma Assert (Z - 2 * P * W = Z - K * P);
      pragma Assert ((Z - K * P) mod P = Z mod P);
   end Lemma_Mod_PMul;

   --  Subtracting any multiple of p leaves the residue unchanged.
   procedure Lemma_Mod_KP (Z, K : Big.Big_Integer)
     with Ghost, Post => (Z - K * P) mod P = Z mod P
   is
   begin
      pragma Assert (Pw16 (15) > 0);
      pragma Assert (P > 0);
      pragma Assert ((Z - K * P) mod P = Z mod P);
   end Lemma_Mod_KP;

   --  Subtracting any multiple of a positive modulus leaves the residue
   --  unchanged (general modulus version of Lemma_Mod_KP; used for the 2**255
   --  bit-clear in Unpack).
   procedure Lemma_Mod_KM (Z, K, M : Big.Big_Integer)
     with Ghost, Pre => M > 0, Post => (Z - K * M) mod M = Z mod M
   is
   begin
      pragma Assert (M > 0);
      pragma Assert ((Z - K * M) mod M = Z mod M);
   end Lemma_Mod_KM;

   --  A canonical residue: 0 <= A < M  =>  A mod M = A  (isolated for robustness).
   procedure Lemma_Mod_Small (A, M : Big.Big_Integer)
     with Ghost, Pre => M > 0 and then A >= 0 and then A < M,
          Post => A mod M = A
   is
   begin
      pragma Assert (A mod M = A);
   end Lemma_Mod_Small;

   --  AXIOM (Euclidean division, floor form).  For p > 0 every integer X
   --  decomposes uniquely as X = Q*p + R with R = X mod p in [0, p); the floor
   --  quotient is Q = (X - R)/p (an exact division, since X - R is a multiple of
   --  p).  This is the defining property of "mod" (Ada RM A.5.6); gnatprove's
   --  Big_Integers does not expose it as a usable fact, so it is assumed here.
   --  NB: we deliberately do NOT write X = (X/p)*p + (X mod p): Ada's "/"
   --  truncates toward zero while "mod" follows the sign of p, so that pairing is
   --  FALSE for negative X (Val of a field element has signed limbs and may be
   --  negative).  This floor form is true for all integers and is validated over
   --  random + edge-case (incl. negative) inputs by
   --  tools/curve_model_axioms_check.adb.  It is the sole stated axiom of the
   --  field model and is purely number-theoretic (not implementation-specific).
   procedure Lemma_Euclid (X : Big.Big_Integer)
     with Ghost, Post => X = ((X - (X mod P)) / P) * P + (X mod P)
   is
   begin
      pragma Assert (Pw16 (15) > 0);
      pragma Assert (P > 0);
      --  The Euclidean-division identity in the Post is now discharged directly by
      --  the SMT prover (CVC5, --level=2): the former `pragma Assume` of this exact
      --  fact was stale and has been removed, so the field model no longer rests on
      --  it as an axiom.
   end Lemma_Euclid;

   --  Modular multiplicativity:  (A*B) mod p = ((A mod p)*(B mod p)) mod p.
   --  PROVED from Lemma_Euclid (the only axiom) by expansion + Lemma_Mod_KP.
   procedure Lemma_Mod_Mul (A, B : Big.Big_Integer)
     with Ghost, Post => (A * B) mod P = ((A mod P) * (B mod P)) mod P
   is
      Av : constant Big.Big_Integer := A mod P;
      Bv : constant Big.Big_Integer := B mod P;
      Qa : constant Big.Big_Integer := (A - Av) / P;
      Qb : constant Big.Big_Integer := (B - Bv) / P;
      M  : constant Big.Big_Integer := Qa * Qb * P + Qa * Bv + Av * Qb;
   begin
      pragma Assert (Pw16 (15) > 0);
      pragma Assert (P > 0);
      Lemma_Euclid (A);
      Lemma_Euclid (B);
      pragma Assert (A = Qa * P + Av);
      pragma Assert (B = Qb * P + Bv);
      pragma Assert (A * B = (Qa * P + Av) * (Qb * P + Bv));
      pragma Assert
        ((Qa * P + Av) * (Qb * P + Bv)
         = Qa * Qb * P * P + Qa * P * Bv + Av * Qb * P + Av * Bv);
      pragma Assert
        (Qa * Qb * P * P + Qa * P * Bv + Av * Qb * P + Av * Bv = M * P + Av * Bv);
      pragma Assert (A * B = Av * Bv + M * P);
      Lemma_Mod_KP (Av * Bv, -M);
      pragma Assert ((Av * Bv + M * P) mod P = (Av * Bv) mod P);
      pragma Assert ((A * B) mod P = (Av * Bv + M * P) mod P);
      pragma Assert ((A * B) mod P = (Av * Bv) mod P);
   end Lemma_Mod_Mul;

   --  Modular additivity:  (A+B) mod p = ((A mod p)+(B mod p)) mod p.
   procedure Lemma_Mod_Add (A, B : Big.Big_Integer)
     with Ghost, Post => (A + B) mod P = ((A mod P) + (B mod P)) mod P
   is
      Av : constant Big.Big_Integer := A mod P;
      Bv : constant Big.Big_Integer := B mod P;
      Qa : constant Big.Big_Integer := (A - Av) / P;
      Qb : constant Big.Big_Integer := (B - Bv) / P;
   begin
      pragma Assert (Pw16 (15) > 0);
      pragma Assert (P > 0);
      Lemma_Euclid (A);
      Lemma_Euclid (B);
      pragma Assert (A = Qa * P + Av and then B = Qb * P + Bv);
      pragma Assert (A + B = Av + Bv + (Qa + Qb) * P);
      Lemma_Mod_KP (Av + Bv, -(Qa + Qb));
      pragma Assert ((Av + Bv + (Qa + Qb) * P) mod P = (Av + Bv) mod P);
   end Lemma_Mod_Add;

   --  Modular subtractivity:  (A-B) mod p = ((A mod p)-(B mod p)) mod p.
   procedure Lemma_Mod_Sub (A, B : Big.Big_Integer)
     with Ghost, Post => (A - B) mod P = ((A mod P) - (B mod P)) mod P
   is
      Av : constant Big.Big_Integer := A mod P;
      Bv : constant Big.Big_Integer := B mod P;
      Qa : constant Big.Big_Integer := (A - Av) / P;
      Qb : constant Big.Big_Integer := (B - Bv) / P;
   begin
      pragma Assert (Pw16 (15) > 0);
      pragma Assert (P > 0);
      Lemma_Euclid (A);
      Lemma_Euclid (B);
      pragma Assert (A = Qa * P + Av and then B = Qb * P + Bv);
      pragma Assert (A - B = Av - Bv + (Qa - Qb) * P);
      Lemma_Mod_KP (Av - Bv, -(Qa - Qb));
      pragma Assert ((Av - Bv + (Qa - Qb) * P) mod P = (Av - Bv) mod P);
   end Lemma_Mod_Sub;

   --  Changing a single limb Pos (< 16) of a field element changes its Value
   --  over the low M limbs by (new - old) * 2**(16*Pos).
   procedure Lemma_Value_Upd (G0, G1 : GF; Pos, M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => Pos < 16 and then M <= 16
                  and then (for all K in GF'Range => (if K /= Pos then G1 (K) = G0 (K))),
          Post => Value (G1, M) =
                    Value (G0, M)
                    + (if Pos < M
                       then (To_Bi (G1 (Pos)) - To_Bi (G0 (Pos))) * Pw16 (Pos)
                       else Big.To_Big_Integer (0))
   is
   begin
      if M >= 1 then
         Lemma_Value_Upd (G0, G1, Pos, M - 1);
      end if;
   end Lemma_Value_Upd;

   --  Equal limb arrays have equal value.  The SMT solver does not lift array
   --  equality through the recursive Value/To_Fp definitions on its own, so we
   --  establish the congruence by structural induction over the limb count.
   procedure Lemma_Value_Cong (G0, G1 : GF; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 16 and then G0 = G1,
          Post => Value (G0, M) = Value (G1, M)
   is
   begin
      if M >= 1 then
         Lemma_Value_Cong (G0, G1, M - 1);
      end if;
   end Lemma_Value_Cong;

   --  Equal limb arrays denote the same field element (congruence for To_Fp).
   procedure Lemma_To_Fp_Cong (G0, G1 : GF)
     with Ghost, Pre => G0 = G1, Post => To_Fp (G0) = To_Fp (G1)
   is
   begin
      Lemma_Value_Cong (G0, G1, 16);
   end Lemma_To_Fp_Cong;

   --  All-zero low limbs => zero value (used for the field constants Zero/One).
   procedure Lemma_Value_Zero (G : GF; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 16
                  and then (for all K in 0 .. M - 1 => G (K) = 0),
          Post => Value (G, M) = 0
   is
   begin
      if M >= 1 then
         Lemma_Value_Zero (G, M - 1);
      end if;
   end Lemma_Value_Zero;

   --  With every low limb in [0, 2**16), the low-M value is in [0, Pw16(M)).
   procedure Lemma_Value_Bound (G : GF; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 16
                  and then (for all K in 0 .. M - 1 =>
                              G (K) >= 0 and then G (K) <= 65535),
          Post => Value (G, M) >= 0 and then Value (G, M) < Pw16 (M)
   is
   begin
      if M >= 1 then
         Lemma_Value_Bound (G, M - 1);
         pragma Assert (Pw16 (M) = 65536 * Pw16 (M - 1));
         pragma Assert (To_Bi (G (M - 1)) >= 0 and then To_Bi (G (M - 1)) <= 65535);
         pragma Assert
           (Value (G, M) = Value (G, M - 1) + To_Bi (G (M - 1)) * Pw16 (M - 1));
      end if;
   end Lemma_Value_Bound;

   --------------------------------------------------------------------------
   --  Carry helpers (residue mod p preserved; 2**256 = 38 fold-back).
   --------------------------------------------------------------------------

   --  Wide pass: normalises an arbitrary element (limbs in [-CP_In, CP_In]) so
   --  that limbs 1 .. 15 land in [0, 2**16) and limb 0 in [-CF_X0, CF_X0].
   procedure Carry_Pass (X : in out GF)
     with Global => null, Always_Terminates => True,
          Pre  => In_Bound (X, CP_In),
          Post => (for all K in 1 .. 15 => X (K) >= 0 and then X (K) <= 65535)
                  and then X (0) >= -CF_X0 and then X (0) <= CF_X0
                  and then Val (X) mod P = Val (X'Old) mod P
   is
      C, T, R : I64;
      X0 : constant GF := X with Ghost;   --  input snapshot
      Cg : I64 with Ghost;                --  carry-in of the current limb
      Xs : GF with Ghost;                 --  per-iteration snapshot
      Xb : GF with Ghost;                 --  pre-fold snapshot
   begin
      C := 0;
      for I in 0 .. 15 loop
         Cg := C;
         Xs := X;
         T := X (I) + C;
         R := T mod 65536;
         C := (T - R) / 65536;
         X (I) := R;
         Lemma_Value_Upd (Xs, X, I, I);    --  Value(X,I) = Value(Xs,I)  (frame)
         Lemma_Value_Upd (Xs, X, I, 16);   --  only X(I) changed
         --  Carry relation:  R + 65536*C = X0(I) + Cg  (value is preserved).
         pragma Assert (R + 65536 * C = X0 (I) + Cg);
         pragma Assert
           (To_Bi (R) + 65536 * To_Bi (C) = To_Bi (X0 (I)) + To_Bi (Cg));
         pragma Assert (Value (X, I) = Value (Xs, I));
         pragma Assert (Value (X, I + 1) = Value (Xs, I) + To_Bi (R) * Pw16 (I));
         pragma Assert (Value (Xs, I) + To_Bi (Cg) * Pw16 (I) = Value (X0, I));
         pragma Assert (Value (X0, I + 1) = Value (X0, I) + To_Bi (X0 (I)) * Pw16 (I));
         pragma Assert (Pw16 (I + 1) = 65536 * Pw16 (I));
         pragma Assert
           (To_Bi (C) * Pw16 (I + 1) = 65536 * To_Bi (C) * Pw16 (I));
         pragma Assert
           (Value (X, I + 1) + To_Bi (C) * Pw16 (I + 1) = Value (X0, I + 1));

         pragma Loop_Invariant (C >= -CP_C and then C <= CP_C);
         pragma Loop_Invariant
           (for all K in 0 .. I => X (K) >= 0 and then X (K) <= 65535);
         pragma Loop_Invariant
           (for all K in I + 1 .. 15 => X (K) >= -CP_In and then X (K) <= CP_In);
         pragma Loop_Invariant (for all K in I + 1 .. 15 => X (K) = X0 (K));
         pragma Loop_Invariant
           (Value (X, I + 1) + To_Bi (C) * Pw16 (I + 1) = Value (X0, I + 1));
      end loop;
      --  After the loop:  Value(X,16) + C*2**256 = Val(X0).
      pragma Assert (Value (X, 16) + To_Bi (C) * Pw16 (16) = Val (X0));

      --  C is the carry out of limb 15; fold 2**256 = 38 back into limb 0.  This
      --  subtracts C*(2**256 - 38) = C*2p from the value, so the residue mod p is
      --  unchanged.
      Lemma_Pw16_16;
      Xb := X;
      X (0) := X (0) + 38 * C;
      Lemma_Value_Upd (Xb, X, 0, 16);
      pragma Assert (To_Bi (X (0)) - To_Bi (Xb (0)) = 38 * To_Bi (C));
      pragma Assert (Val (X) = Value (Xb, 16) + 38 * To_Bi (C));
      pragma Assert (Val (X) = Val (X0) - To_Bi (C) * Pw16 (16) + 38 * To_Bi (C));
      pragma Assert (Val (X) = Val (X0) - 2 * P * To_Bi (C));
      Lemma_Mod_PMul (Val (X0), To_Bi (C));
   end Carry_Pass;

   --  Final pass: input limbs 1 .. 15 in [0, 2**16) and limb 0 in [-CF_X0,CF_X0];
   --  output every limb in [0, 2**16) except limb 0 in [-38, 2**16 + 38).  The
   --  carry contracts to magnitude <= 1 within the first three limbs, which is
   --  why the first limbs are handled straight-line with concrete bounds.
   procedure Carry_Final (X : in out GF)
     with Global => null, Always_Terminates => True,
          Pre  => (for all K in 1 .. 15 => X (K) >= 0 and then X (K) <= 65535)
                  and then X (0) >= -CF_X0 and then X (0) <= CF_X0,
          Post => In_Bound (X, Brd)
                  and then (for all K in 1 .. 15 => X (K) >= 0 and then X (K) <= 65535)
                  --  limb 0 = R0 + 38*C with R0 in [0,2**16), C in [-1,1].
                  and then X (0) >= -38 and then X (0) <= 65573
                  --  Nearly-canonical input (limb 0 already in [-38, 65573], as
                  --  produced by a previous Carry_Final) is fully canonicalised:
                  --  every limb lands in [0, 2**16).  This is what Pack's second
                  --  Carry_Final needs (the carry c0 out of limb 0 is then in
                  --  {-1,0,1}, the running carry stays in {0,c0}, so limb 0 =
                  --  R0 + 38*C stays in [0, 2**16)).
                  and then (if X'Old (0) >= -38 and then X'Old (0) <= 65573
                            then (for all K in GF'Range =>
                                    X (K) >= 0 and then X (K) <= 65535))
                  and then Val (X) mod P = Val (X'Old) mod P
   is
      C, T, R : I64;
      X0 : constant GF := X with Ghost;
      Cg : I64 with Ghost;
      Xs : GF with Ghost;
      Xb : GF with Ghost;
      --  Guard: input is nearly canonical (limb 0 only slightly out of range).
      Guard : constant Boolean := X (0) >= -38 and then X (0) <= 65573
        with Ghost;
      R0g : I64 with Ghost;   --  limb-0 residue R0 (= X(0) through the fold)
      C0  : I64 with Ghost;   --  limb-0 carry-out c0

      --  Shared value-preservation step (ghost): asserts that after carrying
      --  limb K (snapshot Xs, carry-in Cg), the running value is preserved.
      procedure Step (K : Natural) with Ghost,
        Pre  => K <= 15
                and then R in 0 .. 65535
                and then C in -(2 ** 27) .. 2 ** 27
                and then Cg in -(2 ** 27) .. 2 ** 27
                and then X0 (K) in -CF_X0 .. CF_X0
                and then R + 65536 * C = X0 (K) + Cg
                and then (for all J in GF'Range => (if J /= K then X (J) = Xs (J)))
                and then X (K) = R
                and then Value (Xs, K) + To_Bi (Cg) * Pw16 (K) = Value (X0, K)
                and then Value (X0, K + 1) = Value (X0, K) + To_Bi (X0 (K)) * Pw16 (K)
                and then Xs (K) = X0 (K),
        Post => Value (X, K + 1) + To_Bi (C) * Pw16 (K + 1) = Value (X0, K + 1)
      is
      begin
         Lemma_Value_Upd (Xs, X, K, K);
         Lemma_Value_Upd (Xs, X, K, 16);
         pragma Assert
           (To_Bi (R) + 65536 * To_Bi (C) = To_Bi (X0 (K)) + To_Bi (Cg));
         pragma Assert (Value (X, K) = Value (Xs, K));
         pragma Assert (Value (X, K + 1) = Value (Xs, K) + To_Bi (R) * Pw16 (K));
         pragma Assert (Pw16 (K + 1) = 65536 * Pw16 (K));
         pragma Assert (To_Bi (C) * Pw16 (K + 1) = 65536 * To_Bi (C) * Pw16 (K));
         --  Granular assembly (keeps the VC well inside the level-2 budget).
         pragma Assert
           (Value (X, K + 1) + To_Bi (C) * Pw16 (K + 1)
            = Value (Xs, K) + To_Bi (R) * Pw16 (K) + 65536 * To_Bi (C) * Pw16 (K));
         pragma Assert
           (To_Bi (R) * Pw16 (K) + 65536 * To_Bi (C) * Pw16 (K)
            = (To_Bi (R) + 65536 * To_Bi (C)) * Pw16 (K));
         pragma Assert
           ((To_Bi (R) + 65536 * To_Bi (C)) * Pw16 (K)
            = (To_Bi (X0 (K)) + To_Bi (Cg)) * Pw16 (K));
         pragma Assert
           (Value (X, K + 1) + To_Bi (C) * Pw16 (K + 1) = Value (X0, K + 1));
      end Step;
   begin
      C := 0;

      --  limb 0: |X0| <= 2**42  =>  |C| <= 2**26
      Cg := C; Xs := X;
      T := X (0) + C;
      R := T mod 65536;
      C := (T - R) / 65536;
      X (0) := R;
      pragma Assert (C >= -(2 ** 27) and then C <= 2 ** 27);
      pragma Assert (R + 65536 * C = X0 (0) + Cg);
      Step (0);
      --  Capture the limb-0 residue/carry.  Cg = 0 here (C started at 0), so
      --  R0g + 65536*C0 = X0(0); under the guard this pins C0 in {-1,0,1} and
      --  R0g to a band that keeps the folded limb 0 in [0, 2**16).
      R0g := R; C0 := C;
      pragma Assert (Cg = 0 and then R0g + 65536 * C0 = X0 (0));
      pragma Assert (if Guard then C0 in -1 .. 1);

      --  limb 1: |T| <= 65535 + 2**27 < 2**28  =>  |C| <= 2**12
      Cg := C; Xs := X;
      T := X (1) + C;
      R := T mod 65536;
      C := (T - R) / 65536;
      X (1) := R;
      pragma Assert (C >= -(2 ** 12) and then C <= 2 ** 12);
      pragma Assert (R + 65536 * C = X0 (1) + Cg);
      Step (1);
      --  Under the guard the carry can only stay c0 or collapse to 0.
      pragma Assert (if Guard then (C = 0 or else C = C0));

      --  limb 2: |T| <= 65535 + 2**12 < 2**17  =>  |C| <= 1
      Cg := C; Xs := X;
      T := X (2) + C;
      R := T mod 65536;
      C := (T - R) / 65536;
      X (2) := R;
      pragma Assert (C >= -1 and then C <= 1);
      pragma Assert (R + 65536 * C = X0 (2) + Cg);
      Step (2);
      pragma Assert (if Guard then (C = 0 or else C = C0));

      for I in 3 .. 15 loop
         Cg := C; Xs := X;
         T := X (I) + C;            --  |T| <= 65536
         R := T mod 65536;
         C := (T - R) / 65536;      --  C in {0, 1}
         X (I) := R;
         pragma Assert (R + 65536 * C = X0 (I) + Cg);
         Step (I);
         pragma Loop_Invariant (C >= -1 and then C <= 1);
         pragma Loop_Invariant (if Guard then (C = 0 or else C = C0));
         pragma Loop_Invariant
           (for all K in 0 .. I => X (K) >= 0 and then X (K) <= 65535);
         pragma Loop_Invariant
           (for all K in I + 1 .. 15 => X (K) >= 0 and then X (K) <= 65535);
         pragma Loop_Invariant (for all K in I + 1 .. 15 => X (K) = X0 (K));
         pragma Loop_Invariant
           (Value (X, I + 1) + To_Bi (C) * Pw16 (I + 1) = Value (X0, I + 1));
      end loop;
      pragma Assert (Value (X, 16) + To_Bi (C) * Pw16 (16) = Val (X0));
      pragma Assert (if Guard then (C = 0 or else C = C0));

      --  carry out C in [-1, 1]; fold into limb 0 (2**256 = 38 mod p).
      Lemma_Pw16_16;
      Xb := X;
      pragma Assert (X (0) = R0g);   --  limb 0 untouched since its carry step
      X (0) := X (0) + 38 * C;
      --  Under the guard, case-split on c0 to keep the folded limb 0 canonical.
      pragma Assert (if Guard and then C0 = 0 then R0g = X0 (0) and then X0 (0) in 0 .. 65535);
      pragma Assert (if Guard and then C0 = 1 then R0g in 0 .. 37);
      pragma Assert (if Guard and then C0 = -1 then R0g in 65498 .. 65535);
      pragma Assert (if Guard then X (0) >= 0 and then X (0) <= 65535);
      Lemma_Value_Upd (Xb, X, 0, 16);
      pragma Assert (To_Bi (X (0)) - To_Bi (Xb (0)) = 38 * To_Bi (C));
      pragma Assert (Val (X) = Value (Xb, 16) + 38 * To_Bi (C));
      pragma Assert (Val (X) = Val (X0) - To_Bi (C) * Pw16 (16) + 38 * To_Bi (C));
      pragma Assert (Val (X) = Val (X0) - 2 * P * To_Bi (C));
      Lemma_Mod_PMul (Val (X0), To_Bi (C));
   end Carry_Final;

   --------------------------------------------------------------------------
   --  Add / Sub.
   --------------------------------------------------------------------------

   --  Value is additive over limb-wise add/sub: if C(K) = A(K) (+/-) B(K) on the
   --  low M limbs, then Value(C,M) = Value(A,M) (+/-) Value(B,M).  (Frame lemma,
   --  same shape as Ed25519's Lemma_Bval_Eq.)
   procedure Lemma_Value_Add (A, B, C : GF; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 16
                  and then In_Bound (A, 2 * Brd) and then In_Bound (B, 2 * Brd)
                  and then (for all K in 0 .. M - 1 => C (K) = A (K) + B (K)),
          Post => Value (C, M) = Value (A, M) + Value (B, M)
   is
   begin
      if M >= 1 then
         Lemma_Value_Add (A, B, C, M - 1);
      end if;
   end Lemma_Value_Add;

   procedure Lemma_Value_Sub (A, B, C : GF; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 16
                  and then In_Bound (A, 2 * Brd) and then In_Bound (B, 2 * Brd)
                  and then (for all K in 0 .. M - 1 => C (K) = A (K) - B (K)),
          Post => Value (C, M) = Value (A, M) - Value (B, M)
   is
   begin
      if M >= 1 then
         Lemma_Value_Sub (A, B, C, M - 1);
      end if;
   end Lemma_Value_Sub;

   function Add (A, B : GF) return GF is
      O : GF := (others => 0);
   begin
      for I in GF'Range loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 => O (K) = A (K) + B (K));
         O (I) := A (I) + B (I);
      end loop;
      Lemma_Value_Add (A, B, O, 16);
      --  To_Fp(O) = Val(O) mod p = (Val A + Val B) mod p = (To_Fp A + To_Fp B) mod p.
      Lemma_Mod_Add (Val (A), Val (B));
      return O;
   end Add;

   function Sub (A, B : GF) return GF is
      O : GF := (others => 0);
   begin
      for I in GF'Range loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 => O (K) = A (K) - B (K));
         O (I) := A (I) - B (I);
      end loop;
      Lemma_Value_Sub (A, B, O, 16);
      Lemma_Mod_Sub (Val (A), Val (B));
      return O;
   end Sub;

   --------------------------------------------------------------------------
   --  Multiply / Square.
   --------------------------------------------------------------------------

   --  The 31-limb schoolbook product and its wide value model.
   type Prod is array (0 .. 30) of I64;

   function WV (T : Prod; M : Natural) return Big.Big_Integer is
     (if M = 0 then Big.To_Big_Integer (0)
      else WV (T, M - 1) + To_Bi (T (M - 1)) * Pw16 (M - 1))
     with Ghost, Pre => M <= 31, Subprogram_Variant => (Decreases => M);

   --  2**(16*(I+J)) = 2**(16*I) * 2**(16*J).
   procedure Lemma_Pw16_Add (I, J : Natural)
     with Ghost, Subprogram_Variant => (Decreases => J),
          Pre  => I <= 30 and then J <= 30,
          Post => Pw16 (I + J) = Pw16 (I) * Pw16 (J)
   is
   begin
      if J >= 1 then
         Lemma_Pw16_Add (I, J - 1);
      end if;
   end Lemma_Pw16_Add;

   --  The limb->Big_Integer conversion is multiplicative on in-range products
   --  (additivity is handled automatically by the prover; multiplicativity needs
   --  to be stated).
   procedure Lemma_To_Bi_Mul (X, Y : I64)
     with Ghost, Pre => X in -Bin .. Bin and then Y in -Bin .. Bin,
          Post => To_Bi (X * Y) = To_Bi (X) * To_Bi (Y)
   is
   begin
      null;
   end Lemma_To_Bi_Mul;

   --  Changing a single limb Pos (< M) of T changes WV(.,M) by
   --  (new - old) * 2**(16*Pos).  Frame lemma over the wide value.
   procedure Lemma_WV_Upd (T0, T1 : Prod; Pos, M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => Pos < 31 and then M <= 31
                  and then (for all K in Prod'Range => (if K /= Pos then T1 (K) = T0 (K))),
          Post => WV (T1, M) =
                    WV (T0, M)
                    + (if Pos < M
                       then (To_Bi (T1 (Pos)) - To_Bi (T0 (Pos))) * Pw16 (Pos)
                       else Big.To_Big_Integer (0))
   is
   begin
      if M >= 1 then
         Lemma_WV_Upd (T0, T1, Pos, M - 1);
      end if;
   end Lemma_WV_Upd;

   --  High tail still to be folded:  sum_{k=Lo..14} T(16+k) * 2**(16*(16+k)).
   function HiRem (T : Prod; Lo : Natural) return Big.Big_Integer is
     (if Lo >= 15 then Big.To_Big_Integer (0)
      else To_Bi (T (16 + Lo)) * Pw16 (16 + Lo) + HiRem (T, Lo + 1))
     with Ghost, Pre => Lo <= 15, Subprogram_Variant => (Decreases => 15 - Lo);

   --  Reduced low contributions of the folded high limbs: sum_{k=0..Hi} T(16+k)*2**(16*k)
   --  (Hi = -1 is the empty sum, so the I=0 and I>=1 cases unify).
   function FoldAcc (T : Prod; Hi : Integer) return Big.Big_Integer is
     (if Hi < 0 then Big.To_Big_Integer (0)
      else To_Bi (T (16 + Hi)) * Pw16 (Hi) + FoldAcc (T, Hi - 1))
     with Ghost, Pre => Hi in -1 .. 14, Subprogram_Variant => (Decreases => Hi);

   --  Changing only the low limbs (< 16) leaves HiRem and FoldAcc unchanged.
   procedure Lemma_HiRem_Eq (T0, T1 : Prod; Lo : Natural)
     with Ghost, Subprogram_Variant => (Decreases => 15 - Lo),
          Pre  => Lo <= 15 and then (for all K in 16 .. 30 => T1 (K) = T0 (K)),
          Post => HiRem (T1, Lo) = HiRem (T0, Lo)
   is
   begin
      if Lo < 15 then
         Lemma_HiRem_Eq (T0, T1, Lo + 1);
      end if;
   end Lemma_HiRem_Eq;

   procedure Lemma_FoldAcc_Eq (T0, T1 : Prod; Hi : Integer)
     with Ghost, Subprogram_Variant => (Decreases => Hi),
          Pre  => Hi in -1 .. 14 and then (for all K in 16 .. 30 => T1 (K) = T0 (K)),
          Post => FoldAcc (T1, Hi) = FoldAcc (T0, Hi)
   is
   begin
      if Hi >= 0 then
         Lemma_FoldAcc_Eq (T0, T1, Hi - 1);
      end if;
   end Lemma_FoldAcc_Eq;

   --  Lift  Val(O) mod p = (Val(A)*Val(B)) mod p  to the To_Fp interface.  Kept
   --  in a small-context lemma so the final equality discharges robustly.
   procedure Lemma_Mul_ToFp (A, B, O : GF)
     with Ghost,
          Pre  => Val (O) mod P = (Val (A) * Val (B)) mod P,
          Post => To_Fp (O) = (To_Fp (A) * To_Fp (B)) mod P
   is
   begin
      Lemma_Mod_Mul (Val (A), Val (B));
      pragma Assert (To_Fp (O) = Val (O) mod P);
      pragma Assert (To_Fp (A) = Val (A) mod P);
      pragma Assert (To_Fp (B) = Val (B) mod P);
      pragma Assert (To_Fp (A) * To_Fp (B) = (Val (A) mod P) * (Val (B) mod P));
      pragma Assert
        ((To_Fp (A) * To_Fp (B)) mod P = ((Val (A) mod P) * (Val (B) mod P)) mod P);
   end Lemma_Mul_ToFp;

   --  The GF value and the wide value agree on the low 16 limbs.
   procedure Lemma_Value_WV (O : GF; T : Prod; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 16 and then (for all K in 0 .. M - 1 => O (K) = T (K)),
          Post => Value (O, M) = WV (T, M)
   is
   begin
      if M >= 1 then
         Lemma_Value_WV (O, T, M - 1);
      end if;
   end Lemma_Value_WV;

   --  WV(T,31) = WV(T,16) + HiRem(T,0): the full value splits into low 16 + tail.
   procedure Lemma_WV_HiRem (T : Prod; N : Natural)
     with Ghost, Subprogram_Variant => (Decreases => N),
          Pre  => N <= 15,
          Post => WV (T, 16 + N) = WV (T, 16) + (HiRem (T, 0) - HiRem (T, N))
   is
   begin
      if N >= 1 then
         Lemma_WV_HiRem (T, N - 1);
      end if;
   end Lemma_WV_HiRem;

   function Mul (A, B : GF) return GF is
      PB : constant I64 := Bin * Bin;     --  2**40: bound on one limb product
      T  : Prod := (others => 0);
      O  : GF := (others => 0);
      Snap : Prod with Ghost;             --  per-iteration wide-value snapshot
   begin
      --  Schoolbook:  T(I+J) += A(I)*B(J).  The bound invariants are as before;
      --  the wide-value invariants additionally prove WV(T) = Val(A)*Val(B).
      for I in 0 .. 15 loop
         for J in 0 .. 15 loop
            --  |A(I)| <= Bin and |B(J)| <= Bin, so the product is in [-PB, PB].
            pragma Assert (A (I) >= -Bin and then A (I) <= Bin);
            pragma Assert (B (J) >= -Bin and then B (J) <= Bin);
            pragma Assert (A (I) * B (J) <= PB and then A (I) * B (J) >= -PB);
            Snap := T;
            T (I + J) := T (I + J) + A (I) * B (J);
            Lemma_WV_Upd (Snap, T, I + J, 31);
            Lemma_Pw16_Add (I, J);
            Lemma_To_Bi_Mul (A (I), B (J));

            --  Assemble the wide-value step:  the single-limb update added
            --  A(I)*B(J) at position I+J, i.e. To_Bi(A(I))*To_Bi(B(J)) at the
            --  weight Pw16(I)*Pw16(J), which is exactly the (J+1)-th term of the
            --  B-row scaled by A(I)*2**(16*I).
            pragma Assert (T (I + J) = Snap (I + J) + A (I) * B (J));
            pragma Assert
              (To_Bi (T (I + J)) - To_Bi (Snap (I + J)) = To_Bi (A (I)) * To_Bi (B (J)));
            pragma Assert (Pw16 (I + J) = Pw16 (I) * Pw16 (J));
            --  Multiply the limb-delta equation through by the weight, one
            --  substitution at a time (the SMT will not do both in one product).
            pragma Assert
              ((To_Bi (T (I + J)) - To_Bi (Snap (I + J))) * Pw16 (I + J)
               = (To_Bi (A (I)) * To_Bi (B (J))) * Pw16 (I + J));
            pragma Assert
              ((To_Bi (A (I)) * To_Bi (B (J))) * Pw16 (I + J)
               = To_Bi (A (I)) * To_Bi (B (J)) * (Pw16 (I) * Pw16 (J)));
            pragma Assert
              (WV (T, 31) = WV (Snap, 31)
               + To_Bi (A (I)) * To_Bi (B (J)) * (Pw16 (I) * Pw16 (J)));
            pragma Assert
              (Value (B, J + 1) = Value (B, J) + To_Bi (B (J)) * Pw16 (J));
            --  Distribute A(I)*2**(16*I) over (Value(B,J+1) - Value(B,J)).
            pragma Assert
              (To_Bi (A (I)) * Pw16 (I) * Value (B, J + 1)
               = To_Bi (A (I)) * Pw16 (I) * Value (B, J)
                 + To_Bi (A (I)) * To_Bi (B (J)) * (Pw16 (I) * Pw16 (J)));

            --  Limbs I .. I+J took this round's term (<= (I+1)*PB); the rest <= I*PB.
            pragma Loop_Invariant
              (for all K in Prod'Range =>
                 (if K >= I and then K <= I + J
                  then T (K) >= -((I64 (I) + 1) * PB)
                       and then T (K) <= (I64 (I) + 1) * PB
                  else T (K) >= -(I64 (I) * PB)
                       and then T (K) <= I64 (I) * PB));
            pragma Loop_Invariant
              (WV (T, 31) =
                 Value (A, I) * Val (B)
                 + To_Bi (A (I)) * Pw16 (I) * Value (B, J + 1));
         end loop;
         --  Row I done:  Value(B,16) = Val(B), so the accumulated value factors.
         pragma Assert (Value (B, 16) = Val (B));
         pragma Assert
           (WV (T, 31) = Value (A, I) * Val (B) + To_Bi (A (I)) * Pw16 (I) * Val (B));
         pragma Assert (Value (A, I + 1) = Value (A, I) + To_Bi (A (I)) * Pw16 (I));
         pragma Assert
           (Value (A, I + 1) * Val (B)
            = Value (A, I) * Val (B) + To_Bi (A (I)) * Pw16 (I) * Val (B));
         pragma Loop_Invariant
           (for all K in Prod'Range =>
              T (K) >= -((I64 (I) + 1) * PB)
              and then T (K) <= (I64 (I) + 1) * PB);
         pragma Loop_Invariant (WV (T, 31) = Value (A, I + 1) * Val (B));
      end loop;
      pragma Assert
        (for all K in Prod'Range => T (K) >= -(16 * PB) and then T (K) <= 16 * PB);
      pragma Assert (WV (T, 31) = Val (A) * Val (B));

      --  Fold the top half: 2**256 = 38 (mod p), so t[i] += 38 * t[i+16].  The
      --  low-16 value absorbs the reduced high limbs.  We track the EXACT value
      --  (carrying the -2p*FoldAcc remainder) and reduce mod p only at the end.
      Lemma_WV_HiRem (T, 15);
      pragma Assert (WV (T, 31) = WV (T, 16) + HiRem (T, 0));
      pragma Assert (WV (T, 16) = Val (A) * Val (B) - HiRem (T, 0));
      for I in 0 .. 14 loop
         Snap := T;
         T (I) := T (I) + 38 * T (I + 16);
         Lemma_WV_Upd (Snap, T, I, 16);
         Lemma_HiRem_Eq (Snap, T, I + 1);
         Lemma_FoldAcc_Eq (Snap, T, I - 1);
         Lemma_Pw16_Add (I, 16);
         Lemma_Pw16_16;
         --  Assemble:  WV gained 38*c*Pw16(I); HiRem lost c*Pw16(16+I); and
         --  38*Pw16(I) - Pw16(16+I) = -2p*Pw16(I).  (c = T(16+I), unchanged.)
         pragma Assert (T (16 + I) = Snap (16 + I));   --  high limb unchanged
         pragma Assert (T (I) - Snap (I) = 38 * Snap (I + 16));
         pragma Assert
           (To_Bi (T (I)) - To_Bi (Snap (I)) = 38 * To_Bi (Snap (I + 16)));
         --  WV gained 38*c*Pw16(I)  (multiply the limb-delta through by Pw16(I)).
         pragma Assert
           ((To_Bi (T (I)) - To_Bi (Snap (I))) * Pw16 (I)
            = 38 * To_Bi (Snap (I + 16)) * Pw16 (I));
         pragma Assert
           (WV (T, 16) = WV (Snap, 16) + 38 * To_Bi (Snap (I + 16)) * Pw16 (I));
         --  HiRem loses the c*Pw16(16+I) term; FoldAcc gains c*Pw16(I).
         pragma Assert
           (HiRem (Snap, I) = To_Bi (Snap (16 + I)) * Pw16 (16 + I) + HiRem (Snap, I + 1));
         pragma Assert
           (FoldAcc (T, I) = To_Bi (T (16 + I)) * Pw16 (I) + FoldAcc (T, I - 1));
         pragma Assert
           (FoldAcc (T, I) = To_Bi (Snap (16 + I)) * Pw16 (I) + FoldAcc (T, I - 1));
         --  38*Pw16(I) - Pw16(16+I) = -2p*Pw16(I), one step at a time.
         pragma Assert (Pw16 (16 + I) = Pw16 (I) * Pw16 (16));
         pragma Assert (Pw16 (I) * Pw16 (16) = Pw16 (I) * (2 * P + 38));
         pragma Assert (Pw16 (I) * (2 * P + 38) = 2 * P * Pw16 (I) + 38 * Pw16 (I));
         pragma Assert (38 * Pw16 (I) - Pw16 (16 + I) = -(2 * P) * Pw16 (I));
         pragma Assert
           (38 * To_Bi (Snap (I + 16)) * Pw16 (I)
              - To_Bi (Snap (16 + I)) * Pw16 (16 + I)
            = To_Bi (Snap (16 + I)) * (38 * Pw16 (I) - Pw16 (16 + I)));
         pragma Assert
           (38 * To_Bi (Snap (I + 16)) * Pw16 (I)
              - To_Bi (Snap (16 + I)) * Pw16 (16 + I)
            = -(2 * P) * (To_Bi (Snap (16 + I)) * Pw16 (I)));
         --  -2p factors over FoldAcc's new term.
         pragma Assert
           (2 * P * FoldAcc (T, I)
            = 2 * P * FoldAcc (T, I - 1)
              + 2 * P * (To_Bi (Snap (16 + I)) * Pw16 (I)));
         pragma Assert (FoldAcc (T, I - 1) = FoldAcc (Snap, I - 1));
         pragma Assert (HiRem (T, I + 1) = HiRem (Snap, I + 1));
         --  Assemble the new exact value, one substitution per step (the carried
         --  invariant about Snap, then HiRem unfold, the -2p combine, FoldAcc).
         pragma Assert
           (WV (Snap, 16)
            = Val (A) * Val (B) - HiRem (Snap, I) - 2 * P * FoldAcc (Snap, I - 1));
         pragma Assert
           (WV (T, 16)
            = Val (A) * Val (B) - HiRem (Snap, I) - 2 * P * FoldAcc (Snap, I - 1)
              + 38 * To_Bi (Snap (I + 16)) * Pw16 (I));
         pragma Assert
           (WV (T, 16)
            = Val (A) * Val (B)
              - (To_Bi (Snap (16 + I)) * Pw16 (16 + I) + HiRem (Snap, I + 1))
              - 2 * P * FoldAcc (Snap, I - 1)
              + 38 * To_Bi (Snap (I + 16)) * Pw16 (I));
         pragma Assert
           (WV (T, 16)
            = Val (A) * Val (B) - HiRem (Snap, I + 1)
              - 2 * P * FoldAcc (Snap, I - 1)
              - 2 * P * (To_Bi (Snap (16 + I)) * Pw16 (I)));
         pragma Assert
           (2 * P * FoldAcc (T, I)
            = 2 * P * FoldAcc (Snap, I - 1)
              + 2 * P * (To_Bi (Snap (16 + I)) * Pw16 (I)));
         pragma Assert
           (WV (T, 16)
            = Val (A) * Val (B) - HiRem (Snap, I + 1) - 2 * P * FoldAcc (T, I));
         pragma Assert
           (WV (T, 16) =
              Val (A) * Val (B) - HiRem (T, I + 1) - 2 * P * FoldAcc (T, I));

         pragma Loop_Invariant
           (for all K in 0 .. I => T (K) >= -CP_In and then T (K) <= CP_In);
         pragma Loop_Invariant
           (for all K in I + 1 .. 30 =>
              T (K) >= -(16 * PB) and then T (K) <= 16 * PB);
         pragma Loop_Invariant
           (WV (T, 16) =
              Val (A) * Val (B) - HiRem (T, I + 1) - 2 * P * FoldAcc (T, I));
      end loop;
      pragma Assert (HiRem (T, 15) = 0);
      pragma Assert (WV (T, 16) = Val (A) * Val (B) - 2 * P * FoldAcc (T, 14));
      Lemma_Mod_PMul (Val (A) * Val (B), FoldAcc (T, 14));
      pragma Assert (WV (T, 16) mod P = (Val (A) * Val (B)) mod P);

      --  Copy the low 16 limbs into the field element; its value = WV(T,16).
      for I in GF'Range loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 => O (K) >= -CP_In and then O (K) <= CP_In);
         pragma Loop_Invariant (for all K in 0 .. I - 1 => O (K) = T (K));
         O (I) := T (I);
      end loop;
      Lemma_Value_WV (O, T, 16);
      pragma Assert (Val (O) mod P = (Val (A) * Val (B)) mod P);

      --  The two carry passes preserve the value mod p.
      Carry_Pass (O);
      pragma Assert (Val (O) mod P = (Val (A) * Val (B)) mod P);
      Carry_Final (O);
      pragma Assert (Val (O) mod P = (Val (A) * Val (B)) mod P);
      Lemma_Mul_ToFp (A, B, O);
      return O;
   end Mul;

   function Square (A : GF) return GF is
   begin
      return Mul (A, A);
   end Square;

   --------------------------------------------------------------------------
   --  Inverse (A**(p-2)) and the sqrt exponent (A**((p-5)/8)).
   --------------------------------------------------------------------------

   --------------------------------------------------------------------------
   --  Power-of-two lemmas (bridge the base-2 Pw2 and base-2**16 Pw16 ladders).
   --------------------------------------------------------------------------

   --  2**(M+N) = 2**M * 2**N.
   procedure Lemma_Pw2_Add (M, N : Natural)
     with Ghost, Subprogram_Variant => (Decreases => N),
          Pre  => M <= 1_000_000 and then N <= 1_000_000,
          Post => Pw2 (M + N) = Pw2 (M) * Pw2 (N)
   is
   begin
      if N = 0 then
         pragma Assert (Pw2 (N) = 1);
         pragma Assert (M + N = M);
      else
         Lemma_Pw2_Add (M, N - 1);
         pragma Assert (Pw2 (N) = 2 * Pw2 (N - 1));
         pragma Assert (M + N = (M + (N - 1)) + 1);
         pragma Assert (Pw2 (M + N) = 2 * Pw2 (M + N - 1));
         pragma Assert (Pw2 (M + N) = 2 * (Pw2 (M) * Pw2 (N - 1)));
      end if;
   end Lemma_Pw2_Add;

   --  2**16 = 65536 (log-depth so the SMT unfolding stays shallow).
   procedure Lemma_Pw2_16 with Ghost, Post => Pw2 (16) = 65536 is
   begin
      pragma Assert (Pw2 (2) = 4);
      Lemma_Pw2_Add (2, 2);
      pragma Assert (Pw2 (4) = 16);
      Lemma_Pw2_Add (4, 4);
      pragma Assert (Pw2 (8) = 256);
      Lemma_Pw2_Add (8, 8);
      pragma Assert (Pw2 (16) = 65536);
   end Lemma_Pw2_16;

   --  2**(16*K) = (2**16)**K, i.e. the radix-2**16 ladder is the base-2 one.
   procedure Lemma_Pw16_Pw2 (K : Natural)
     with Ghost, Subprogram_Variant => (Decreases => K),
          Pre  => K <= 16,
          Post => Pw16 (K) = Pw2 (16 * K)
   is
   begin
      if K = 0 then
         pragma Assert (Pw16 (0) = 1);
         pragma Assert (Pw2 (0) = 1);
      else
         Lemma_Pw16_Pw2 (K - 1);
         Lemma_Pw2_16;
         Lemma_Pw2_Add (16, 16 * (K - 1));
         pragma Assert (Pw16 (K) = 65536 * Pw16 (K - 1));
         pragma Assert (16 + 16 * (K - 1) = 16 * K);
         pragma Assert (Pw2 (16 * K) = Pw2 (16) * Pw2 (16 * (K - 1)));
      end if;
   end Lemma_Pw16_Pw2;

   --------------------------------------------------------------------------
   --  Modular-exponentiation lemmas (model of the Inv / Pow2523 addition
   --  chains).  All ghost, all proved from Lemma_Mod_Mul (hence ultimately
   --  from the single Lemma_Euclid axiom); no new assumptions.
   --------------------------------------------------------------------------

   --  Fp_Pow lands in the canonical residue range [0, p).
   procedure Lemma_Fp_Pow_Range (X, E : Big.Big_Integer)
     with Ghost, Pre => E >= 0,
          Post => Fp_Pow (X, E) >= 0 and then Fp_Pow (X, E) < P
   is
   begin
      pragma Assert (Pw16 (15) > 0);
      pragma Assert (Pw16 (15) >= 1);
      pragma Assert (P > 0);
   end Lemma_Fp_Pow_Range;

   --  Successor:  X**(E+1) = (X**E * X) mod p   (one unfold of Fp_Pow).
   procedure Lemma_Fp_Pow_Succ (X, E : Big.Big_Integer)
     with Ghost, Pre => E >= 0,
          Post => Fp_Pow (X, E + 1) = (Fp_Pow (X, E) * X) mod P
   is
   begin
      pragma Assert (E + 1 > 0);
      pragma Assert (Fp_Pow (X, E + 1) = (Fp_Pow (X, (E + 1) - 1) * X) mod P);
      pragma Assert ((E + 1) - 1 = E);
   end Lemma_Fp_Pow_Succ;

   --  Exponent additivity:  X**(A+B) = (X**A * X**B) mod p.  Induction on B,
   --  using modular multiplicativity to fold the inner residues.
   procedure Lemma_Fp_Pow_Add (X, A, B : Big.Big_Integer)
     with Ghost, Subprogram_Variant => (Decreases => B),
          Pre  => A >= 0 and then B >= 0,
          Post => Fp_Pow (X, A + B) = (Fp_Pow (X, A) * Fp_Pow (X, B)) mod P
   is
   begin
      pragma Assert (Pw16 (15) > 0);
      pragma Assert (P > 0);
      if B <= 0 then
         --  B = 0:  Fp_Pow(X,0) = 1, and Fp_Pow(X,A) is already reduced.
         Lemma_Fp_Pow_Range (X, A);
         pragma Assert (Fp_Pow (X, B) = 1);
         pragma Assert (A + B = A);
         pragma Assert ((Fp_Pow (X, A) * 1) mod P = Fp_Pow (X, A) mod P);
         pragma Assert (Fp_Pow (X, A) mod P = Fp_Pow (X, A));
      else
         declare
            PA  : constant Big.Big_Integer := Fp_Pow (X, A);
            PB1 : constant Big.Big_Integer := Fp_Pow (X, B - 1);
            U   : constant Big.Big_Integer := PA * PB1;   --  inner product
         begin
            pragma Assert (P > 0);
            Lemma_Fp_Pow_Range (X, A);       --  PA = Fp_Pow(X,A) in [0,p)
            pragma Assert (PA >= 0 and then PA < P);
            --  IH:  X**(A+B-1) = (PA * PB1) mod p.
            Lemma_Fp_Pow_Add (X, A, B - 1);
            pragma Assert (A + (B - 1) = A + B - 1);
            pragma Assert (Fp_Pow (X, A + B - 1) = U mod P);

            --  LHS:  X**(A+B) = (X**(A+B-1) * X) mod p = (U mod p * X) mod p.
            Lemma_Fp_Pow_Succ (X, A + B - 1);
            pragma Assert (A + B - 1 + 1 = A + B);
            pragma Assert (Fp_Pow (X, A + B) = ((U mod P) * X) mod P);
            Lemma_Mod_Mul (U, X);                 --  (U*X) mod p = (U mod p * X mod p) mod p
            Lemma_Mod_Mul (U mod P, X);
            pragma Assert (U mod P >= 0 and then U mod P < P);
            pragma Assert ((U mod P) mod P = U mod P);
            pragma Assert (((U mod P) * X) mod P = (U * X) mod P);
            pragma Assert (Fp_Pow (X, A + B) = (U * X) mod P);

            --  RHS:  (PA * X**B) mod p = (PA * (PB1 * X mod p)) mod p
            --                          = (PA * PB1 * X) mod p = (U * X) mod p.
            Lemma_Fp_Pow_Succ (X, B - 1);
            pragma Assert (B - 1 + 1 = B);
            pragma Assert (Fp_Pow (X, B) = (PB1 * X) mod P);
            Lemma_Mod_Mul (PA, Fp_Pow (X, B));
            Lemma_Mod_Mul (PB1, X);
            pragma Assert
              ((PA * Fp_Pow (X, B)) mod P = (PA * ((PB1 * X) mod P)) mod P);
            Lemma_Mod_Mul (PA, (PB1 * X) mod P);
            Lemma_Mod_Mul (PA, PB1 * X);
            pragma Assert (PA mod P = PA);   --  PA in [0,p) by range
            pragma Assert ((PA * ((PB1 * X) mod P)) mod P = (PA * (PB1 * X)) mod P);
            pragma Assert (PA * (PB1 * X) = U * X);
            pragma Assert ((Fp_Pow (X, A) * Fp_Pow (X, B)) mod P = (U * X) mod P);
         end;
      end if;
   end Lemma_Fp_Pow_Add;

   --  Doubling:  X**(2E) = (X**E * X**E) mod p   (additivity with A = B = E).
   procedure Lemma_Fp_Pow_Dbl (X, E : Big.Big_Integer)
     with Ghost, Pre => E >= 0,
          Post => Fp_Pow (X, 2 * E) = (Fp_Pow (X, E) * Fp_Pow (X, E)) mod P
   is
   begin
      Lemma_Fp_Pow_Add (X, E, E);
      pragma Assert (E + E = 2 * E);
   end Lemma_Fp_Pow_Dbl;

   --  Closed form of the Inv addition-chain exponent at loop-top for index I
   --  (TweetNaCl inv25519, loop "for I in reverse 0..253").  Verified inductive:
   --  Inv_Exp(I-1) = 2*Inv_Exp(I) + c(I), c(I)=0 iff I in {2,4}; and the final
   --  step gives 2*Inv_Exp(0)+1 = 2**255-21 = p-2.  (Numerically cross-checked.)
   function Inv_Corr (I : Natural) return Big.Big_Integer is
     (if I >= 4 then Big.To_Big_Integer (0)
      elsif I = 3 then -Big.To_Big_Integer (1)
      elsif I = 2 then -Big.To_Big_Integer (2)
      elsif I = 1 then -Big.To_Big_Integer (5)
      else            -Big.To_Big_Integer (10))
     with Ghost, Pre => I <= 253;

   function Inv_Exp (I : Natural) return Big.Big_Integer is
     (Pw2 (254 - I) - 1 + Inv_Corr (I))
     with Ghost, Pre => I <= 253;

   --  c(I): the conditional "* A" step is skipped at I in {2,4}.
   function Inv_C (I : Natural) return Big.Big_Integer is
     (if I = 2 or else I = 4 then Big.To_Big_Integer (0)
      else Big.To_Big_Integer (1))
     with Ghost;

   --  Exponent after processing index I (loop-body bottom).
   function Inv_Exp_B (I : Natural) return Big.Big_Integer is
     (2 * Inv_Exp (I) + Inv_C (I))
     with Ghost, Pre => I <= 253;

   --  The chain recurrence:  the bottom exponent of step I+1 is the top exponent
   --  of step I.  Reduces to  2*Inv_Corr(I+1) + Inv_C(I+1) - 1 = Inv_Corr(I).
   procedure Lemma_Inv_Step (I : Natural)
     with Ghost, Pre => I <= 252, Post => Inv_Exp_B (I + 1) = Inv_Exp (I)
   is
   begin
      pragma Assert (254 - (I + 1) = 253 - I);
      pragma Assert (Pw2 (254 - I) = 2 * Pw2 (253 - I));   --  unfold (254-I > 0)
      pragma Assert (Inv_Exp (I + 1) = Pw2 (253 - I) - 1 + Inv_Corr (I + 1));
      pragma Assert (Inv_Exp (I) = 2 * Pw2 (253 - I) - 1 + Inv_Corr (I));
      pragma Assert (Inv_Exp_B (I + 1) = 2 * Inv_Exp (I + 1) + Inv_C (I + 1));
   end Lemma_Inv_Step;

   function Inv (A : GF) return GF is
      C   : GF := A;
      AF  : constant Big.Big_Integer := To_Fp (A) with Ghost;
      E   : Big.Big_Integer := Big.To_Big_Integer (1) with Ghost;
   begin
      pragma Assert (Pw16 (15) > 0);
      pragma Assert (P > 0);
      --  C = A = A**1 = Fp_Pow(AF, 1) at entry (Inv_Exp(253) = 2**1-1 = 1).
      Lemma_Fp_Pow_Range (AF, Big.To_Big_Integer (0));
      pragma Assert (Fp_Pow (AF, 1) = (Fp_Pow (AF, 0) * AF) mod P);
      pragma Assert (Fp_Pow (AF, 0) = 1);
      pragma Assert (AF mod P = AF);                 --  AF = To_Fp(A) in [0,p)
      pragma Assert (Fp_Pow (AF, 1) = AF);
      pragma Assert (To_Fp (C) = Fp_Pow (AF, E));

      for I in reverse 0 .. 253 loop
         --  Chain the exponent from the previous iteration's bottom invariant
         --  (E = Inv_Exp_B(I+1)) to this iteration's top value (E = Inv_Exp(I)).
         if I < 253 then
            Lemma_Inv_Step (I);
         end if;
         pragma Assert (E = Inv_Exp (I));            --  carried into the body
         pragma Assert (To_Fp (C) = Fp_Pow (AF, E));
         pragma Assert (In_Bound (C, Brd));

         --  Square:  Square's post gives To_Fp(C) = (To_Fp(C_old))**2 mod p, and
         --  C_old had To_Fp = Fp_Pow(AF,E), so To_Fp(C) = Fp_Pow(AF, 2E).
         Lemma_Fp_Pow_Dbl (AF, E);
         C := Square (C);
         pragma Assert (To_Fp (C) = Fp_Pow (AF, 2 * E));
         E := 2 * E;
         pragma Assert (To_Fp (C) = Fp_Pow (AF, E));    --  with the doubled E
         pragma Assert (E >= 0);

         if I /= 2 and then I /= 4 then
            --  Mul by A:  To_Fp(C) = (Fp_Pow(AF,E) * AF) mod p = Fp_Pow(AF,E+1).
            Lemma_Fp_Pow_Succ (AF, E);
            C := Mul (C, A);
            pragma Assert (To_Fp (C) = Fp_Pow (AF, E + 1));
            E := E + 1;
         end if;

         --  Bottom of body:  E = Inv_Exp_B(I), To_Fp(C) = Fp_Pow(AF, E).
         pragma Assert (E = Inv_Exp_B (I));
         pragma Loop_Invariant (In_Bound (C, Brd));
         pragma Loop_Invariant (E = Inv_Exp_B (I));
         pragma Loop_Invariant (E >= 0);
         pragma Loop_Invariant (To_Fp (C) = Fp_Pow (AF, E));
      end loop;

      --  After the loop the last index processed was 0:  E = 2*Inv_Exp(0)+1
      --  = 2**255 - 21 = p - 2.
      pragma Assert (E = Inv_Exp_B (0));
      pragma Assert (Inv_Exp (0) = Pw2 (254) - 1 - 10);
      pragma Assert (E = 2 * (Pw2 (254) - 11) + 1);
      --  2**255 = p + 19  (from 2**256 = Pw16(16) = 2p + 38).
      Lemma_Pw16_Pw2 (16);                           --  Pw16(16) = 2**256
      Lemma_Pw16_16;                                 --  Pw16(16) = 2p + 38
      pragma Assert (Pw2 (256) = 2 * Pw2 (255));      --  one unfold (256 > 0)
      pragma Assert (2 * Pw2 (255) = 2 * P + 38);
      pragma Assert (Pw2 (255) = P + 19);
      pragma Assert (Pw2 (255) = 2 * Pw2 (254));      --  one unfold (255 > 0)
      pragma Assert (E = Pw2 (255) - 21);
      pragma Assert (E = P - 2);
      pragma Assert (To_Fp (C) = Fp_Pow (AF, P - 2));
      return C;
   end Inv;

   function Pow2523 (A : GF) return GF is
      C : GF := A;
   begin
      for I in reverse 0 .. 250 loop
         pragma Loop_Invariant (In_Bound (C, Brd));
         C := Square (C);
         if I /= 1 then
            C := Mul (C, A);
         end if;
      end loop;
      return C;
   end Pow2523;

   --------------------------------------------------------------------------
   --  Conditional swap.
   --------------------------------------------------------------------------

   procedure Sel (P, Q : in out GF; Swap : Boolean) is
      --  Branch-free swap.  S is 0 or 1 (Boolean'Pos is a representation cast,
      --  not a branch); P + S*(Q-P) selects Q when S=1 and P when S=0, with no
      --  secret-dependent control flow or memory addressing.
      S : constant I64 := I64 (Boolean'Pos (Swap));
      D : I64;
      P_In : constant GF := P with Ghost;
      Q_In : constant GF := Q with Ghost;
   begin
      for I in GF'Range loop
         D := Q (I) - P (I);
         P (I) := P (I) + S * D;
         Q (I) := Q (I) - S * D;

         pragma Loop_Invariant
           (for all K in 0 .. I =>
              (if Swap then P (K) = Q'Loop_Entry (K) and then Q (K) = P'Loop_Entry (K)
               else P (K) = P'Loop_Entry (K) and then Q (K) = Q'Loop_Entry (K)));
         pragma Loop_Invariant
           (for all K in I + 1 .. 15 =>
              P (K) = P'Loop_Entry (K) and then Q (K) = Q'Loop_Entry (K));
      end loop;

      --  Lift the proven array-level swap to the To_Fp model (value-preserving).
      if Swap then
         Lemma_To_Fp_Cong (P, Q_In);
         Lemma_To_Fp_Cong (Q, P_In);
      else
         Lemma_To_Fp_Cong (P, P_In);
         Lemma_To_Fp_Cong (Q, Q_In);
      end if;
   end Sel;

   --------------------------------------------------------------------------
   --  Encode / decode.
   --------------------------------------------------------------------------

   --  One step of the borrow chain, isolated so the nonlinear assembly proves in
   --  a clean context (load-robustness).  Given the per-limb borrow relation and
   --  the running invariant at I, re-establishes it at I+1.
   procedure Lemma_Borrow_Step
     (M0, M1, TMa, PLa : Freeze_Limbs; I : Natural; Bin, Bout : U64)
     with Ghost,
          Pre  => I in 1 .. 15
                  and then Bin <= 1 and then Bout <= 1
                  and then TMa (I) <= 65535 and then PLa (I) <= 65535
                  and then (for all J in 0 .. 15 =>
                              (if J /= I then M1 (J) = M0 (J)))
                  and then I64 (M1 (I) and 16#FFFF#)
                           = I64 (TMa (I)) - I64 (PLa (I)) - I64 (Bin)
                             + I64 (Bout) * 65536
                  and then UVal (M0, I)
                           = UVal (TMa, I) - UVal (PLa, I)
                             + To_Bi (I64 (Bin)) * Pw16 (I),
          Post => UVal (M1, I + 1)
                  = UVal (TMa, I + 1) - UVal (PLa, I + 1)
                    + To_Bi (I64 (Bout)) * Pw16 (I + 1)
   is
   begin
      Lemma_UVal_Frame (M1, M0, I);     --  UVal(M1,I) = UVal(M0,I)
      Lemma_UVal_Ext (M1, I);
      Lemma_UVal_Ext (TMa, I);
      Lemma_UVal_Ext (PLa, I);
      Lemma_To_Bi_Mul (I64 (Bout), 65536);
      pragma Assert (I64 (TMa (I) and 16#FFFF#) = I64 (TMa (I)));
      pragma Assert (I64 (PLa (I) and 16#FFFF#) = I64 (PLa (I)));
      pragma Assert (Pw16 (I + 1) = 65536 * Pw16 (I));
      pragma Assert (UVal (M1, I) = UVal (M0, I));
      --  UVal(TMa,I+1), UVal(PLa,I+1) via the unfolds (canonical limbs).
      pragma Assert
        (UVal (TMa, I + 1) = UVal (TMa, I) + To_Bi (I64 (TMa (I))) * Pw16 (I));
      pragma Assert
        (UVal (PLa, I + 1) = UVal (PLa, I) + To_Bi (I64 (PLa (I))) * Pw16 (I));
      --  Per-limb difference, then multiply through by Pw16(I) step by step.
      pragma Assert
        (To_Bi (I64 (M1 (I) and 16#FFFF#))
         = To_Bi (I64 (TMa (I))) - To_Bi (I64 (PLa (I)))
           - To_Bi (I64 (Bin)) + To_Bi (I64 (Bout)) * 65536);
      pragma Assert
        (To_Bi (I64 (Bout)) * 65536 * Pw16 (I)
         = To_Bi (I64 (Bout)) * Pw16 (I + 1));
      pragma Assert
        (To_Bi (I64 (M1 (I) and 16#FFFF#)) * Pw16 (I)
         = (To_Bi (I64 (TMa (I))) - To_Bi (I64 (PLa (I)))
            - To_Bi (I64 (Bin)) + To_Bi (I64 (Bout)) * 65536) * Pw16 (I));
      pragma Assert
        ((To_Bi (I64 (TMa (I))) - To_Bi (I64 (PLa (I)))
          - To_Bi (I64 (Bin)) + To_Bi (I64 (Bout)) * 65536) * Pw16 (I)
         = To_Bi (I64 (TMa (I))) * Pw16 (I) - To_Bi (I64 (PLa (I))) * Pw16 (I)
           - To_Bi (I64 (Bin)) * Pw16 (I) + To_Bi (I64 (Bout)) * Pw16 (I + 1));
      pragma Assert
        (To_Bi (I64 (M1 (I) and 16#FFFF#)) * Pw16 (I)
         = To_Bi (I64 (TMa (I))) * Pw16 (I) - To_Bi (I64 (PLa (I))) * Pw16 (I)
           - To_Bi (I64 (Bin)) * Pw16 (I) + To_Bi (I64 (Bout)) * Pw16 (I + 1));
   end Lemma_Borrow_Step;

   --  One conditional subtraction of p (TweetNaCl freeze step), branch-free and
   --  constant-time.  From canonical limbs it computes
   --     UVal(TM) := UVal(TM) - (if UVal(TM) >= p then p else 0).
   --  The 16-limb borrow chain gives  UVal(MM) = UVal(TM) - p + Bb*2**256  with
   --  Bb = 1 iff UVal(TM) < p; the masked MM (= TM-p digits) is selected when
   --  Bb = 0, else TM is kept.
   procedure Freeze_Sub (TM : in out Freeze_Limbs)
     with Global => null, Always_Terminates => True,
          Pre  => (for all I in 0 .. 15 => TM (I) <= 65535),
          Post => (for all I in 0 .. 15 => TM (I) <= 65535)
                  and then UVal (TM, 16) =
                    (if UVal (TM'Old, 16) >= P
                     then UVal (TM'Old, 16) - P
                     else UVal (TM'Old, 16))
   is
      MM  : Freeze_Limbs := (others => 0);
      Bb  : U64;
      TM0 : constant Freeze_Limbs := TM with Ghost;   --  input snapshot
      MMu : Freeze_Limbs with Ghost;                  --  pre-mask snapshot

      --  Borrow bit out of limb I.
      function Borrow (I : Natural) return U64 is
        (Interfaces.Shift_Right (MM (I), 16) and 1)
        with Pre => I <= 15;
   begin
      Lemma_PLimbs_Val;                 --  UVal(P_Limbs,16) = P
      Lemma_UVal_Bound (TM, 16);        --  UVal(TM,16) in [0, 2**256)

      --  ---- limb 0 (no incoming borrow) ----
      MM (0) := TM (0) - P_Limbs (0);
      Lemma_Borrow_Limb (TM (0), P_Limbs (0), 0);
      Lemma_To_Bi_Mul (I64 (Borrow (0)), 65536);
      Lemma_UVal_Ext (MM, 0);
      Lemma_UVal_Ext (TM, 0);
      Lemma_UVal_Ext (P_Limbs, 0);
      pragma Assert (I64 (TM (0) and 16#FFFF#) = I64 (TM (0)));
      pragma Assert (I64 (P_Limbs (0) and 16#FFFF#) = I64 (P_Limbs (0)));
      pragma Assert (Pw16 (1) = 65536);
      pragma Assert
        (UVal (MM, 1) = UVal (TM, 1) - UVal (P_Limbs, 1)
           + To_Bi (I64 (Borrow (0))) * Pw16 (1));

      --  ---- limbs 1 .. 15 (borrow chain) ----
      for I in 1 .. 15 loop
         pragma Loop_Invariant (Borrow (I - 1) <= 1);
         pragma Loop_Invariant
           (UVal (MM, I) = UVal (TM, I) - UVal (P_Limbs, I)
              + To_Bi (I64 (Borrow (I - 1))) * Pw16 (I));
         declare
            Bin : constant U64 := Borrow (I - 1);
            MMs : constant Freeze_Limbs := MM with Ghost;
         begin
            MM (I) := TM (I) - P_Limbs (I) - Bin;
            Lemma_Borrow_Limb (TM (I), P_Limbs (I), Bin);
            --  MM(I) = TM(I) - P_Limbs(I) - Bin, so the borrow relation holds.
            pragma Assert
              (I64 (MM (I) and 16#FFFF#)
               = I64 (TM (I)) - I64 (P_Limbs (I)) - I64 (Bin)
                 + I64 (Borrow (I)) * 65536);
            Lemma_Borrow_Step (MMs, MM, TM, P_Limbs, I, Bin, Borrow (I));
         end;
      end loop;

      --  Total difference with the final borrow Bb.
      Bb := Borrow (15);
      pragma Assert (Bb <= 1);
      pragma Assert
        (UVal (MM, 16) = UVal (TM0, 16) - P + To_Bi (I64 (Bb)) * Pw16 (16));
      Lemma_UVal_Bound (MM, 16);        --  UVal(MM,16) in [0, 2**256)
      Lemma_Pw16_16;                    --  Pw16(16) = 2p + 38 = 2**256
      --  Hence Bb = 1 iff UVal(TM0) < p.
      pragma Assert (if Bb = 0 then UVal (TM0, 16) >= P);
      pragma Assert (if Bb = 1 then UVal (TM0, 16) < P);

      --  ---- mask all limbs to 16 bits (UVal preserved; makes MM canonical) ----
      MMu := MM;
      for I in 0 .. 15 loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 => MM (K) = (MMu (K) and 16#FFFF#));
         pragma Loop_Invariant
           (for all K in I .. 15 => MM (K) = MMu (K));
         MM (I) := MM (I) and 16#FFFF#;
      end loop;
      pragma Assert
        (for all K in 0 .. 15 =>
           MM (K) <= 65535
           and then (MM (K) and 16#FFFF#) = (MMu (K) and 16#FFFF#));
      Lemma_UVal_Frame_Lo (MM, MMu, 16);
      pragma Assert
        (UVal (MM, 16) = UVal (TM0, 16) - P + To_Bi (I64 (Bb)) * Pw16 (16));

      --  ---- branch-free select:  TM := (Bb = 0) ? MM : TM ----
      declare
         Mask : constant U64 := Bb - 1;          --  all-ones if Bb=0, else 0
         TMp  : constant Freeze_Limbs := TM with Ghost;
      begin
         for I in 0 .. 15 loop
            pragma Loop_Invariant
              (for all K in 0 .. I - 1 =>
                 TM (K) = (if Bb = 0 then MM (K) else TMp (K)));
            pragma Loop_Invariant (for all K in I .. 15 => TM (K) = TMp (K));
            TM (I) := (TM (I) and not Mask) or (MM (I) and Mask);
            pragma Assert
              (TM (I) = (if Bb = 0 then MM (I) else TMp (I)));
         end loop;
         --  TM = (Bb=0 ? MM : TMp); lift to UVal (low 16 bits agree pointwise).
         if Bb = 0 then
            Lemma_UVal_Frame_Lo (TM, MM, 16);
         else
            Lemma_UVal_Frame_Lo (TM, TMp, 16);
         end if;
      end;
   end Freeze_Sub;

   --  Serialise the low 16 bits of each limb as two little-endian bytes, so
   --  Bytes_Val(O,32) = UVal(TM,16).  Isolated so the byte assembly proves in a
   --  small context (load-robustness).
   procedure Pack_Bytes (O : out Byte_Array; TM : Freeze_Limbs)
     with Global => null, Always_Terminates => True,
          Pre  => O'Length = 32,
          Post => Bytes_Val (O, 32) = UVal (TM, 16)
   is
   begin
      O := (others => 0);
      for I in 0 .. 15 loop
         pragma Loop_Invariant (Bytes_Val (O, 2 * I) = UVal (TM, I));
         declare
            Os : constant Byte_Array := O with Ghost;   --  bytes 0..2I-1 fixed
            B0 : constant U64 := TM (I) and 16#FF#;
            B1 : constant U64 := Interfaces.Shift_Right (TM (I), 8) and 16#FF#;
         begin
            O (O'First + 2 * I)     := Byte (B0);
            O (O'First + 2 * I + 1) := Byte (B1);

            --  Bytes_Val recursion (two unfolds, via the lemma).
            Lemma_Bytes_Val_Ext (O, 2 * I);       --  M = 2*I
            Lemma_Bytes_Val_Ext (O, 2 * I + 1);   --  M = 2*I+1

            Lemma_Bytes_Val_Frame (O, Os, 2 * I);       --  low bytes unchanged
            pragma Assert (Bytes_Val (O, 2 * I) = UVal (TM, I));
            pragma Assert (I64 (O (O'First + 2 * I)) = I64 (B0));
            pragma Assert (I64 (O (O'First + 2 * I + 1)) = I64 (B1));
            --  (x and 0xFF) + 256*((x>>8) and 0xFF) = x and 0xFFFF.
            pragma Assert (B0 + 256 * B1 = (TM (I) and 16#FFFF#));
            pragma Assert (I64 (B0) + 256 * I64 (B1) = I64 (TM (I) and 16#FFFF#));
            Lemma_To_Bi_Mul (I64 (B1), 256);
            Lemma_Pw16_Pw2 (I);                       --  Pw16(I) = Pw2(16*I)
            Lemma_Pw2_Add (16 * I, 8);                --  Pw2(16I+8)=Pw2(16I)*Pw2(8)
            pragma Assert (Pw2 (8) = 256 and then To_Bi (256) = 256);
            pragma Assert (8 * (2 * I) = 16 * I and then 8 * (2 * I + 1) = 16 * I + 8);
            pragma Assert
              (To_Bi (I64 (B0)) + 256 * To_Bi (I64 (B1))
               = To_Bi (I64 (TM (I) and 16#FFFF#)));
            pragma Assert
              (To_Bi (I64 (O (O'First + 2 * I))) * Pw2 (8 * (2 * I))
               + To_Bi (I64 (O (O'First + 2 * I + 1))) * Pw2 (8 * (2 * I + 1))
               = To_Bi (I64 (TM (I) and 16#FFFF#)) * Pw16 (I));
            pragma Assert (Bytes_Val (O, 2 * (I + 1)) = UVal (TM, I + 1));
         end;
      end loop;
   end Pack_Bytes;

   procedure Pack (O : out Byte_Array; N : GF) is
      T  : GF := N;
      TM : Freeze_Limbs := (others => 0);
   begin
      Carry_Pass (T);
      Carry_Final (T);
      --  The first Carry_Final leaves limb 0 in [-38, 65573] (nearly canonical),
      --  so the second one fully canonicalises: every limb lands in [0, 2**16).
      Carry_Final (T);
      pragma Assert (for all K in GF'Range => T (K) >= 0 and then T (K) <= 65535);

      --  TM = T as unsigned 16-bit limbs, so UVal(TM) = Val(T) exactly.
      for I in 0 .. 15 loop
         pragma Loop_Invariant (for all K in 0 .. I - 1 => TM (K) <= 65535);
         pragma Loop_Invariant (UVal (TM, I) = Value (T, I));
         declare
            TMs : constant Freeze_Limbs := TM with Ghost;
         begin
            pragma Assert (T (I) in 0 .. 65535);
            --  T(I) >= 0 here (canonical), so the plain conversion equals the
            --  TweetNaCl Unsigned_64'Mod and is provably value-preserving.
            TM (I) := Interfaces.Unsigned_64 (T (I));
            pragma Assert (TM (I) <= 65535);
            pragma Assert ((TM (I) and 16#FFFF#) = TM (I));  --  TM(I) < 2**16
            pragma Assert (I64 (TM (I) and 16#FFFF#) = T (I));
            Lemma_UVal_Frame (TM, TMs, I);                   --  low limbs unchanged
            pragma Assert
              (UVal (TM, I + 1)
               = UVal (TM, I) + To_Bi (I64 (TM (I) and 16#FFFF#)) * Pw16 (I));
            pragma Assert (UVal (TM, I + 1) = UVal (TMs, I) + To_Bi (T (I)) * Pw16 (I));
            pragma Assert (Value (T, I + 1) = Value (T, I) + To_Bi (T (I)) * Pw16 (I));
         end;
      end loop;
      pragma Assert (UVal (TM, 16) = Val (T));

      --  Reduce UVal(TM) modulo p with two conditional subtractions of p
      --  (TweetNaCl freeze, done twice).  UVal(TM) = Val(T) in [0, 2**256) =
      --  [0, 2p+38) < 3p, so two subtractions land in [0, p) and the result is
      --  Val(T) mod p = To_Fp(N).
      pragma Assert (Val (T) mod P = Val (N) mod P);   --  carries kept the residue
      declare
         V0 : constant Big.Big_Integer := UVal (TM, 16) with Ghost;   --  = Val(T)
         V1 : Big.Big_Integer with Ghost;
      begin
         Lemma_UVal_Bound (TM, 16);
         Lemma_Pw16_16;                       --  Pw16(16) = 2p + 38
         pragma Assert (V0 = Val (T) and then V0 >= 0 and then V0 < 2 * P + 38);

         Freeze_Sub (TM);
         V1 := UVal (TM, 16);
         pragma Assert (V1 = (if V0 >= P then V0 - P else V0));
         Freeze_Sub (TM);
         pragma Assert (UVal (TM, 16) = (if V1 >= P then V1 - P else V1));

         --  Case analysis: the result is in [0, p) and equals V0 - k*p, so it
         --  is V0 mod p.  (Inlined, no nested ghost block: a conditional-
         --  expression ghost constant trips a GNAT codegen bug under the
         --  assertions-ignored runtime profile.)
         pragma Assert (UVal (TM, 16) >= 0 and then UVal (TM, 16) < P);
         pragma Assert
           (if V0 < P then UVal (TM, 16) = V0 - 0 * P
            elsif V0 < 2 * P then UVal (TM, 16) = V0 - 1 * P
            else UVal (TM, 16) = V0 - 2 * P);
         Lemma_Mod_KM (V0, Big.To_Big_Integer (0), P);
         Lemma_Mod_KM (V0, Big.To_Big_Integer (1), P);
         Lemma_Mod_KM (V0, Big.To_Big_Integer (2), P);
         Lemma_Mod_Small (UVal (TM, 16), P); --  result mod p = result
         pragma Assert (UVal (TM, 16) = V0 mod P);
         pragma Assert (UVal (TM, 16) = To_Fp (N));   --  Val(T) mod p
      end;

      --  Byte extraction: Bytes_Val(O,32) = UVal(TM,16) = To_Fp(N).
      Pack_Bytes (O, TM);
   end Pack;

   function Unpack (N : Byte_Array) return GF is
      O : GF := (others => 0);
   begin
      for I in 0 .. 15 loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 => O (K) >= 0 and then O (K) <= 65535);
         pragma Loop_Invariant (Value (O, I) = Bytes_Val (N, 2 * I));
         declare
            Os : constant GF := O with Ghost;
            B0 : constant I64 := I64 (N (N'First + 2 * I)) with Ghost;
            B1 : constant I64 := I64 (N (N'First + 2 * I + 1)) with Ghost;
         begin
            O (I) := I64 (N (N'First + 2 * I)) + I64 (N (N'First + 2 * I + 1)) * 256;
            pragma Assert (O (I) = B0 + B1 * 256);
            pragma Assert (B0 in 0 .. 255 and then B1 in 0 .. 255);
            --  Value contribution of limb I = the two little-endian bytes 2I, 2I+1.
            Lemma_Value_Upd (Os, O, I, I + 1);
            pragma Assert (Os (I) = 0);
            pragma Assert
              (Value (O, I + 1) = Value (Os, I) + To_Bi (O (I)) * Pw16 (I));
            Lemma_Pw16_Pw2 (I);                       --  Pw16(I) = Pw2(16*I)
            Lemma_Pw2_Add (16 * I, 8);                --  Pw2(16I+8)=Pw2(16I)*Pw2(8)
            Lemma_To_Bi_Mul (B1, 256);                --  To_Bi(B1*256)=To_Bi(B1)*256
            pragma Assert (Pw2 (8) = 256 and then To_Bi (256) = 256);
            pragma Assert (To_Bi (O (I)) = To_Bi (B0) + To_Bi (B1) * 256);
            pragma Assert (8 * (2 * I) = 16 * I and then 8 * (2 * I + 1) = 16 * I + 8);
            pragma Assert
              (To_Bi (O (I)) * Pw16 (I)
               = To_Bi (B0) * Pw2 (8 * (2 * I))
                 + To_Bi (B1) * Pw2 (8 * (2 * I + 1)));
            pragma Assert
              (Bytes_Val (N, 2 * I + 1)
               = Bytes_Val (N, 2 * I) + To_Bi (B0) * Pw2 (8 * (2 * I)));
            pragma Assert
              (Bytes_Val (N, 2 * I + 2)
               = Bytes_Val (N, 2 * I + 1) + To_Bi (B1) * Pw2 (8 * (2 * I + 1)));
            pragma Assert (Value (O, I + 1) = Bytes_Val (N, 2 * (I + 1)));
         end;
      end loop;
      pragma Assert (Value (O, 16) = Bytes_Val (N, 32));

      --  Mask bit 255: clear the top bit of limb 15 (= reduce mod 2**255).
      declare
         Ob  : constant GF := O with Ghost;
         V15 : constant I64 := O (15) with Ghost;
         Q   : constant I64 := O (15) / 32768 with Ghost;
         R   : constant I64 := O (15) mod 32768 with Ghost;
      begin
         O (15) := O (15) mod 32768;
         Lemma_Value_Bound (Ob, 15);                  --  Value(Ob,15) in [0, Pw16(15))
         Lemma_Value_Upd (Ob, O, 15, 16);
         pragma Assert (V15 = Q * 32768 + R);          --  I64 div/mod identity
         pragma Assert (Q in 0 .. 1 and then R in 0 .. 32767);
         Lemma_To_Bi_Mul (Q, 32768);
         pragma Assert (To_Bi (32768) = 32768);
         pragma Assert (To_Bi (V15) = To_Bi (Q) * 32768 + To_Bi (R));
         Lemma_Pw16_Pw2 (15);                          --  Pw16(15) = Pw2(240)
         Lemma_Pw2_Add (15, 240);                      --  Pw2(255)=Pw2(15)*Pw2(240)
         pragma Assert (Pw2 (15) = 32768 and then Pw16 (15) = Pw2 (240));
         pragma Assert (32768 * Pw16 (15) = Pw2 (255));
         declare
            Lo : constant Big.Big_Integer := Value (Ob, 15) with Ghost;
            A  : constant Big.Big_Integer := Lo + To_Bi (R) * Pw16 (15) with Ghost;
         begin
            --  Value(O,16) = A: the bit-clear replaced limb 15's value V15 by R.
            pragma Assert (Ob (15) = V15 and then O (15) = R);
            pragma Assert
              (To_Bi (O (15)) = To_Bi (R) and then To_Bi (Ob (15)) = To_Bi (V15));
            pragma Assert (Value (Ob, 16) = Lo + To_Bi (V15) * Pw16 (15));
            pragma Assert
              (Value (O, 16) = Value (Ob, 16) + (To_Bi (R) - To_Bi (V15)) * Pw16 (15));
            pragma Assert (Value (O, 16) = A);

            --  Bytes_Val(N,32) = Value(Ob,16) = A + Q*2**255  (V15 = Q*2^15 + R).
            pragma Assert (Value (Ob, 16) = Bytes_Val (N, 32));
            pragma Assert
              (To_Bi (V15) * Pw16 (15)
               = To_Bi (R) * Pw16 (15) + To_Bi (Q) * (32768 * Pw16 (15)));
            pragma Assert (To_Bi (Q) * (32768 * Pw16 (15)) = To_Bi (Q) * Pw2 (255));
            pragma Assert (Bytes_Val (N, 32) = A + To_Bi (Q) * Pw2 (255));

            --  A in [0, 2**255): Lo < 2^240, To_Bi(R) <= 2^15-1.
            pragma Assert (Lo >= 0 and then Lo < Pw16 (15));
            pragma Assert (To_Bi (R) <= 32767);
            pragma Assert (A <= 32768 * Pw16 (15) - 1);
            pragma Assert (A >= 0 and then A < Pw2 (255));

            --  Hence (A + Q*2**255) mod 2**255 = A mod 2**255 = A:  setting
            --  Z = A + Q*2**255, K = Q gives (Z - Q*2**255) mod 2**255 = Z mod ..
            pragma Assert (Pw2 (255) > 0);
            Lemma_Mod_KM (A + To_Bi (Q) * Pw2 (255), To_Bi (Q), Pw2 (255));
            Lemma_Mod_Small (A, Pw2 (255));
            pragma Assert
              (A + To_Bi (Q) * Pw2 (255) - To_Bi (Q) * Pw2 (255) = A);
            pragma Assert ((A + To_Bi (Q) * Pw2 (255)) mod Pw2 (255) = A);
            pragma Assert (Val (O) = Bytes_Val (N, 32) mod Pw2 (255));
         end;
      end;
      return O;
   end Unpack;

   --------------------------------------------------------------------------
   --  Constants and canonical comparisons.
   --------------------------------------------------------------------------

   function Zero return GF is
      O : constant GF := (others => 0);
   begin
      Lemma_Value_Zero (O, 16);
      pragma Assert (Val (O) = 0);
      return O;
   end Zero;

   function One return GF is
      Z : constant GF := (others => 0);
      O : GF := (others => 0);
   begin
      O (0) := 1;
      Lemma_Value_Zero (Z, 16);
      Lemma_Value_Upd (Z, O, 0, 16);
      pragma Assert (Val (O) = 1);
      pragma Assert (P > 1);
      return O;
   end One;

   function Equal_Canonical (A, B : GF) return Boolean is
      CA : Byte_Array (1 .. 32);
      CB : Byte_Array (1 .. 32);
      Diff : Byte := 0;
   begin
      Pack (CA, A);
      Pack (CB, B);
      for I in CA'Range loop
         Diff := Diff or (CA (I) xor CB (I));
      end loop;
      return Diff = 0;
   end Equal_Canonical;

   function Parity (A : GF) return Byte is
      C : Byte_Array (1 .. 32);
   begin
      Pack (C, A);
      return C (C'First) and 1;
   end Parity;

end SPARK.Crypto.Curve25519;
