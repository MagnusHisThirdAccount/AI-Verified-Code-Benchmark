--  Reviewable SP 800-38A CTR-mode functional model, shared by SPARK.Crypto.AES_CTR
--  and SPARK.Crypto.AES_BS.Crypt.  It pins down two things a reviewer can check
--  against the standard by eye:
--
--    * the 128-bit counter block as an integer (Ctr_Val, big-endian per
--      SP 800-38A) and its "increment the counter mod 2**128" step, and
--    * the CTR output byte = plaintext byte XOR the AES keystream byte over the
--      counter for that block (CTR_Byte, built on the FIPS 197 block cipher
--      SPARK.Crypto.AES_Model.AES_Block).
--
--  Everything here is Ghost: it carries no run-time cost and exists only so the
--  Crypt postconditions can state, and gnatprove can discharge, functional
--  correctness.  The value-model idioms mirror the proven Bytes_Val/Pw2 model in
--  spark-crypto-curve25519.

with Interfaces;
with SPARK.Crypto.AES_Model;
with Ada.Numerics.Big_Numbers.Big_Integers;

package SPARK.Crypto.AES_CTR_Model
  with SPARK_Mode => On
is
   use type SPARK.Crypto.Byte;
   use type SPARK.Crypto.Byte_Array;
   use type SPARK.Crypto.AES_Model.Byte16;
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   package Big renames Ada.Numerics.Big_Numbers.Big_Integers;
   use type Big.Big_Integer;

   package Byte_Conv is new Big.Unsigned_Conversions (Interfaces.Unsigned_8);

   function To_Bi (B : Byte) return Big.Big_Integer is
     (Byte_Conv.To_Big_Integer (B))
     with Ghost;

   --  2**N.
   function Pw2 (N : Natural) return Big.Big_Integer is
     (if N = 0 then Big.To_Big_Integer (1) else 2 * Pw2 (N - 1))
     with Ghost, Subprogram_Variant => (Decreases => N), Post => Pw2'Result > 0;

   --  2**A * 2**B = 2**(A+B).
   procedure Lemma_Pw2_Add (A, B : Natural)
     with Ghost, Subprogram_Variant => (Decreases => B),
          Pre  => A <= 256 and then B <= 256,
          Post => Pw2 (A + B) = Pw2 (A) * Pw2 (B);

   --------------------------------------------------------------------------
   --  The counter block as a 128-bit big-endian integer (SP 800-38A).
   --
   --  The block is 16 bytes, most significant first: byte C(C'First) has weight
   --  2**120 and byte C(C'First+15) weight 2**0.  We model it LSB-first by "limb"
   --  index i in 0..15 (weight 2**(8*i)), where limb i is the byte at offset
   --  15-i; Ctr_Val_Aux(C, M) is the value of the low M limbs.
   --------------------------------------------------------------------------

   function Ctr_Val_Aux (C : Byte_Array; M : Natural) return Big.Big_Integer is
     (if M = 0 then Big.To_Big_Integer (0)
      else Ctr_Val_Aux (C, M - 1)
           + To_Bi (C (C'First + (16 - M))) * Pw2 (8 * (M - 1)))
     with Ghost, Pre => C'Length = 16 and then M <= 16,
          Subprogram_Variant => (Decreases => M);

   function Ctr_Val (C : Byte_Array) return Big.Big_Integer is
     (Ctr_Val_Aux (C, 16))
     with Ghost, Pre => C'Length = 16;

   --------------------------------------------------------------------------
   --  The SP 800-38A counter sequence and the CTR output byte.
   --------------------------------------------------------------------------

   --  "Every byte strictly below position J is 0xFF" -- the carry-in test for
   --  byte J of a big-endian increment (lower position = less significant).
   function Tail_FF (C : Byte_Array; J : Natural) return Boolean is
     (for all P in C'Range => (if P > J then C (P) = 16#FF#))
     with Ghost;

   --  One big-endian increment (mod 2**128) at the byte level: the trailing run
   --  of 0xFF bytes flips to 0, the next byte goes up by one, the rest are
   --  unchanged (bounds-preserving).  Lemma_Inc_Bytes_Val proves this equals
   --  +1 mod 2**128 on Ctr_Val, i.e. exactly what AES_CTR.Increment computes.
   function Inc_Bytes (C : Byte_Array) return Byte_Array is
     ([for K in C'Range => (if Tail_FF (C, K) then C (K) + 1 else C (K))])
     with Ghost, Pre => C'Length = 16,
          Post => Inc_Bytes'Result'First = C'First
                  and then Inc_Bytes'Result'Last = C'Last;

   --  Boundary split of the carry-in test: positions above J-1 = {J} + positions
   --  above J.  Used to climb the carry one limb at a time.
   procedure Lemma_Tail_FF_Step (C : Byte_Array; J : Natural)
     with Ghost, Pre => C'Length = 16 and then J in C'Range,
          Post => Tail_FF (C, J - 1)
                  = (C (J) = 16#FF# and then Tail_FF (C, J));

   --  The counter block for CTR block N: the initial block C incremented N
   --  times (SP 800-38A "the increments of an initial counter block").
   function Ctr_Seq (C : Byte_Array; N : Natural) return Byte_Array is
     (if N = 0 then C else Inc_Bytes (Ctr_Seq (C, N - 1)))
     with Ghost, Pre => C'Length = 16,
          Post => Ctr_Seq'Result'Length = 16,
          Subprogram_Variant => (Decreases => N);

   --  The CTR output byte at position I (0-based): plaintext byte XOR the AES
   --  keystream byte for block I/16 (SP 800-38A: O_j = CIPH(T_j),
   --  output_j = input_j xor O_j).  This is the whole CTR functional spec.
   function CTR_Byte
     (Key : Byte_Array; C0 : Byte_Array; In_Buf : Byte_Array; I : Natural)
      return Byte
   is
     (In_Buf (In_Buf'First + I)
      xor AES_Model.AES_Block (Key, Ctr_Seq (C0, I / 16)) (1 + I mod 16))
     with Ghost,
          Pre => (Key'Length = 16 or else Key'Length = 32)
                 and then C0'Length = 16
                 and then I < In_Buf'Length;

   --  One unfold of Ctr_Val_Aux (fires on a fresh array term).
   procedure Lemma_Ctr_Val_Ext (C : Byte_Array; M : Natural)
     with Ghost, Pre => C'Length = 16 and then M < 16,
          Post => Ctr_Val_Aux (C, M + 1)
                  = Ctr_Val_Aux (C, M)
                    + To_Bi (C (C'First + (15 - M))) * Pw2 (8 * M);

   --  Ctr_Val_Aux over the low M limbs depends only on those M bytes.
   procedure Lemma_Ctr_Val_Frame (C1, C2 : Byte_Array; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => C1'Length = 16 and then C2'Length = 16 and then M <= 16
                  and then (for all I in 0 .. M - 1 =>
                              C1 (C1'First + (15 - I)) = C2 (C2'First + (15 - I))),
          Post => Ctr_Val_Aux (C1, M) = Ctr_Val_Aux (C2, M);

   --  Changing a single limb Pos shifts Ctr_Val_Aux over the low M limbs by
   --  (new - old) * 2**(8*Pos)  (only if that limb is among the low M).
   procedure Lemma_Ctr_Val_Upd (C0, C1 : Byte_Array; Pos, M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => C0'Length = 16 and then C1'Length = 16
                  and then Pos < 16 and then M <= 16
                  and then (for all I in 0 .. 15 =>
                              (if I /= Pos then
                                 C1 (C1'First + (15 - I)) = C0 (C0'First + (15 - I)))),
          Post => Ctr_Val_Aux (C1, M) =
                    Ctr_Val_Aux (C0, M)
                    + (if Pos < M
                       then (To_Bi (C1 (C1'First + (15 - Pos)))
                             - To_Bi (C0 (C0'First + (15 - Pos)))) * Pw2 (8 * Pos)
                       else Big.To_Big_Integer (0));

   --  Ctr_Val_Aux of the low M limbs lands in [0, 2**(8*M)).
   procedure Lemma_Ctr_Bound (C : Byte_Array; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => C'Length = 16 and then M <= 16,
          Post => Ctr_Val_Aux (C, M) >= 0 and then Ctr_Val_Aux (C, M) < Pw2 (8 * M);

   --  A run of M low limbs all = 0xFF has value 2**(8*M) - 1 (a full wrap).
   procedure Lemma_All_FF (C : Byte_Array; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => C'Length = 16 and then M <= 16
                  and then (for all I in 0 .. M - 1 =>
                              C (C'First + (15 - I)) = 16#FF#),
          Post => Ctr_Val_Aux (C, M) = Pw2 (8 * M) - 1;

   --  One carry step of a big-endian +1, as a self-contained value fact (so the
   --  heavy Big_Integer algebra is proved once in a small context, not inline in
   --  the Increment loop).  Top is the counter before this byte is bumped; New_C
   --  is Top with limb Pos increased by one (mod 256), all other limbs equal.
   --  Given Top already absorbed the all-0xFF low-Pos run, conclude New_C's value:
   --  the carry either continues (limb Pos wrapped to 0) or settles (+1 total).
   procedure Lemma_Inc_Iter (Old_C, Top, New_C : Byte_Array; Pos : Natural)
     with Ghost,
          Pre  => Old_C'Length = 16 and then Top'Length = 16
                  and then New_C'Length = 16 and then Pos < 16
                  and then Ctr_Val (Top) = Ctr_Val (Old_C) - (Pw2 (8 * Pos) - 1)
                  and then (for all I in 0 .. 15 =>
                              (if I /= Pos then
                                 New_C (New_C'First + (15 - I))
                                 = Top (Top'First + (15 - I))))
                  and then New_C (New_C'First + (15 - Pos))
                           = Top (Top'First + (15 - Pos)) + 1,
          Post => (if New_C (New_C'First + (15 - Pos)) = 0
                   then Ctr_Val (New_C)
                        = Ctr_Val (Old_C) - (Pw2 (8 * (Pos + 1)) - 1)
                   else Ctr_Val (New_C) = Ctr_Val (Old_C) + 1);

   --------------------------------------------------------------------------
   --  Modular-arithmetic helpers (proved, no axioms).
   --------------------------------------------------------------------------

   --  0 <= A < M  =>  A mod M = A.
   procedure Lemma_Mod_Small (A, M : Big.Big_Integer)
     with Ghost, Pre => M > 0 and then A >= 0 and then A < M,
          Post => A mod M = A;

   --  Subtracting any multiple of a positive modulus leaves the residue fixed.
   procedure Lemma_Mod_KM (Z, K, M : Big.Big_Integer)
     with Ghost, Pre => M > 0, Post => (Z - K * M) mod M = Z mod M;

   --  M mod M = 0  (the wrap case: 2**128 mod 2**128).
   procedure Lemma_Mod_Self (M : Big.Big_Integer)
     with Ghost, Pre => M > 0, Post => M mod M = 0;

   --------------------------------------------------------------------------
   --  CTR-sequence value + counter injectivity (no axioms).
   --------------------------------------------------------------------------

   --  The byte-level big-endian increment Inc_Bytes is exactly +1 mod 2**128 on
   --  the counter's integer value -- so Ctr_Seq is the value-correct counter
   --  sequence, matching what AES_CTR.Increment computes.
   procedure Lemma_Inc_Bytes_Val (C : Byte_Array)
     with Ghost, Pre => C'Length = 16,
          Post => Ctr_Val (Inc_Bytes (C)) = (Ctr_Val (C) + 1) mod Pw2 (128);

   --  Definitional unfold of Ctr_Seq at a fresh index, as a lemma so it fires in
   --  large contexts where the recursive expression-function body would not.
   procedure Lemma_Ctr_Seq_Step (C : Byte_Array; N : Natural)
     with Ghost, Pre => C'Length = 16 and then N < Natural'Last,
          Post => Ctr_Seq (C, N + 1) = Inc_Bytes (Ctr_Seq (C, N));

   --  Ctr_Val_Aux is injective on the low M limbs: equal values force equal
   --  limbs (leading-digit argument; each limb < 2**8, low part < 2**(8*(M-1))).
   procedure Lemma_Ctr_Inj (X, Y : Byte_Array; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => X'Length = 16 and then Y'Length = 16 and then M <= 16
                  and then Ctr_Val_Aux (X, M) = Ctr_Val_Aux (Y, M),
          Post => (for all I in 0 .. M - 1 =>
                     X (X'First + (15 - I)) = Y (Y'First + (15 - I)));

   --  Counters of equal value give equal AES blocks (the keystream depends only
   --  on the counter's value, not its array bounds).  Bridges the running
   --  Counter to the spec's Ctr_Seq in the Crypt proofs.
   --  Element-wise form too (proved inside, in this small context, where the
   --  array-"=" congruence fires; callers in large units use it directly to
   --  avoid that congruence failing to instantiate among many hypotheses).
   procedure Lemma_Block_Cong (Key, X, Y : Byte_Array)
     with Ghost,
          Pre  => (Key'Length = 16 or else Key'Length = 32)
                  and then X'Length = 16 and then Y'Length = 16
                  and then Ctr_Val (X) = Ctr_Val (Y),
          Post => AES_Model.AES_Block (Key, X) = AES_Model.AES_Block (Key, Y)
                  and then (for all Pos in 1 .. 16 =>
                              AES_Model.AES_Block (Key, X) (Pos)
                              = AES_Model.AES_Block (Key, Y) (Pos));

   --  A 16-byte sub-block of A (at offset Off) equal byte-for-byte to Blk gives
   --  the same AES block.  Takes the WHOLE array A (not a slice actual) so the
   --  AES_Block term over A(A'First+Off..) matches a caller's slice expression
   --  (e.g. ECB4x's per-block postcondition); avoids the slice-actual mismatch.
   procedure Lemma_Block_Eq_At
     (Key : Byte_Array; A : Byte_Array; Off : Natural; Blk : Byte_Array)
     with Ghost,
          Pre  => (Key'Length = 16 or else Key'Length = 32)
                  and then Blk'Length = 16 and then Off <= 2 ** 20
                  and then Off + 16 <= A'Length
                  and then (for all I in 0 .. 15 =>
                              Blk (Blk'First + I) = A (A'First + Off + I)),
          Post => AES_Model.AES_Block
                    (Key, A (A'First + Off .. A'First + Off + 15))
                  = AES_Model.AES_Block (Key, Blk)
                  and then
                    (for all Pos in 1 .. 16 =>
                       AES_Model.AES_Block
                         (Key, A (A'First + Off .. A'First + Off + 15)) (Pos)
                       = AES_Model.AES_Block (Key, Blk) (Pos));

end SPARK.Crypto.AES_CTR_Model;
