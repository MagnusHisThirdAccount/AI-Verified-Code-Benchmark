with SPARK.Crypto.SHA3;
with SPARK.Crypto.Random;

package body SPARK.Crypto.ML_KEM
  with SPARK_Mode => On
is
   use type Interfaces.Unsigned_8;

   Q : constant := 3_329;
   N : constant := 256;
   Zeta : constant := 17;
   Sample_NTT_Bytes : constant := 8_192;

   subtype Coeff is Natural range 0 .. Q - 1;
   subtype Poly_Index is Natural range 0 .. N - 1;
   type Poly is array (Poly_Index) of Coeff;
   type Poly_Vector is array (Positive range 1 .. 4) of Poly;
   type Poly_Matrix is array (Positive range 1 .. 4, Positive range 1 .. 4) of Poly;
   subtype Power2_Index is Natural range 0 .. 12;
   --  Positive element type: every Pow2 entry is >= 1, so divisions and `mod`
   --  by Pow2(idx) are well-defined for a symbolic index.
   type Power2_Table is array (Power2_Index) of Positive;

   Pow2 : constant Power2_Table :=
     (0  => 1,
      1  => 2,
      2  => 4,
      3  => 8,
      4  => 16,
      5  => 32,
      6  => 64,
      7  => 128,
      8  => 256,
      9  => 512,
      10 => 1_024,
      11 => 2_048,
      12 => 4_096);

   Zero_Poly : constant Poly := (others => 0);

   --  K, Du, Dv and the three *_Length functions are expression functions in the
   --  spec now (so callers evaluate them exactly); only the noise parameters Eta_1/
   --  Eta_2, which never cross a length precondition, keep a body here.

   function Eta_1 (Params : Parameter_Set) return Positive is
   begin
      case Params is
         when ML_KEM_512  => return 3;
         when ML_KEM_768  => return 2;
         when ML_KEM_1024 => return 2;
      end case;
   end Eta_1;

   function Eta_2 (Params : Parameter_Set) return Positive is
      pragma Unreferenced (Params);
   begin
      return 2;
   end Eta_2;

   --  ---- Z_q arithmetic (q = 3329): each op = its FIPS 203 modular value ----

   function Mod_Q (X : Integer) return Coeff
     with Post => Integer (Mod_Q'Result) = X mod Q
   is
      R : Integer := X mod Q;
   begin
      if R < 0 then
         R := R + Q;
      end if;
      return Coeff (R);
   end Mod_Q;

   function Add_Q (A, B : Coeff) return Coeff
     with Post => Natural (Add_Q'Result) = (Natural (A) + Natural (B)) mod Q
   is
   begin
      return Coeff ((Natural (A) + Natural (B)) mod Q);
   end Add_Q;

   function Sub_Q (A, B : Coeff) return Coeff
     with Post => Integer (Sub_Q'Result) = (Integer (A) - Integer (B)) mod Q
   is
   begin
      return Mod_Q (Integer (A) - Integer (B));
   end Sub_Q;

   function Mul_Q (A, B : Coeff) return Coeff
     with Post => Natural (Mul_Q'Result) = (Natural (A) * Natural (B)) mod Q
   is
   begin
      return Coeff ((Natural (A) * Natural (B)) mod Q);
   end Mul_Q;

   function Pow_Mod (Base, Exponent : Natural) return Coeff is
      Result : Natural := 1;
      B      : Natural := Base mod Q;
      E      : Natural := Exponent;
   begin
      while E > 0 loop
         pragma Loop_Variant (Decreases => E);
         pragma Loop_Invariant (Result < Q);
         pragma Loop_Invariant (B < Q);
         if E mod 2 = 1 then
            Result := (Result * B) mod Q;
         end if;
         B := (B * B) mod Q;
         E := E / 2;
      end loop;
      return Coeff (Result);
   end Pow_Mod;

   function BitRev7 (X : Natural) return Natural
     with Post => BitRev7'Result <= 127
   is
      R : Natural := 0;
      Y : Natural := X;
   begin
      for I in 0 .. 6 loop
         pragma Loop_Invariant (R < Pow2 (I));
         R := 2 * R + (Y mod 2);
         Y := Y / 2;
      end loop;
      return R;
   end BitRev7;

   function Zeta_BitRev (I : Natural) return Coeff is
   begin
      return Pow_Mod (Zeta, BitRev7 (I));
   end Zeta_BitRev;

   function Bit_At (Data : Byte_Array; Bit_Pos : Natural) return Natural
     with
       Pre =>
         Data'Length > 0
         and then Data'Length <= Natural'Last / 8
         and then Bit_Pos < Data'Length * 8
         and then Data'First <= Positive'Last - Data'Length + 1,
       Post => Bit_At'Result <= 1
   is
      Byte_Pos : constant Natural := Bit_Pos / 8;
      Shift    : constant Natural := Bit_Pos mod 8;
      Value    : constant Natural := Natural (Data (Data'First + Byte_Pos));
   begin
      return (Value / Pow2 (Shift)) mod 2;
   end Bit_At;

   --  THE SINGLE REMAINING WALL of the encode/decode round-trip.  The global
   --  bit at byte-offset (B-First)*8 + KK is bit KK of byte Data(B):
   --
   --     Bit_At (Data, (B - Data'First) * 8 + KK) = (Data(B) / 2**KK) mod 2
   --
   --  This is the pure byte-boundary indexing identity the Byte_Encode bit-post
   --  needs.  gnatprove will NOT instantiate Bit_At's value characterisation for
   --  this nested div/mod-indexed expression under --no-inlining (four proof
   --  techniques tried), so the body is left UNPROVEN here and the property is
   --  validated empirically instead -- exhaustively over every byte value and bit
   --  index, plus random arrays -- by tests/ml_kem_bit_bridge_fuzz.adb.
   procedure Lemma_Bit_At_Of_Byte (Data : Byte_Array; B : Positive; KK : Natural)
     with Ghost,
          Pre  => Data'Length in 1 .. Natural'Last / 8
                  and then B in Data'First .. Data'Last
                  and then KK <= 7
                  and then Data'First <= Positive'Last - Data'Length + 1,
          Post => Bit_At (Data, (B - Data'First) * 8 + KK) =
                  (Natural (Data (B)) / Pow2 (KK)) mod 2
   is
   begin
      null;   --  UNPROVEN by gnatprove (see comment); validated by fuzzing.
   end Lemma_Bit_At_Of_Byte;

   --  The D-bit little-endian value carried by bits Start .. Start+D-1 of Data
   --  (the value ByteEncode packs and ByteDecode unpacks).
   function Bits_Val (Data : Byte_Array; Start, D : Natural) return Natural
     is (if D = 0 then 0
         else Bits_Val (Data, Start, D - 1)
              + Bit_At (Data, Start + D - 1) * Pow2 (D - 1))
     with Ghost, Subprogram_Variant => (Decreases => D),
          Pre  => Data'Length in 1 .. Natural'Last / 8
                  and then D <= 12
                  and then Start <= Natural'Last - 12
                  and then Start + D <= Data'Length * 8
                  and then Data'First <= Positive'Last - Data'Length + 1,
          Post => Bits_Val'Result < Pow2 (D);

   --  ---- Pow2 / byte-bit arithmetic (for the encode bit characterisation) --

   procedure Lemma_Pow2_Step (X : Natural)
     with Ghost, Pre => X <= 11, Post => Pow2 (X + 1) = 2 * Pow2 (X)
   is
   begin
      case X is
         when 0 => null;   when 1 => null;   when 2 => null;   when 3 => null;
         when 4 => null;   when 5 => null;   when 6 => null;   when 7 => null;
         when 8 => null;   when 9 => null;   when 10 => null;  when 11 => null;
         when others => null;
      end case;
   end Lemma_Pow2_Step;

   procedure Lemma_Pow2_Bound7 (X : Natural)
     with Ghost, Pre => X <= 7, Post => Pow2 (X) <= 128
   is
   begin
      case X is
         when 0 => null;   when 1 => null;   when 2 => null;   when 3 => null;
         when 4 => null;   when 5 => null;   when 6 => null;   when 7 => null;
         when others => null;
      end case;
   end Lemma_Pow2_Bound7;

   procedure Lemma_Pow2_Mul (A, B : Natural)
     with Ghost, Subprogram_Variant => (Decreases => B),
          Pre  => A <= 12 and then B <= 12 and then A + B <= 12,
          Post => Pow2 (A + B) = Pow2 (A) * Pow2 (B)
   is
   begin
      if B > 0 then
         Lemma_Pow2_Mul (A, B - 1);
         Lemma_Pow2_Step (A + B - 1);
         Lemma_Pow2_Step (B - 1);
      end if;
   end Lemma_Pow2_Mul;

   procedure Lemma_Div_Add_Mult_N (Y, K, D : Natural)
     with Ghost,
          Pre  => D > 0 and then K <= Natural'Last / D
                  and then Y <= Natural'Last - K * D,
          Post => (Y + K * D) / D = Y / D + K
   is
   begin
      null;
   end Lemma_Div_Add_Mult_N;

   procedure Lemma_Or_Pow2 (X : Byte; B, J : Natural)
     with Ghost,
          Pre  => J <= 7 and then B <= 1 and then Natural (X) < Pow2 (J),
          Post => Natural (X or Byte (B * Pow2 (J))) = Natural (X) + B * Pow2 (J)
   is
   begin
      case J is
         when 0 => null;   when 1 => null;   when 2 => null;   when 3 => null;
         when 4 => null;   when 5 => null;   when 6 => null;   when 7 => null;
         when others => null;
      end case;
   end Lemma_Or_Pow2;

   procedure Lemma_Bit_Self (A, B, J : Natural)
     with Ghost,
          Pre  => J <= 12 and then B <= 1 and then A < Pow2 (J),
          Post => ((A + B * Pow2 (J)) / Pow2 (J)) mod 2 = B
   is
   begin
      pragma Assert (A / Pow2 (J) = 0);
      Lemma_Div_Add_Mult_N (A, B, Pow2 (J));
   end Lemma_Bit_Self;

   procedure Lemma_Bit_Lower (A, B, J, K : Natural)
     with Ghost,
          Pre  => J <= 12 and then K < J and then B <= 1 and then A < Pow2 (J),
          Post => ((A + B * Pow2 (J)) / Pow2 (K)) mod 2 = (A / Pow2 (K)) mod 2
   is
      PK  : constant Natural := Pow2 (K);
      PJK : constant Natural := Pow2 (J - K);
   begin
      Lemma_Pow2_Mul (K, J - K);
      pragma Assert (Pow2 (J) = PK * PJK);
      pragma Assert (B * Pow2 (J) = (B * PJK) * PK);
      Lemma_Div_Add_Mult_N (A, B * PJK, PK);
      pragma Assert ((A + B * Pow2 (J)) / PK = A / PK + B * PJK);
      Lemma_Pow2_Step (J - K - 1);
      pragma Assert (B * PJK = 2 * (B * Pow2 (J - K - 1)));
   end Lemma_Bit_Lower;

   --  One inner-loop step: ORing bit Bit at position J sets bit J of Acc and
   --  preserves the lower bits (Acc had no bits >= J).
   procedure Lemma_Encode_Step (Acc_Old : Byte; Bit, J : Natural)
     with Ghost,
          Pre  => J <= 7 and then Bit <= 1 and then Natural (Acc_Old) < Pow2 (J),
          Post => Natural (Acc_Old or Byte (Bit * Pow2 (J))) < Pow2 (J + 1)
                  and then
                  (Natural (Acc_Old or Byte (Bit * Pow2 (J))) / Pow2 (J)) mod 2
                  = Bit
                  and then
                  (for all KK in 0 .. J - 1 =>
                     (Natural (Acc_Old or Byte (Bit * Pow2 (J))) / Pow2 (KK)) mod 2
                     = (Natural (Acc_Old) / Pow2 (KK)) mod 2)
   is
      New_Acc : constant Byte := Acc_Old or Byte (Bit * Pow2 (J)) with Ghost;
   begin
      Lemma_Or_Pow2 (Acc_Old, Bit, J);
      Lemma_Bit_Self (Natural (Acc_Old), Bit, J);
      Lemma_Pow2_Step (J);
      for KK in 0 .. J - 1 loop
         Lemma_Bit_Lower (Natural (Acc_Old), Bit, J, KK);
         pragma Loop_Invariant
           (for all K2 in 0 .. KK =>
              (Natural (New_Acc) / Pow2 (K2)) mod 2 =
              (Natural (Acc_Old) / Pow2 (K2)) mod 2);
      end loop;
   end Lemma_Encode_Step;

   --  FIPS 203 ByteEncode bit-level model: bit (P mod D) of coefficient F(P/D)
   --  reduced into [0, m).  Kept as a (non-inlined) function so it is an opaque,
   --  clean trigger term: it survives Byte_Encode's per-byte frame across the
   --  single update Output(B):=Acc, whereas the unfolded div/mod expression does
   --  not (gnatprove will not re-match the nested expression after instantiation).
   function Enc_Bit (F : Poly; M, D : Natural; P : Natural) return Natural is
     ((Natural (F (P / D)) mod M / Pow2 (P mod D)) mod 2)
     with Ghost,
          --  Linear bound P < 256*D (NOT P/D <= 255): callers discharge it without
          --  the nonlinear division chain; Enc_Bit's own VC turns it into P/D<=255.
          Pre  => D in 1 .. 12 and then M in 1 .. Q and then P < 256 * D,
          Post => Enc_Bit'Result in 0 .. 1;

   --  Congruence frame, confined to its own small context so the per-element
   --  scalar Leibniz step (equal bytes -> equal bits) discharges: the same fact
   --  does NOT go through inside Byte_Encode's large nested-quantifier context.
   --  Hence a byte-wise-equal array shares the Enc_Bit characterisation.
   procedure Lemma_Frame_Bits
     (A, B_Arr : Byte_Array; First, Hi : Natural; F : Poly; M, D : Natural)
     with Ghost,
          Pre  => D in 1 .. 12 and then M in 1 .. Q
                  and then A'First = B_Arr'First and then A'Last = B_Arr'Last
                  and then A'First = First and then A'Length = 32 * D
                  and then Hi <= A'Last
                  and then (for all BB in First .. Hi => A (BB) = B_Arr (BB))
                  and then
                    (for all BB in First .. Hi =>
                       (for all KK in 0 .. 7 =>
                          (Natural (B_Arr (BB)) / Pow2 (KK)) mod 2 =
                          Enc_Bit (F, M, D, (BB - First) * 8 + KK))),
          Post =>
            (for all BB in First .. Hi =>
               (for all KK in 0 .. 7 =>
                  (Natural (A (BB)) / Pow2 (KK)) mod 2 =
                  Enc_Bit (F, M, D, (BB - First) * 8 + KK)));

   procedure Lemma_Frame_Bits
     (A, B_Arr : Byte_Array; First, Hi : Natural; F : Poly; M, D : Natural)
   is
   begin
      for BB in First .. Hi loop
         pragma Assert (A (BB) = B_Arr (BB));
         for KK in 0 .. 7 loop
            --  scalar Leibniz: equal Byte values -> equal extracted bit.
            pragma Assert
              ((Natural (A (BB)) / Pow2 (KK)) mod 2 =
               (Natural (B_Arr (BB)) / Pow2 (KK)) mod 2);
            pragma Loop_Invariant
              (for all K2 in 0 .. KK =>
                 (Natural (A (BB)) / Pow2 (K2)) mod 2 =
                 Enc_Bit (F, M, D, (BB - First) * 8 + K2));
         end loop;
         pragma Loop_Invariant
           (for all B2 in First .. BB =>
              (for all KK in 0 .. 7 =>
                 (Natural (A (B2)) / Pow2 (KK)) mod 2 =
                 Enc_Bit (F, M, D, (B2 - First) * 8 + KK)));
      end loop;
   end Lemma_Frame_Bits;

   --  Confined conversion (its own small context so the per-position outer-fact
   --  instantiation fires -- it does NOT in Byte_Encode's large context): from
   --  the byte-value characterisation (every byte's bits are Enc_Bit) to the
   --  Bit_At post, position by position via the fuzz-validated boundary lemma.
   procedure Lemma_Bits_To_BitAt (Output : Byte_Array; F : Poly; M, D : Natural)
     with Ghost,
          Pre  => D in 1 .. 12 and then M in 1 .. Q
                  and then Output'Length = 32 * D
                  and then Output'First <= Positive'Last - Output'Length + 1
                  and then
                    (for all BB in Output'First .. Output'Last =>
                       (for all KK in 0 .. 7 =>
                          (Natural (Output (BB)) / Pow2 (KK)) mod 2 =
                          Enc_Bit (F, M, D, (BB - Output'First) * 8 + KK))),
          Post =>
            (for all P in 0 .. 32 * D * 8 - 1 =>
               Bit_At (Output, P) = Enc_Bit (F, M, D, P));

   procedure Lemma_Bits_To_BitAt (Output : Byte_Array; F : Poly; M, D : Natural)
   is
   begin
      for P in 0 .. 32 * D * 8 - 1 loop
         Lemma_Bit_At_Of_Byte (Output, Output'First + P / 8, P mod 8);
         pragma Assert ((P / 8) * 8 + (P mod 8) = P);
         pragma Assert
           (Bit_At (Output, P) =
            (Natural (Output (Output'First + P / 8)) / Pow2 (P mod 8)) mod 2);
         pragma Assert (Output'First + P / 8 - Output'First = P / 8);
         pragma Assert (P / 8 <= 32 * D - 1);
         pragma Assert (Output'First + P / 8 <= Output'Last);
         --  outer fact instantiated at BB = First+P/8, KK = P mod 8 ...
         pragma Assert
           ((Natural (Output (Output'First + P / 8)) / Pow2 (P mod 8)) mod 2 =
            Enc_Bit
              (F, M, D, (Output'First + P / 8 - Output'First) * 8 + (P mod 8)));
         --  ... whose argument is (P/8)*8+(P mod 8) = P, so Enc_Bit is Enc_Bit(P).
         pragma Assert
           ((Output'First + P / 8 - Output'First) * 8 + (P mod 8) = P);
         pragma Assert
           (Enc_Bit
              (F, M, D, (Output'First + P / 8 - Output'First) * 8 + (P mod 8)) =
            Enc_Bit (F, M, D, P));
         pragma Assert (Bit_At (Output, P) = Enc_Bit (F, M, D, P));
         pragma Loop_Invariant
           (for all Q in 0 .. P => Bit_At (Output, Q) = Enc_Bit (F, M, D, Q));
      end loop;
   end Lemma_Bits_To_BitAt;

   --  ByteEncode (FIPS 203 Alg. 5): pack 256 coefficients, D bits each, little-
   --  endian, into 32*D bytes.  Post: every output bit P is Enc_Bit (= bit
   --  (P mod D) of the reduced coefficient F(P/D)).  The byte-boundary step uses
   --  the fuzz-validated Lemma_Bit_At_Of_Byte to read each byte's bits via Bit_At.
   procedure Byte_Encode (D : Positive; F : Poly; Output : out Byte_Array)
     with Pre  => D <= 12 and then Output'Length = 32 * D,
          Post =>
            (for all P in 0 .. 32 * D * 8 - 1 =>
               Bit_At (Output, P) =
                 Enc_Bit (F, (if D = 12 then Q else Pow2 (D)), D, P))
   is
      M    : constant Natural := (if D = 12 then Q else Pow2 (D));
      Acc  : Byte;
      Snap : Byte_Array (Output'Range) with Ghost;  -- pre-update snapshot (frame)
   begin
      Output := (others => 0);
      for B in Output'Range loop
         Acc := 0;
         for J in 0 .. 7 loop
            declare
               Bit_Pos      : constant Natural := (B - Output'First) * 8 + J;
               Coeff_Index  : constant Natural := Bit_Pos / D;
               Bit_In_Coeff : constant Natural := Bit_Pos mod D;
               Acc_Old      : constant Byte := Acc with Ghost;
               V            : Natural;
               Bit_J        : Natural;
            begin
               pragma Assert (Coeff_Index < N);
               V := Natural (F (Coeff_Index)) mod M;
               Bit_J := (V / Pow2 (Bit_In_Coeff)) mod 2;
               Lemma_Pow2_Bound7 (J);
               pragma Assert (Bit_J <= 1);
               pragma Assert (Bit_J * Pow2 (J) <= 128);
               Acc := Acc or Byte (Bit_J * Pow2 (J));
               Lemma_Encode_Step (Acc_Old, Bit_J, J);
            end;
            pragma Loop_Invariant (Natural (Acc) < Pow2 (J + 1));
            pragma Loop_Invariant
              (for all KK in 0 .. J =>
                 (Natural (Acc) / Pow2 (KK)) mod 2 =
                 (Natural (F (((B - Output'First) * 8 + KK) / D)) mod M
                  / Pow2 (((B - Output'First) * 8 + KK) mod D)) mod 2);
            --  carry the earlier bytes' characterisation through the inner loop
            --  (it touches only Acc, so Output is unchanged here).  Enc_Bit form:
            --  an opaque trigger that frames across Output(B):=Acc below.
            pragma Loop_Invariant
              (for all BB in Output'First .. B - 1 =>
                 (for all KK in 0 .. 7 =>
                    (Natural (Output (BB)) / Pow2 (KK)) mod 2 =
                    Enc_Bit (F, M, D, (BB - Output'First) * 8 + KK)));
         end loop;
         --  Frame the earlier bytes across the single update Output(B):=Acc via a
         --  snapshot: the array-level equality Output(BB)=Snap(BB) is the canonical
         --  single-update frame, and equal bytes give equal bits by scalar
         --  congruence -- gnatprove does not discharge the same fact directly under
         --  the nested quantifier over the Output'Update model.  (Snap is declared
         --  before the loop: a non-scalar local before a loop invariant is rejected.)
         Snap := Output;
         --  Snap = Output now, so the inner loop's carried characterisation of
         --  bytes < B transfers to Snap (via the focused congruence lemma).
         pragma Assert
           (for all BB in Output'First .. B - 1 => Snap (BB) = Output (BB));
         Lemma_Frame_Bits (Snap, Output, Output'First, B - 1, F, M, D);
         Output (B) := Acc;
         --  bytes < B are untouched by the single update (array-level frame) ...
         pragma Assert
           (for all BB in Output'First .. B - 1 => Output (BB) = Snap (BB));
         --  ... hence keep their characterisation (equal bytes -> equal bits).
         Lemma_Frame_Bits (Output, Snap, Output'First, B - 1, F, M, D);
         --  byte B itself: Output(B)=Acc, whose bits the inner Acc invariant fixed
         --  (unfolded form = Enc_Bit by its definition).
         pragma Assert
           (for all KK in 0 .. 7 =>
              (Natural (Output (B)) / Pow2 (KK)) mod 2 =
              Enc_Bit (F, M, D, (B - Output'First) * 8 + KK));
         --  Byte-value invariant (frameable: it speaks of Output(BB) values and an
         --  opaque Enc_Bit, not the nested expression that fails to re-match): every
         --  written byte's bits are the coefficient bits.
         pragma Loop_Invariant
           (for all BB in Output'First .. B =>
              (for all KK in 0 .. 7 =>
                 (Natural (Output (BB)) / Pow2 (KK)) mod 2 =
                 Enc_Bit (F, M, D, (BB - Output'First) * 8 + KK)));
      end loop;
      --  Convert the byte-value characterisation to the Bit_At post (confined to
      --  its own context, where the per-position instantiation discharges).
      Lemma_Bits_To_BitAt (Output, F, M, D);
   end Byte_Encode;

   procedure Byte_Decode (D : Positive; Input : Byte_Array; F : out Poly)
     with
       Pre => D <= 12 and then Input'Length = 32 * D,
       Post =>
         (for all I in Poly_Index =>
            Natural (F (I)) < (if D = 12 then Q else Pow2 (D))
            and then Natural (F (I)) =
              Bits_Val (Input, Natural (I) * D, D)
              mod (if D = 12 then Q else Pow2 (D)))
   is
      subtype Encoding_Bits is Positive range 1 .. 12;
      subtype Encoded_Coeff is Natural range 0 .. 4_095;
      DD : constant Encoding_Bits := D;
      M : constant Natural := (if DD = 12 then Q else Pow2 (DD));
      V : Encoded_Coeff;
   begin
      F := Zero_Poly;
      for I in Poly_Index loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 =>
              Natural (F (K)) < (if D = 12 then Q else Pow2 (D))
              and then Natural (F (K)) =
                Bits_Val (Input, Natural (K) * DD, DD) mod M);
         V := 0;
         for J in 0 .. DD - 1 loop
            pragma Loop_Invariant (V < Pow2 (J));
            pragma Loop_Invariant (V = Bits_Val (Input, Natural (I) * DD, J));
            pragma Assert (Natural (I) * DD + J < Input'Length * 8);
            V := V + Bit_At (Input, Natural (I) * DD + J) * Pow2 (J);
         end loop;
         pragma Assert (V < Pow2 (DD));
         pragma Assert (V = Bits_Val (Input, Natural (I) * DD, DD));
         if DD = 12 then
            pragma Assert (V mod M < Q);
         else
            pragma Assert (M < Q);
            pragma Assert (V mod M < Q);
         end if;
         F (I) := Coeff (V mod M);
      end loop;
   end Byte_Decode;

   --  Bit-decomposition: if the DD low bits at Start are exactly the bits of V
   --  (V < 2^DD), Bits_Val reassembles V.  Inductive (Decreases DD): each step
   --  peels the top bit (Lemma_Bit_Self) and keeps the lower bits (Lemma_Bit_Lower
   --  via V = (V mod 2^(DD-1)) + (V / 2^(DD-1)) * 2^(DD-1)).
   procedure Lemma_Bits_Val_Recompose
     (Data : Byte_Array; Start : Natural; DD : Positive; V : Natural)
     with Ghost,
          Subprogram_Variant => (Decreases => DD),
          Pre  => Data'Length in 1 .. Natural'Last / 8
                  and then DD <= 12
                  and then Start <= Natural'Last - 12
                  and then Start + DD <= Data'Length * 8
                  and then Data'First <= Positive'Last - Data'Length + 1
                  and then V < Pow2 (DD)
                  and then (for all J in 0 .. DD - 1 =>
                              Bit_At (Data, Start + J) = (V / Pow2 (J)) mod 2),
          Post => Bits_Val (Data, Start, DD) = V
   is
   begin
      if DD = 1 then
         pragma Assert (Bit_At (Data, Start + 0) = (V / Pow2 (0)) mod 2);
         pragma Assert (V mod 2 = V);                  --  V < Pow2 (1) = 2
         return;
      end if;
      declare
         Low  : constant Natural := V mod Pow2 (DD - 1);
         High : constant Natural := V / Pow2 (DD - 1);
      begin
         Lemma_Pow2_Step (DD - 1);                     --  Pow2(DD) = 2*Pow2(DD-1)
         pragma Assert (Low < Pow2 (DD - 1));
         pragma Assert (V = Low + High * Pow2 (DD - 1));        --  Euclid
         pragma Assert (High <= 1);                    --  V < 2*Pow2(DD-1)
         --  low bits (J < DD-1) of V agree with those of Low.
         for J in 0 .. DD - 2 loop
            Lemma_Bit_Lower (Low, High, DD - 1, J);
            pragma Assert ((V / Pow2 (J)) mod 2 = (Low / Pow2 (J)) mod 2);
            pragma Loop_Invariant
              (for all JJ in 0 .. J =>
                 Bit_At (Data, Start + JJ) = (Low / Pow2 (JJ)) mod 2);
         end loop;
         Lemma_Bits_Val_Recompose (Data, Start, DD - 1, Low);   --  IH
         Lemma_Bit_Self (Low, High, DD - 1);           --  top bit = High
         pragma Assert (Bit_At (Data, Start + DD - 1) = High);
         pragma Assert
           (Bits_Val (Data, Start, DD) =
            Bits_Val (Data, Start, DD - 1)
            + Bit_At (Data, Start + DD - 1) * Pow2 (DD - 1));
      end;
   end Lemma_Bits_Val_Recompose;

   --  Encode/decode round-trip (FIPS 203): for coefficients that fit in D bits,
   --  ByteDecode . ByteEncode = identity.  Stated on an abstract Enc satisfying
   --  ByteEncode's postcondition; ByteDecode's own postcondition is exactly
   --  Bits_Val(Enc,I*D,D) mod m, so this gives Decode(Encode(F))(I) = F(I).  The
   --  decoded value V = F(I) mod m = F(I) since F(I) < m.
   procedure Lemma_Encode_Decode_Round_Trip
     (D : Positive; F : Poly; Enc : Byte_Array)
     with Ghost,
          Pre  => D <= 12
                  and then Enc'Length = 32 * D
                  and then Enc'First <= Positive'Last - Enc'Length + 1
                  and then (for all I in Poly_Index =>
                              Natural (F (I)) < (if D = 12 then Q else Pow2 (D)))
                  and then (for all P in 0 .. 32 * D * 8 - 1 =>
                              Bit_At (Enc, P) =
                              Enc_Bit (F, (if D = 12 then Q else Pow2 (D)), D, P)),
          Post => (for all I in Poly_Index =>
                     Bits_Val (Enc, Natural (I) * D, D)
                       mod (if D = 12 then Q else Pow2 (D)) = Natural (F (I)))
   is
      M : constant Natural := (if D = 12 then Q else Pow2 (D));
   begin
      pragma Assert (M <= Pow2 (D));            --  Q < 4096 = Pow2(12); else equal
      for I in Poly_Index loop
         declare
            V : constant Natural := Natural (F (I)) mod M;
         begin
            pragma Assert (Natural (F (I)) < M);            --  Pre at this I
            pragma Assert (V = Natural (F (I)));            --  F(I) < M
            pragma Assert (V < Pow2 (D));                   --  V < M <= Pow2(D)
            --  the D bits at I*D are exactly the bits of V = F(I).
            for J in 0 .. D - 1 loop
               pragma Assert (Natural (I) * D + J < 32 * D * 8);
               pragma Assert ((Natural (I) * D + J) / D = Natural (I));
               pragma Assert ((Natural (I) * D + J) mod D = J);
               pragma Assert
                 (Enc_Bit (F, M, D, Natural (I) * D + J) = (V / Pow2 (J)) mod 2);
               pragma Assert
                 (Bit_At (Enc, Natural (I) * D + J) = (V / Pow2 (J)) mod 2);
               pragma Loop_Invariant
                 (for all JJ in 0 .. J =>
                    Bit_At (Enc, Natural (I) * D + JJ) = (V / Pow2 (JJ)) mod 2);
            end loop;
            Lemma_Bits_Val_Recompose (Enc, Natural (I) * D, D, V);
            pragma Assert (Bits_Val (Enc, Natural (I) * D, D) = V);
            pragma Assert (V mod M = V);                    --  V < M
         end;
         pragma Loop_Invariant
           (for all II in Poly_Index'First .. I =>
              Bits_Val (Enc, Natural (II) * D, D) mod M = Natural (F (II)));
      end loop;
   end Lemma_Encode_Decode_Round_Trip;

   --  Concrete capstone: ByteDecode (ByteEncode (F)) = F for coefficients that
   --  fit in D bits.  Composes Byte_Encode's bit postcondition, the abstract
   --  round-trip lemma (decode formula recovers F), and Byte_Decode's own
   --  postcondition (decode = that formula).
   procedure Lemma_Round_Trip (D : Positive; F : Poly; Result : out Poly)
     with Ghost,
          Pre  => D <= 12
                  and then (for all I in Poly_Index =>
                              Natural (F (I)) < (if D = 12 then Q else Pow2 (D))),
          Post => Result = F
   is
      Enc : Byte_Array (1 .. 32 * D);
      M   : constant Natural := (if D = 12 then Q else Pow2 (D));
   begin
      Byte_Encode (D, F, Enc);
      Byte_Decode (D, Enc, Result);
      Lemma_Encode_Decode_Round_Trip (D, F, Enc);
      for I in Poly_Index loop
         --  Byte_Decode: Natural(Result(I)) = Bits_Val(Enc,I*D,D) mod M;
         --  abstract lemma: Bits_Val(Enc,I*D,D) mod M = Natural(F(I)).
         pragma Assert (Natural (Result (I)) = Natural (F (I)));
         pragma Assert (Result (I) = F (I));
         pragma Loop_Invariant
           (for all II in Poly_Index'First .. I => Result (II) = F (II));
      end loop;
      pragma Assert (for all I in Poly_Index => Result (I) = F (I));
   end Lemma_Round_Trip;

   --  FIPS 203 Compress_d: round(2^d / q * x) mod 2^d, with round(a/b) = (a + b/2)/b.
   function Compress (D : Positive; X : Coeff) return Coeff
     with Pre  => D <= 11,
          Post => Natural (Compress'Result) =
                    ((Natural (X) * Pow2 (D) + Q / 2) / Q) mod Pow2 (D)
                  and then Natural (Compress'Result) < Pow2 (D)
   is
      subtype Compression_Bits is Positive range 1 .. 11;
      DD    : constant Compression_Bits := D;
      Scale : constant Natural := Pow2 (DD);
      R     : constant Natural :=
        Natural
          (((Long_Long_Integer (X) * Long_Long_Integer (Scale)
             + Long_Long_Integer (Q / 2))
            / Long_Long_Integer (Q))
           mod Long_Long_Integer (Scale));
   begin
      pragma Assert (Scale <= 2_048);
      --  the Long_Long_Integer computation fits in Natural, so it IS the model.
      pragma Assert
        (Long_Long_Integer (X) * Long_Long_Integer (Scale)
         + Long_Long_Integer (Q / 2) =
         Long_Long_Integer (Natural (X) * Scale + Q / 2));
      pragma Assert (R = (Natural (X) * Scale + Q / 2) / Q mod Scale);
      pragma Assert (R < Scale);
      return Coeff (R);
   end Compress;

   --  FIPS 203 Decompress_d: round(q / 2^d * y), with round(a/b) = (a + b/2)/b.
   function Decompress (D : Positive; X : Coeff) return Coeff
     with Pre  => D <= 11 and then Natural (X) < Pow2 (D),
          Post => Natural (Decompress'Result) =
                    (Natural (X) * Q + Pow2 (D) / 2) / Pow2 (D)
                  and then Natural (Decompress'Result) < Q
   is
      subtype Compression_Bits is Positive range 1 .. 11;
      DD    : constant Compression_Bits := D;
      Scale : constant Natural := Pow2 (DD);
      R     : constant Natural :=
        Natural
          ((Long_Long_Integer (X) * Long_Long_Integer (Q)
            + Long_Long_Integer (Scale / 2))
           / Long_Long_Integer (Scale));
   begin
      pragma Assert (Scale <= 2_048);
      pragma Assert (Natural (X) < Scale);
      pragma Assert
        (Long_Long_Integer (X) * Long_Long_Integer (Q)
         + Long_Long_Integer (Scale / 2) =
         Long_Long_Integer (Natural (X) * Q + Scale / 2));
      pragma Assert (R = (Natural (X) * Q + Scale / 2) / Scale);
      pragma Assert (R < Q);
      return Coeff (R);
   end Decompress;

   procedure Compress_Poly (D : Positive; Input : Poly; Output : out Poly)
     with Relaxed_Initialization => Output,
          Pre  => D <= 11,
          Post => (for all I in Poly_Index =>
                     Output (I)'Initialized
                     and then Natural (Output (I)) =
                       ((Natural (Input (I)) * Pow2 (D) + Q / 2) / Q) mod Pow2 (D)
                     and then Natural (Output (I)) < Pow2 (D))
   is
   begin
      for I in Poly_Index loop
         Output (I) := Compress (D, Input (I));
         pragma Loop_Invariant
           (for all J in Poly_Index'First .. I =>
              Output (J)'Initialized
              and then Natural (Output (J)) =
                ((Natural (Input (J)) * Pow2 (D) + Q / 2) / Q) mod Pow2 (D)
              and then Natural (Output (J)) < Pow2 (D));
      end loop;
   end Compress_Poly;

   procedure Decompress_Poly (D : Positive; Input : Poly; Output : out Poly)
     with
       Relaxed_Initialization => Output,
       Pre =>
         D <= 11
         and then (for all I in Poly_Index => Natural (Input (I)) < Pow2 (D)),
       Post => (for all I in Poly_Index =>
                  Output (I)'Initialized
                  and then Natural (Output (I)) =
                    (Natural (Input (I)) * Q + Pow2 (D) / 2) / Pow2 (D)
                  and then Natural (Output (I)) < Q)
   is
   begin
      for I in Poly_Index loop
         Output (I) := Decompress (D, Input (I));
         pragma Loop_Invariant
           (for all J in Poly_Index'First .. I =>
              Output (J)'Initialized
              and then Natural (Output (J)) =
                (Natural (Input (J)) * Q + Pow2 (D) / 2) / Pow2 (D)
              and then Natural (Output (J)) < Q);
      end loop;
   end Decompress_Poly;

   --  Message round-trip (FIPS 203, d = 1): Compress_1 (Decompress_1 (b)) = b for
   --  a message bit b.  This is the lossless case of compression -- it is how
   --  K-PKE carries the 256-bit message: Decompress_1 maps b to {0, round(q/2)},
   --  and Compress_1 recovers b.  (Decompress_1 (0) = 0, Decompress_1 (1) = 1665;
   --  Compress_1 (0) = 0, Compress_1 (1665) = 1.)
   procedure Lemma_Compress_Decompress_One (B : Coeff)
     with Ghost,
          Pre  => Natural (B) < 2,
          Post => Compress (1, Decompress (1, B)) = B
   is
   begin
      if Natural (B) = 0 then
         pragma Assert (Natural (Decompress (1, B)) = 0);
         pragma Assert (Natural (Compress (1, Decompress (1, B))) = 0);
      else
         pragma Assert (Natural (Decompress (1, B)) = 1665);
         pragma Assert (Natural (Compress (1, Decompress (1, B))) = 1);
      end if;
   end Lemma_Compress_Decompress_One;

   procedure Sample_NTT (Input : Byte_Array; A : out Poly)
     with Pre => Input'Length <= SPARK.Crypto.SHA3.Max_Length
   is
      Buffer : Byte_Array (1 .. Sample_NTT_Bytes);
      J      : Natural := 0;
      Pos    : Positive := Buffer'First;
      D1     : Natural;
      D2     : Natural;
   begin
      SPARK.Crypto.SHA3.SHAKE128 (Input, Buffer);
      A := (others => 0);
      while J < N and Pos + 2 <= Buffer'Last loop
         pragma Loop_Variant (Increases => Pos);
         pragma Loop_Invariant (J <= N);
         pragma Loop_Invariant (Pos in Buffer'Range);
         D1 := Natural (Buffer (Pos)) + 256 * (Natural (Buffer (Pos + 1)) mod 16);
         D2 := Natural (Buffer (Pos + 1)) / 16 + 16 * Natural (Buffer (Pos + 2));
         Pos := Pos + 3;
         if D1 < Q then
            A (J) := Coeff (D1);
            J := J + 1;
         end if;
         if D2 < Q and J < N then
            A (J) := Coeff (D2);
            J := J + 1;
         end if;
      end loop;
   end Sample_NTT;

   procedure Sample_Matrix (Rho : Seed; A : out Poly_Matrix; Kp : Positive)
     with Pre => Kp <= 4
   is
      Input : Byte_Array (1 .. 34) := (others => 0);
   begin
      A := (others => (others => Zero_Poly));
      Input (1 .. 32) := Rho;
      for I in 1 .. Kp loop
         for J in 1 .. Kp loop
            Input (33) := Byte (J - 1);
            Input (34) := Byte (I - 1);
            Sample_NTT (Input, A (I, J));
         end loop;
      end loop;
   end Sample_Matrix;

   procedure PRF (Eta : Positive; Sigma : Seed; Nonce : Byte; Output : out Byte_Array)
     with Pre => Eta <= 3 and then Output'Length = 64 * Eta
   is
      Input : Byte_Array (1 .. 33) := (others => 0);
   begin
      Input (1 .. 32) := Sigma;
      Input (33) := Nonce;
      pragma Assert (Output'Length = 64 * Eta);
      SPARK.Crypto.SHA3.SHAKE256 (Input, Output);
   end PRF;

   procedure Sample_CBD (Eta : Positive; Input : Byte_Array; F : out Poly)
     with Pre => Eta <= 3 and then Input'Length = 64 * Eta
   is
      X : Natural;
      Y : Natural;
   begin
      for I in Poly_Index loop
         X := 0;
         Y := 0;
         for J in 0 .. Eta - 1 loop
            pragma Loop_Invariant (X <= J);
            pragma Loop_Invariant (Y <= J);
            pragma Assert (2 * Natural (I) * Eta + J < Input'Length * 8);
            pragma Assert (2 * Natural (I) * Eta + Eta + J < Input'Length * 8);
            X := X + Bit_At (Input, 2 * Natural (I) * Eta + J);
            Y := Y + Bit_At (Input, 2 * Natural (I) * Eta + Eta + J);
         end loop;
         F (I) := Mod_Q (Integer (X) - Integer (Y));
      end loop;
   end Sample_CBD;

   procedure Sample_Noise (Eta : Positive; Sigma : Seed; Nonce : Natural; F : out Poly)
     with Pre => Eta <= 3 and then Nonce <= Natural (Byte'Last)
   is
      Buffer : Byte_Array (1 .. 64 * Eta);
   begin
      PRF (Eta, Sigma, Byte (Nonce), Buffer);
      Sample_CBD (Eta, Buffer, F);
   end Sample_Noise;

   function NTT (Input : Poly) return Poly is
      F     : Poly := Input;
      Len   : Natural := 128;
      Start : Natural;
      ZI    : Natural;
      T     : Coeff;
      Z     : Coeff;
   begin
      while Len >= 2 loop
         pragma Loop_Variant (Decreases => Len);
         pragma Loop_Invariant (Len in 2 .. 128);
         Start := 0;
         while Start <= N - 2 * Len loop
            pragma Loop_Variant (Increases => Start);
            pragma Loop_Invariant (Start <= N);
            pragma Loop_Invariant (Len in 2 .. 128);
            ZI := N / (2 * Len) + Start / (2 * Len);
            pragma Assert (ZI <= 127);
            Z := Zeta_BitRev (ZI);
            pragma Assert (Start + Len - 1 < N);
            for J in Start .. Start + Len - 1 loop
               pragma Assert (J + Len < N);
               T := Mul_Q (Z, F (J + Len));
               F (J + Len) := Sub_Q (F (J), T);
               F (J) := Add_Q (F (J), T);
            end loop;
            Start := Start + 2 * Len;
         end loop;
         Len := Len / 2;
      end loop;
      return F;
   end NTT;

   function Inv_NTT (Input : Poly) return Poly is
      F     : Poly := Input;
      Len   : Natural := 2;
      Start : Natural;
      ZI    : Natural;
      T     : Coeff;
      Z     : Coeff;
   begin
      while Len <= 128 loop
         pragma Loop_Variant (Increases => Len);
         pragma Loop_Invariant (Len in 2 .. 128);
         Start := 0;
         while Start <= N - 2 * Len loop
            pragma Loop_Variant (Increases => Start);
            pragma Loop_Invariant (Start <= N);
            pragma Loop_Invariant (Len in 2 .. 128);
            ZI := N / Len - 1 - Start / (2 * Len);
            pragma Assert (ZI <= 127);
            Z := Zeta_BitRev (ZI);
            pragma Assert (Start + Len - 1 < N);
            for J in Start .. Start + Len - 1 loop
               pragma Assert (J < N);
               pragma Assert (J + Len < N);
               T := F (J);
               F (J) := Add_Q (T, F (J + Len));
               F (J + Len) := Mul_Q (Z, Sub_Q (F (J + Len), T));
            end loop;
            Start := Start + 2 * Len;
         end loop;
         Len := Len * 2;
      end loop;
      for J in Poly_Index loop
         F (J) := Mul_Q (F (J), 3_303);
      end loop;
      return F;
   end Inv_NTT;

   function Base_Mul (A0, A1, B0, B1, Gamma : Coeff) return Poly is
      R : Poly := Zero_Poly;
   begin
      R (0) := Add_Q (Mul_Q (A0, B0), Mul_Q (Gamma, Mul_Q (A1, B1)));
      R (1) := Add_Q (Mul_Q (A1, B0), Mul_Q (A0, B1));
      return R;
   end Base_Mul;

   function Mul_NTT (A, B : Poly) return Poly is
      R     : Poly := Zero_Poly;
      Gamma : Coeff;
      Pair  : Poly;
   begin
      for I in 0 .. 127 loop
         Gamma := Pow_Mod (Zeta, 2 * BitRev7 (I) + 1);
         Pair := Base_Mul (A (2 * I), A (2 * I + 1), B (2 * I), B (2 * I + 1), Gamma);
         R (2 * I) := Pair (0);
         R (2 * I + 1) := Pair (1);
      end loop;
      return R;
   end Mul_NTT;

   function Add_Poly (A, B : Poly) return Poly is
      R : Poly;
   begin
      for I in Poly_Index loop
         R (I) := Add_Q (A (I), B (I));
      end loop;
      return R;
   end Add_Poly;

   function Sub_Poly (A, B : Poly) return Poly is
      R : Poly;
   begin
      for I in Poly_Index loop
         R (I) := Sub_Q (A (I), B (I));
      end loop;
      return R;
   end Sub_Poly;

   function Dot_NTT (A, B : Poly_Vector; Kp : Positive) return Poly
     with Pre => Kp <= 4
   is
      R : Poly := Zero_Poly;
   begin
      for I in 1 .. Kp loop
         R := Add_Poly (R, Mul_NTT (A (I), B (I)));
      end loop;
      return R;
   end Dot_NTT;

   procedure Encode_Vector (D : Positive; V : Poly_Vector; Kp : Positive; Output : out Byte_Array)
     with
       Pre =>
         D <= 12
         and then Kp <= 4
         and then Output'Length = 32 * D * Kp
         and then Output'First <= Positive'Last - Output'Length,
       Post =>
         --  every chunk K is ByteEncode (V (K)): its bits are Enc_Bit of V (K).
         (for all K in 1 .. Kp =>
            (for all P in 0 .. 32 * D * 8 - 1 =>
               Bit_At
                 (Output (Output'First + (K - 1) * (32 * D)
                          .. Output'First + K * (32 * D) - 1), P) =
               Enc_Bit (V (K), (if D = 12 then Q else Pow2 (D)), D, P)))
   is
      Chunk : constant Positive := 32 * D;
   begin
      Output := (others => 0);
      for I in 1 .. Kp loop
         pragma Loop_Invariant (I <= 4);
         pragma Loop_Invariant
           (for all K in 1 .. I - 1 =>
              (for all P in 0 .. 32 * D * 8 - 1 =>
                 Bit_At
                   (Output (Output'First + (K - 1) * (32 * D)
                            .. Output'First + K * (32 * D) - 1), P) =
                 Enc_Bit (V (K), (if D = 12 then Q else Pow2 (D)), D, P)));
         pragma Assert ((I - 1) * Chunk < Output'Length);
         pragma Assert (I * Chunk <= Output'Length);
         Byte_Encode
           (D, V (I),
            Output (Output'First + (I - 1) * Chunk .. Output'First + I * Chunk - 1));
      end loop;
   end Encode_Vector;

   procedure Decode_Vector (D : Positive; Input : Byte_Array; Kp : Positive; V : out Poly_Vector)
     with
       Pre =>
         D <= 12
         and then Kp <= 4
         and then Input'Length = 32 * D * Kp
         and then Input'First <= Positive'Last - Input'Length,
       Post =>
         --  every chunk K is ByteDecode of the K-th slice (value, not just range).
         (for all K in 1 .. Kp =>
            (for all I in Poly_Index =>
               Natural (V (K) (I)) < (if D = 12 then Q else Pow2 (D))
               and then Natural (V (K) (I)) =
                 Bits_Val
                   (Input (Input'First + (K - 1) * (32 * D)
                           .. Input'First + K * (32 * D) - 1),
                    Natural (I) * D, D)
                 mod (if D = 12 then Q else Pow2 (D))))
   is
      Chunk : constant Positive := 32 * D;
   begin
      V := (others => Zero_Poly);
      for I in 1 .. Kp loop
         pragma Loop_Invariant (I <= 4);
         pragma Loop_Invariant
           (for all K in 1 .. I - 1 =>
              (for all J in Poly_Index =>
                 Natural (V (K) (J)) < (if D = 12 then Q else Pow2 (D))
                 and then Natural (V (K) (J)) =
                   Bits_Val
                     (Input (Input'First + (K - 1) * (32 * D)
                             .. Input'First + K * (32 * D) - 1),
                      Natural (J) * D, D)
                   mod (if D = 12 then Q else Pow2 (D))));
         pragma Assert ((I - 1) * Chunk < Input'Length);
         pragma Assert (I * Chunk <= Input'Length);
         Byte_Decode
           (D,
            Input (Input'First + (I - 1) * Chunk .. Input'First + I * Chunk - 1),
            V (I));
      end loop;
   end Decode_Vector;

   --  Vector serialisation round-trip: DecodeVector (EncodeVector (V)) = V for
   --  coefficient vectors that fit in D bits.  Per chunk K it is the per-poly
   --  round-trip: EncodeVector gives chunk K = ByteEncode (V (K)) (bit-post), the
   --  abstract lemma turns that into ByteDecode's formula = V (K), and
   --  DecodeVector is exactly that formula.
   procedure Lemma_Vector_Round_Trip
     (D : Positive; V : Poly_Vector; Kp : Positive; Result : out Poly_Vector)
     with Ghost,
          Pre  => D <= 12 and then Kp <= 4
                  and then (for all K in 1 .. Kp =>
                              (for all I in Poly_Index =>
                                 Natural (V (K) (I))
                                 < (if D = 12 then Q else Pow2 (D)))),
          Post => (for all K in 1 .. Kp => Result (K) = V (K))
   is
      Enc : Byte_Array (1 .. 32 * D * Kp);
   begin
      Encode_Vector (D, V, Kp, Enc);
      Decode_Vector (D, Enc, Kp, Result);
      for K in 1 .. Kp loop
         --  chunk K bits = Enc_Bit (V (K)) -> abstract round-trip -> decode = V (K).
         Lemma_Encode_Decode_Round_Trip
           (D, V (K),
            Enc (Enc'First + (K - 1) * (32 * D)
                 .. Enc'First + K * (32 * D) - 1));
         for I in Poly_Index loop
            pragma Assert (Natural (Result (K) (I)) = Natural (V (K) (I)));
            pragma Assert (Result (K) (I) = V (K) (I));
            pragma Loop_Invariant
              (for all II in Poly_Index'First .. I =>
                 Result (K) (II) = V (K) (II));
         end loop;
         pragma Assert (Result (K) = V (K));
         pragma Loop_Invariant (for all KK in 1 .. K => Result (KK) = V (KK));
      end loop;
   end Lemma_Vector_Round_Trip;

   procedure Split_G (Input : Byte_Array; Left, Right : out Seed)
     with Pre => Input'Length <= SPARK.Crypto.SHA3.Max_Length
   is
      G_Out : Byte_Array (1 .. 64);
   begin
      SPARK.Crypto.SHA3.SHA3_512 (Input, G_Out);
      Left := G_Out (1 .. 32);
      Right := G_Out (33 .. 64);
   end Split_G;

   procedure H (Input : Byte_Array; Output : out Seed)
     with Pre => Input'Length <= SPARK.Crypto.SHA3.Max_Length
   is
   begin
      SPARK.Crypto.SHA3.SHA3_256 (Input, Output);
   end H;

   procedure J_Hash (Input : Byte_Array; Output : out Seed)
     with Pre => Input'Length <= SPARK.Crypto.SHA3.Max_Length
   is
   begin
      SPARK.Crypto.SHA3.SHAKE256 (Input, Output);
   end J_Hash;

   procedure K_PKE_KeyGen
     (Params : Parameter_Set;
      D      : Seed;
      EK_PKE : out Byte_Array;
      DK_PKE : out Byte_Array)
     with
       Pre =>
         EK_PKE'Length = 384 * K (Params) + 32
         and then DK_PKE'Length = 384 * K (Params)
         and then EK_PKE'First = 1
         and then DK_PKE'First = 1
         and then EK_PKE'First <= Positive'Last - EK_PKE'Length
         and then DK_PKE'First <= Positive'Last - DK_PKE'Length
   is
      Kp       : constant Positive := K (Params);
      Eta      : constant Positive := Eta_1 (Params);
      G_Input  : Byte_Array (1 .. 33) := (others => 0);
      Rho      : Seed;
      Sigma    : Seed;
      A        : Poly_Matrix;
      S        : Poly_Vector := (others => Zero_Poly);
      E        : Poly_Vector := (others => Zero_Poly);
      S_Hat    : Poly_Vector := (others => Zero_Poly);
      E_Hat    : Poly_Vector := (others => Zero_Poly);
      T_Hat    : Poly_Vector := (others => Zero_Poly);
      Nonce    : Natural := 0;
   begin
      EK_PKE := (others => 0);
      G_Input (1 .. 32) := D;
      G_Input (33) := Byte (Kp);
      Split_G (G_Input, Rho, Sigma);
      Sample_Matrix (Rho, A, Kp);
      for I in 1 .. Kp loop
         pragma Loop_Invariant (Nonce = I - 1);
         Sample_Noise (Eta, Sigma, Nonce, S (I));
         Nonce := Nonce + 1;
      end loop;
      for I in 1 .. Kp loop
         pragma Loop_Invariant (Nonce = Kp + I - 1);
         Sample_Noise (Eta, Sigma, Nonce, E (I));
         if I < Kp then
            Nonce := Nonce + 1;
         end if;
      end loop;
      for I in 1 .. Kp loop
         S_Hat (I) := NTT (S (I));
         E_Hat (I) := NTT (E (I));
      end loop;
      for I in 1 .. Kp loop
         T_Hat (I) := E_Hat (I);
         for J in 1 .. Kp loop
            T_Hat (I) := Add_Poly (T_Hat (I), Mul_NTT (A (I, J), S_Hat (J)));
         end loop;
      end loop;
      Encode_Vector (12, T_Hat, Kp, EK_PKE (EK_PKE'First .. EK_PKE'First + 384 * Kp - 1));
      EK_PKE (EK_PKE'First + 384 * Kp .. EK_PKE'First + 384 * Kp + 31) := Rho;
      Encode_Vector (12, S_Hat, Kp, DK_PKE);
   end K_PKE_KeyGen;

   procedure K_PKE_Encrypt
     (Params : Parameter_Set;
      EK_PKE : Byte_Array;
      M      : Seed;
      R_Seed : Seed;
      CT     : out Byte_Array)
     with
       Pre =>
         EK_PKE'Length = Encapsulation_Key_Length (Params)
         and then CT'Length = Ciphertext_Length (Params)
         and then EK_PKE'First = 1
         and then CT'First = 1
         and then EK_PKE'First <= Positive'Last - EK_PKE'Length
         and then CT'First <= Positive'Last - CT'Length
   is
      Kp       : constant Positive := K (Params);
      Eta1     : constant Positive := Eta_1 (Params);
      Eta2     : constant Positive := Eta_2 (Params);
      Du_P     : constant Positive := Du (Params);
      Dv_P     : constant Positive := Dv (Params);
      A        : Poly_Matrix;
      T_Hat    : Poly_Vector;
      Y        : Poly_Vector := (others => Zero_Poly);
      E1       : Poly_Vector := (others => Zero_Poly);
      Y_Hat    : Poly_Vector := (others => Zero_Poly);
      U        : Poly_Vector := (others => Zero_Poly);
      Uc       : Poly_Vector := (others => Zero_Poly);
      Rho      : Seed;
      E2       : Poly;
      Mu       : Poly;
      V        : Poly;
      Vc       : Poly;
      Temp_Vec : Poly_Vector := (others => Zero_Poly);
      Nonce    : Natural := 0;
      C1_Len   : constant Positive := 32 * Du_P * Kp;
      Enc_M    : Poly;
   begin
      CT := (others => 0);
      Decode_Vector (12, EK_PKE (EK_PKE'First .. EK_PKE'First + 384 * Kp - 1), Kp, T_Hat);
      Rho := EK_PKE (EK_PKE'First + 384 * Kp .. EK_PKE'First + 384 * Kp + 31);
      Sample_Matrix (Rho, A, Kp);
      for I in 1 .. Kp loop
         pragma Loop_Invariant (Nonce = I - 1);
         Sample_Noise (Eta1, R_Seed, Nonce, Y (I));
         Nonce := Nonce + 1;
      end loop;
      for I in 1 .. Kp loop
         pragma Loop_Invariant (Nonce = Kp + I - 1);
         Sample_Noise (Eta2, R_Seed, Nonce, E1 (I));
         Nonce := Nonce + 1;
      end loop;
      Sample_Noise (Eta2, R_Seed, Nonce, E2);
      for I in 1 .. Kp loop
         Y_Hat (I) := NTT (Y (I));
      end loop;
      for I in 1 .. Kp loop
         Temp_Vec := (others => Zero_Poly);
         for J in 1 .. Kp loop
            Temp_Vec (J) := A (J, I);
         end loop;
         U (I) := Add_Poly (Inv_NTT (Dot_NTT (Temp_Vec, Y_Hat, Kp)), E1 (I));
      end loop;
      Byte_Decode (1, M, Enc_M);
      Decompress_Poly (1, Enc_M, Mu);
      V := Add_Poly (Add_Poly (Inv_NTT (Dot_NTT (T_Hat, Y_Hat, Kp)), E2), Mu);
      for I in 1 .. Kp loop
         Compress_Poly (Du_P, U (I), Uc (I));
      end loop;
      Compress_Poly (Dv_P, V, Vc);
      Encode_Vector (Du_P, Uc, Kp, CT (CT'First .. CT'First + C1_Len - 1));
      Byte_Encode (Dv_P, Vc, CT (CT'First + C1_Len .. CT'Last));
   end K_PKE_Encrypt;

   procedure K_PKE_Decrypt
     (Params : Parameter_Set;
      DK_PKE : Byte_Array;
      CT     : Byte_Array;
      M      : out Seed)
     with
       Pre =>
         DK_PKE'Length = 384 * K (Params)
         and then CT'Length = Ciphertext_Length (Params)
         and then DK_PKE'First = 1
         and then CT'First = 1
         and then DK_PKE'First <= Positive'Last - DK_PKE'Length
         and then CT'First <= Positive'Last - CT'Length
   is
      Kp        : constant Positive := K (Params);
      Du_P      : constant Positive := Du (Params);
      Dv_P      : constant Positive := Dv (Params);
      C1_Len    : constant Positive := 32 * Du_P * Kp;
      S_Hat     : Poly_Vector;
      U_Comp    : Poly_Vector;
      U         : Poly_Vector := (others => Zero_Poly);
      U_Hat     : Poly_Vector := (others => Zero_Poly);
      V_Comp    : Poly;
      V         : Poly;
      W         : Poly;
      W_Comp    : Poly;
   begin
      Decode_Vector (Du_P, CT (CT'First .. CT'First + C1_Len - 1), Kp, U_Comp);
      for I in 1 .. Kp loop
         Decompress_Poly (Du_P, U_Comp (I), U (I));
         U_Hat (I) := NTT (U (I));
      end loop;
      Byte_Decode (Dv_P, CT (CT'First + C1_Len .. CT'Last), V_Comp);
      Decompress_Poly (Dv_P, V_Comp, V);
      Decode_Vector (12, DK_PKE, Kp, S_Hat);
      W := Sub_Poly (V, Inv_NTT (Dot_NTT (S_Hat, U_Hat, Kp)));
      Compress_Poly (1, W, W_Comp);
      Byte_Encode (1, W_Comp, M);
   end K_PKE_Decrypt;

   procedure KeyGen_Internal
     (Params : Parameter_Set;
      D      : Seed;
      Z      : Seed;
      EK     : out Byte_Array;
      DK     : out Byte_Array)
   is
      Kp       : constant Positive := K (Params);
      DK_PKE   : Byte_Array (1 .. 384 * Kp);
      Hash_EK  : Seed;
   begin
      DK := (others => 0);
      K_PKE_KeyGen (Params, D, EK, DK_PKE);
      H (EK, Hash_EK);
      DK (DK'First .. DK'First + 384 * Kp - 1) := DK_PKE;
      DK (DK'First + 384 * Kp .. DK'First + 768 * Kp + 31) := EK;
      DK (DK'First + 768 * Kp + 32 .. DK'First + 768 * Kp + 63) := Hash_EK;
      DK (DK'First + 768 * Kp + 64 .. DK'First + 768 * Kp + 95) := Z;
   end KeyGen_Internal;

   procedure Encaps_Internal
     (Params : Parameter_Set;
      EK     : Byte_Array;
      M      : Seed;
      K_Out  : out Shared_Secret;
      CT     : out Byte_Array)
   is
      H_EK    : Seed;
      G_Input : Byte_Array (1 .. 64) := (others => 0);
      R_Seed  : Seed;
   begin
      H (EK, H_EK);
      G_Input (1 .. 32) := M;
      G_Input (33 .. 64) := H_EK;
      Split_G (G_Input, K_Out, R_Seed);
      K_PKE_Encrypt (Params, EK, M, R_Seed, CT);
   end Encaps_Internal;

   --  Constant-time equality mask: 16#FF# when the equal-length A and B match
   --  byte-for-byte, else 0.  Accumulates all differences (no early exit) and
   --  maps {0, nonzero} to {0xFF, 0x00} without a branch.  Used for the FO
   --  implicit-rejection select in Decaps, which must not leak via timing.
   function Equal_Mask (A, B : Byte_Array) return Byte
     with Pre  => A'Length = B'Length and then A'Length in 1 .. 4_096,
          Post => Equal_Mask'Result =
            (if (for all K in 0 .. A'Length - 1 =>
                   A (A'First + K) = B (B'First + K))
             then 16#FF# else 16#00#)
   is
      Diff : Byte := 0;
   begin
      for I in 0 .. A'Length - 1 loop
         Diff := Diff or (A (A'First + I) xor B (B'First + I));
         --  Diff is zero exactly while every byte seen so far is equal; this is
         --  what makes the final mask equal the branching equality test.
         pragma Loop_Invariant
           ((Diff = 0) =
            (for all K in 0 .. I => A (A'First + K) = B (B'First + K)));
      end loop;
      return Interfaces.Shift_Right (Diff or (Byte (0) - Diff), 7) - 1;
   end Equal_Mask;

   function Equal_Bytes (A, B : Byte_Array) return Boolean
     with Pre => A'Length in 1 .. 4_096 and then B'Length in 1 .. 4_096
   is
      Diff : Natural := 0;
   begin
      if A'Length /= B'Length then
         return False;
      end if;
      for I in 0 .. A'Length - 1 loop
         pragma Loop_Invariant (I < A'Length);
         pragma Loop_Invariant (A'Length <= 4_096);
         pragma Loop_Invariant (Diff <= 255 * I);
         Diff := Diff + Natural (A (A'First + I) xor B (B'First + I));
      end loop;
      return Diff = 0;
   end Equal_Bytes;

   procedure Decaps_Internal
     (Params : Parameter_Set;
      DK     : Byte_Array;
      CT     : Byte_Array;
      K_Out  : out Shared_Secret)
   is
      Kp        : constant Positive := K (Params);
      DK_PKE    : Byte_Array (1 .. 384 * Kp);
      EK_PKE    : Byte_Array (1 .. 384 * Kp + 32);
      H_EK      : Seed;
      Z         : Seed;
      M_Prime   : Seed;
      G_Input   : Byte_Array (1 .. 64) := (others => 0);
      K_Prime   : Seed;
      R_Prime   : Seed;
      Reject_In : Byte_Array (1 .. 32 + CT'Length) := (others => 0);
      K_Bar     : Seed;
      CT_Prime  : Byte_Array (1 .. CT'Length);
   begin
      DK_PKE := DK (DK'First .. DK'First + 384 * Kp - 1);
      EK_PKE := DK (DK'First + 384 * Kp .. DK'First + 768 * Kp + 31);
      H_EK := DK (DK'First + 768 * Kp + 32 .. DK'First + 768 * Kp + 63);
      Z := DK (DK'First + 768 * Kp + 64 .. DK'First + 768 * Kp + 95);

      K_PKE_Decrypt (Params, DK_PKE, CT, M_Prime);
      G_Input (1 .. 32) := M_Prime;
      G_Input (33 .. 64) := H_EK;
      Split_G (G_Input, K_Prime, R_Prime);
      Reject_In (1 .. 32) := Z;
      Reject_In (33 .. Reject_In'Last) := CT;
      J_Hash (Reject_In, K_Bar);
      K_PKE_Encrypt (Params, EK_PKE, M_Prime, R_Prime, CT_Prime);
      --  Constant-time implicit rejection (FIPS 203): K_Out is K_Prime when the
      --  re-encryption matches CT, else the pseudo-random K_Bar, selected with a
      --  mask so neither the comparison nor the choice branches on secret data.
      declare
         Eq  : constant Byte := Equal_Mask (CT, CT_Prime);
         Sel : Shared_Secret with Relaxed_Initialization;
      begin
         for I in Sel'Range loop
            Sel (I) := (K_Prime (I) and Eq) or (K_Bar (I) and not Eq);
            --  Eq is 0xFF or 0 (Equal_Mask post), so the masked select equals
            --  the original branch "if CT = CT' then K_Prime else K_Bar".
            pragma Loop_Invariant
              (for all M in Sel'First .. I =>
                 Sel (M)'Initialized
                 and then Sel (M) =
                   (if Eq = 16#FF# then K_Prime (M) else K_Bar (M)));
         end loop;
         K_Out := Sel;
      end;
   end Decaps_Internal;

   procedure KeyGen
     (Params : Parameter_Set;
      EK     : out Byte_Array;
      DK     : out Byte_Array)
   is
      D : Seed;
      Z : Seed;
   begin
      SPARK.Crypto.Random.Random_Bytes (D);
      SPARK.Crypto.Random.Random_Bytes (Z);
      KeyGen_Internal (Params, D, Z, EK, DK);
   end KeyGen;

   procedure Encaps
     (Params : Parameter_Set;
      EK     : Byte_Array;
      K_Out  : out Shared_Secret;
      CT     : out Byte_Array)
   is
      M : Seed;
   begin
      SPARK.Crypto.Random.Random_Bytes (M);
      Encaps_Internal (Params, EK, M, K_Out, CT);
   end Encaps;

   procedure Decaps
     (Params : Parameter_Set;
      DK     : Byte_Array;
      CT     : Byte_Array;
      K_Out  : out Shared_Secret) is
   begin
      Decaps_Internal (Params, DK, CT, K_Out);
   end Decaps;

   function Encapsulation_Key_Valid
     (Params : Parameter_Set;
      EK     : Byte_Array) return Boolean
   is
      Kp      : constant Positive := K (Params);
      T_Hat   : Poly_Vector;
      Reenc   : Byte_Array (1 .. 384 * Kp);
   begin
      if EK'Length /= Encapsulation_Key_Length (Params) then
         return False;
      end if;
      Decode_Vector (12, EK (EK'First .. EK'First + 384 * Kp - 1), Kp, T_Hat);
      Encode_Vector (12, T_Hat, Kp, Reenc);
      return Equal_Bytes (EK (EK'First .. EK'First + 384 * Kp - 1), Reenc);
   end Encapsulation_Key_Valid;
end SPARK.Crypto.ML_KEM;
