with SPARK.Crypto.SHA3;

package body SPARK.Crypto.ML_DSA.Internal
  with SPARK_Mode => On
is
   use type Interfaces.Unsigned_8;

   function Mod_Q (X : I64) return Coeff is
   begin
      --  Ada's "mod" yields a result with the sign of the (positive) divisor,
      --  so the result is already in 0 .. Q - 1.
      return Coeff (X mod Q);
   end Mod_Q;

   function Add_Q (A, B : Coeff) return Coeff is
   begin
      return Coeff ((A + B) mod Q);
   end Add_Q;

   function Sub_Q (A, B : Coeff) return Coeff is
   begin
      return Mod_Q (I64 (A) - I64 (B));
   end Sub_Q;

   function Mul_Q (A, B : Coeff) return Coeff is
   begin
      return Mod_Q (I64 (A) * I64 (B));
   end Mul_Q;

   function Pow_Mod (Base : Coeff; Exp : Natural) return Coeff is
      Result : I64 := 1;
      B      : I64 := I64 (Base);
      E      : Natural := Exp;
   begin
      while E > 0 loop
         pragma Loop_Variant (Decreases => E);
         pragma Loop_Invariant (Result in 0 .. Q - 1);
         pragma Loop_Invariant (B in 0 .. Q - 1);
         if E mod 2 = 1 then
            Result := (Result * B) mod Q;
         end if;
         B := (B * B) mod Q;
         E := E / 2;
      end loop;
      return Coeff (Result);
   end Pow_Mod;

   function BitRev8 (X : Natural) return Natural is
      R : Natural := 0;
      Y : Natural := X;
   begin
      for I in 0 .. 7 loop
         pragma Loop_Invariant (R < Pow2 (I));
         R := 2 * R + (Y mod 2);
         Y := Y / 2;
      end loop;
      return R;
   end BitRev8;

   function Zeta_Power (I : Natural) return Coeff is
   begin
      return Pow_Mod (Zeta, BitRev8 (I));
   end Zeta_Power;

   ------------------------------------------------------------------------
   --  Rounding and hint algorithms                                       --
   ------------------------------------------------------------------------

   procedure Power2Round (R : Coeff; R1 : out T1_Range; R0 : out T0_Range) is
      Rem_V : constant Natural := R mod 8192;   --  0 .. 8191
      Quot  : constant Natural := R / 8192;     --  0 .. 1023
   begin
      if Rem_V <= 4096 then
         R1 := Quot;
         R0 := Rem_V;
      else
         --  Quot < 1023 here: only R = Q-1 gives quotient 1023, and that has
         --  remainder 0 (<= 4096), so it never reaches this branch.
         R1 := Quot + 1;
         R0 := Integer (Rem_V) - 8192;
      end if;
   end Power2Round;

   procedure Decompose
     (Gamma2 : Positive; R : Coeff; R1 : out Natural; R0 : out Integer)
   is
      G2x2  : constant Positive := 2 * Gamma2;     --  190464 or 523776
      M     : constant Positive := (Q - 1) / G2x2; --  44 or 16
      Rem_V : constant Natural  := R mod G2x2;
      Quot  : constant Natural  := R / G2x2;        --  0 .. M
      R1c   : Natural;
      R0c   : Integer;
   begin
      --  R = Quot*G2x2 + Rem_V, 0 <= Rem_V < G2x2, 0 <= Quot <= M.
      if Rem_V <= Gamma2 then
         R1c := Quot;
         R0c := Rem_V;                  --  0 .. Gamma2
      else
         --  Rem_V > Gamma2 >= 1, so R is not a multiple of G2x2, hence Quot < M.
         pragma Assert (Quot <= M - 1);
         R1c := Quot + 1;               --  <= M
         R0c := Integer (Rem_V) - G2x2; --  -Gamma2+1 .. -1
      end if;
      pragma Assert (R1c <= M);

      if R1c = M then
         --  r - r0 = q - 1: high part wraps to 0, low part borrows.
         R1 := 0;
         R0 := R0c - 1;                 --  -Gamma2 .. Gamma2-1
      else
         R1 := R1c;                     --  <= M - 1
         R0 := R0c;
      end if;
   end Decompose;

   function HighBits (Gamma2 : Positive; R : Coeff) return Natural is
      R1 : Natural;
      R0 : Integer;
   begin
      Decompose (Gamma2, R, R1, R0);
      return R1;
   end HighBits;

   function LowBits (Gamma2 : Positive; R : Coeff) return Integer is
      R1 : Natural;
      R0 : Integer;
   begin
      Decompose (Gamma2, R, R1, R0);
      return R0;
   end LowBits;

   function MakeHint (Gamma2 : Positive; Z, R : Coeff) return Boolean is
   begin
      return HighBits (Gamma2, R) /= HighBits (Gamma2, Add_Q (R, Z));
   end MakeHint;

   function UseHint (Gamma2 : Positive; H : Boolean; R : Coeff) return Natural is
      M  : constant Positive := HB_Modulus (Gamma2);
      R1 : Natural;
      R0 : Integer;
   begin
      Decompose (Gamma2, R, R1, R0);
      if H then
         if R0 > 0 then
            return (R1 + 1) mod M;
         else
            return (R1 + (M - 1)) mod M;
         end if;
      else
         return R1;
      end if;
   end UseHint;

   ------------------------------------------------------------------------
   --  NTT and friends                                                    --
   ------------------------------------------------------------------------

   Inv_256 : constant := 8_347_681;   --  256^-1 mod Q (inverse-NTT scaling)

   function NTT (Input : Poly) return Poly is
      F     : Poly := Input;
      Len   : Natural := 128;
      Start : Natural;
      ZI    : Natural;
      T     : Coeff;
      Z     : Coeff;
   begin
      while Len >= 1 loop
         pragma Loop_Variant (Decreases => Len);
         pragma Loop_Invariant (Len in 1 .. 128);
         Start := 0;
         while Start <= N - 2 * Len loop
            pragma Loop_Variant (Increases => Start);
            pragma Loop_Invariant (Start <= N);
            pragma Loop_Invariant (Len in 1 .. 128);
            ZI := N / (2 * Len) + Start / (2 * Len);
            pragma Assert (ZI <= 255);
            Z := Zeta_Power (ZI);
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
      Len   : Natural := 1;
      Start : Natural;
      ZI    : Natural;
      T     : Coeff;
      Z     : Coeff;
   begin
      while Len <= 128 loop
         pragma Loop_Variant (Increases => Len);
         pragma Loop_Invariant (Len in 1 .. 128);
         Start := 0;
         while Start <= N - 2 * Len loop
            pragma Loop_Variant (Increases => Start);
            pragma Loop_Invariant (Start <= N);
            pragma Loop_Invariant (Len in 1 .. 128);
            ZI := N / Len - 1 - Start / (2 * Len);
            pragma Assert (ZI <= 255);
            Z := Zeta_Power (ZI);
            pragma Assert (Start + Len - 1 < N);
            for J in Start .. Start + Len - 1 loop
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
         F (J) := Mul_Q (F (J), Inv_256);
      end loop;
      return F;
   end Inv_NTT;

   function Mul_NTT (A, B : Poly) return Poly is
      R : Poly := Zero_Poly;
   begin
      for I in Poly_Index loop
         R (I) := Mul_Q (A (I), B (I));
         pragma Loop_Invariant
           (for all K in 0 .. I => R (K) = Mul_Q (A (K), B (K)));
      end loop;
      return R;
   end Mul_NTT;

   function Add_Poly (A, B : Poly) return Poly is
      R : Poly := Zero_Poly;
   begin
      for I in Poly_Index loop
         R (I) := Add_Q (A (I), B (I));
         pragma Loop_Invariant
           (for all K in 0 .. I => R (K) = Add_Q (A (K), B (K)));
      end loop;
      return R;
   end Add_Poly;

   function Sub_Poly (A, B : Poly) return Poly is
      R : Poly := Zero_Poly;
   begin
      for I in Poly_Index loop
         R (I) := Sub_Q (A (I), B (I));
         pragma Loop_Invariant
           (for all K in 0 .. I => R (K) = Sub_Q (A (K), B (K)));
      end loop;
      return R;
   end Sub_Poly;

   ------------------------------------------------------------------------
   --  Bit packing                                                        --
   ------------------------------------------------------------------------

   function Bit_At (Data : Byte_Array; Bit_Pos : Natural) return Natural is
      Byte_Pos : constant Natural := Bit_Pos / 8;
      Shift    : constant Natural := Bit_Pos mod 8;
      Value    : constant Natural := Natural (Data (Data'First + Byte_Pos));
   begin
      return (Value / Pow2 (Shift)) mod 2;
   end Bit_At;

   --  Unsigned values, each already known to be < 2^Width.
   type Value_Array is array (Poly_Index) of Natural;

   procedure Pack_Vals
     (Width : Width_Range; Vals : Value_Array; Output : out Byte_Array)
     with Global => null,
          Pre =>
            Output'First = 1
            and then Output'Length = 32 * Width
            and then (for all I in Poly_Index => Vals (I) < Pow2 (Width))
   is
      Bit_Pos      : Natural;
      Coeff_Index  : Natural;
      Bit_In_Coeff : Natural;
      V            : Natural;
      Acc          : Byte;
   begin
      for B in Output'Range loop
         Acc := 0;
         for J in 0 .. 7 loop
            Bit_Pos := (B - 1) * 8 + J;
            Coeff_Index := Bit_Pos / Width;
            Bit_In_Coeff := Bit_Pos mod Width;
            pragma Assert (Bit_In_Coeff <= 19);
            if Coeff_Index < N then
               V := Vals (Coeff_Index);
               if (V / Pow2 (Bit_In_Coeff)) mod 2 = 1 then
                  Acc := Acc or Byte (Pow2 (J));
               end if;
            end if;
         end loop;
         Output (B) := Acc;
      end loop;
   end Pack_Vals;

   procedure SimpleBitPack
     (Width : Width_Range; W : Poly; Output : out Byte_Array)
   is
      Vals : Value_Array := (others => 0);
   begin
      for I in Poly_Index loop
         Vals (I) := W (I);
         pragma Loop_Invariant (for all K in 0 .. I => Vals (K) < Pow2 (Width));
      end loop;
      Pack_Vals (Width, Vals, Output);
   end SimpleBitPack;

   procedure BitPack
     (Width : Width_Range; B_Off : Natural; W : Int_Poly; Output : out Byte_Array)
   is
      Vals : Value_Array := (others => 0);
   begin
      for I in Poly_Index loop
         Vals (I) := B_Off - W (I);
         pragma Loop_Invariant (for all K in 0 .. I => Vals (K) < Pow2 (Width));
      end loop;
      Pack_Vals (Width, Vals, Output);
   end BitPack;

   procedure SimpleBitUnpack
     (Width : Width_Range; Input : Byte_Array; W : out Poly)
   is
      V : Natural;
   begin
      W := Zero_Poly;
      for I in Poly_Index loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 => W (K) < Pow2 (Width));
         V := 0;
         for J in 0 .. Width - 1 loop
            pragma Loop_Invariant (V < Pow2 (J));
            pragma Assert (I * Width + J < Input'Length * 8);
            V := V + Bit_At (Input, I * Width + J) * Pow2 (J);
         end loop;
         pragma Assert (V < Pow2 (Width));
         pragma Assert (Pow2 (Width) <= Pow2 (20));
         W (I) := Coeff (V);
      end loop;
   end SimpleBitUnpack;

   procedure BitUnpack
     (Width : Width_Range; B_Off : Natural; Input : Byte_Array; W : out Int_Poly)
   is
      V : Natural;
   begin
      W := (others => 0);
      for I in Poly_Index loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 =>
              W (K) in B_Off - (Pow2 (Width) - 1) .. B_Off);
         V := 0;
         for J in 0 .. Width - 1 loop
            pragma Loop_Invariant (V < Pow2 (J));
            pragma Assert (I * Width + J < Input'Length * 8);
            V := V + Bit_At (Input, I * Width + J) * Pow2 (J);
         end loop;
         pragma Assert (V < Pow2 (Width));
         W (I) := B_Off - V;
      end loop;
   end BitUnpack;

   ------------------------------------------------------------------------
   --  Rejection samplers                                                 --
   ------------------------------------------------------------------------

   --  Buffer sizes: chosen so the rejection process effectively never runs
   --  short (the residual probability is astronomically small).  Exhaustion
   --  would only leave trailing coefficients at 0 -- harmless for AoRTE.
   Rej_NTT_Bytes     : constant := 2_016;   --  12 * SHAKE128 rate (168)
   Rej_Bounded_Bytes : constant := 544;     --  4 * SHAKE256 rate (136)
   In_Ball_Bytes     : constant := 272;     --  2 * SHAKE256 rate (136)

   function RejNTTPoly (Seed : Byte_Array) return Poly is
      Buffer : Byte_Array (1 .. Rej_NTT_Bytes);
      A      : Poly := Zero_Poly;
      J      : Natural := 0;
      Pos    : Positive := 1;
      D      : Natural;
   begin
      SPARK.Crypto.SHA3.SHAKE128 (Seed, Buffer);
      while J < N and then Pos + 2 <= Buffer'Last loop
         pragma Loop_Variant (Increases => Pos);
         pragma Loop_Invariant (J <= N);
         pragma Loop_Invariant (Pos in Buffer'Range);
         D := Natural (Buffer (Pos))
              + 256 * Natural (Buffer (Pos + 1))
              + 65_536 * (Natural (Buffer (Pos + 2)) mod 128);
         Pos := Pos + 3;
         if D < Q then
            A (J) := Coeff (D);
            J := J + 1;
         end if;
      end loop;
      return A;
   end RejNTTPoly;

   function Coeff_From_Half_Byte (Eta : Positive; Z : Natural) return Integer
     with Pre  => (Eta = 2 and then Z < 15) or else (Eta = 4 and then Z < 9),
          Post => Coeff_From_Half_Byte'Result in -Eta .. Eta
   is
   begin
      if Eta = 2 then
         return 2 - Integer (Z mod 5);
      else
         return 4 - Integer (Z);
      end if;
   end Coeff_From_Half_Byte;

   function Accept_Half_Byte (Eta : Positive; Z : Natural) return Boolean is
     (if Eta = 2 then Z < 15 else Z < 9)
     with Pre => (Eta = 2 or else Eta = 4) and then Z <= 15;

   function RejBoundedPoly (Eta : Positive; Seed : Byte_Array) return Int_Poly is
      Buffer : Byte_Array (1 .. Rej_Bounded_Bytes);
      A      : Int_Poly := (others => 0);
      J      : Natural := 0;
      Pos    : Positive := 1;
      B      : Natural;
      Z0, Z1 : Natural;
   begin
      SPARK.Crypto.SHA3.SHAKE256 (Seed, Buffer);
      while J < N and then Pos <= Buffer'Last loop
         pragma Loop_Variant (Increases => Pos);
         pragma Loop_Invariant (J <= N);
         pragma Loop_Invariant (Pos in Buffer'Range);
         pragma Loop_Invariant (for all K in Poly_Index => A (K) in -Eta .. Eta);
         B  := Natural (Buffer (Pos));
         Z0 := B mod 16;
         Z1 := B / 16;
         Pos := Pos + 1;
         if Accept_Half_Byte (Eta, Z0) and then J < N then
            A (J) := Coeff_From_Half_Byte (Eta, Z0);
            J := J + 1;
         end if;
         if Accept_Half_Byte (Eta, Z1) and then J < N then
            A (J) := Coeff_From_Half_Byte (Eta, Z1);
            J := J + 1;
         end if;
      end loop;
      return A;
   end RejBoundedPoly;

   function SampleInBall (Tau : Positive; Seed : Byte_Array) return Poly is
      Buffer   : Byte_Array (1 .. In_Ball_Bytes);
      C        : Poly := Zero_Poly;
      Pos      : Positive := 9;     --  first 8 bytes hold the sign bits
      Sign_Idx : Natural := 0;
      J_Byte   : Natural;
      Found    : Boolean;
   begin
      SPARK.Crypto.SHA3.SHAKE256 (Seed, Buffer);
      for I in 256 - Tau .. 255 loop
         pragma Loop_Invariant (Pos in 9 .. Buffer'Last + 1);
         pragma Loop_Invariant (Sign_Idx = I - (256 - Tau));
         pragma Loop_Invariant (Sign_Idx <= 59);

         --  Reject-sample a byte j in 0 .. I.
         Found  := False;
         J_Byte := 0;
         while not Found and then Pos <= Buffer'Last loop
            pragma Loop_Variant (Increases => Pos);
            pragma Loop_Invariant (Pos in 9 .. Buffer'Last);
            pragma Loop_Invariant (if Found then J_Byte <= I);
            J_Byte := Natural (Buffer (Pos));
            Pos := Pos + 1;
            if J_Byte <= I then
               Found := True;
            end if;
         end loop;

         if Found then
            C (I) := C (J_Byte);                  --  J_Byte <= I <= 255
            if Bit_At (Buffer (1 .. 8), Sign_Idx) = 1 then
               C (J_Byte) := Q - 1;               --  -1
            else
               C (J_Byte) := 1;                   --  +1
            end if;
         end if;
         Sign_Idx := Sign_Idx + 1;
      end loop;
      return C;
   end SampleInBall;

   function ExpandMask_Poly
     (Gamma1 : Positive; C_Width : Width_Range; Seed : Byte_Array)
      return Int_Poly
   is
      Buffer : Byte_Array (1 .. 32 * C_Width);
      R      : Int_Poly;
   begin
      SPARK.Crypto.SHA3.SHAKE256 (Seed, Buffer);
      BitUnpack (C_Width, Gamma1, Buffer, R);
      return R;
   end ExpandMask_Poly;

end SPARK.Crypto.ML_DSA.Internal;
