--  ML-DSA shared mathematical primitives (parameter-independent, plus a few
--  value-parameterized helpers).  Everything here is proved for absence of
--  run-time errors.  The generic SPARK.Crypto.ML_DSA.Scheme builds the full algorithms on
--  top of these; the AUnit suites test them directly.

with Interfaces;
with SPARK.Crypto.SHA3;

package SPARK.Crypto.ML_DSA.Internal
  with SPARK_Mode => On
is
   use type Interfaces.Integer_64;

   subtype I64 is Interfaces.Integer_64;

   --  Powers of two as a lookup table (avoids proof-heavy variable "2 ** D").
   subtype Pow2_Exp is Natural range 0 .. 30;
   type Pow2_Table is array (Pow2_Exp) of Positive;
   Pow2 : constant Pow2_Table :=
     (0  => 1,           1  => 2,            2  => 4,            3  => 8,
      4  => 16,          5  => 32,           6  => 64,           7  => 128,
      8  => 256,         9  => 512,          10 => 1_024,        11 => 2_048,
      12 => 4_096,       13 => 8_192,        14 => 16_384,       15 => 32_768,
      16 => 65_536,      17 => 131_072,      18 => 262_144,      19 => 524_288,
      20 => 1_048_576,   21 => 2_097_152,    22 => 4_194_304,    23 => 8_388_608,
      24 => 16_777_216,  25 => 33_554_432,   26 => 67_108_864,   27 => 134_217_728,
      28 => 268_435_456, 29 => 536_870_912,  30 => 1_073_741_824);

   --  Modular reduction of an arbitrary 64-bit value into the canonical range.
   function Mod_Q (X : I64) return Coeff
     with Global => null,
          Post => I64 (Mod_Q'Result) = X mod Q;

   function Add_Q (A, B : Coeff) return Coeff
     with Global => null,
          Post => Add_Q'Result = (A + B) mod Q;

   function Sub_Q (A, B : Coeff) return Coeff
     with Global => null;

   function Mul_Q (A, B : Coeff) return Coeff
     with Global => null,
          Post => I64 (Mul_Q'Result) = (I64 (A) * I64 (B)) mod Q;

   --  Modular exponentiation (used to derive the twiddle factors).
   function Pow_Mod (Base : Coeff; Exp : Natural) return Coeff
     with Global => null;

   --  Bit reversal of the low 8 bits of X.
   function BitRev8 (X : Natural) return Natural
     with Global => null,
          Post => BitRev8'Result <= 255;

   --  Twiddle factor zeta^BitRev8(I) mod Q, the value used at NTT stage I.
   function Zeta_Power (I : Natural) return Coeff
     with Global => null;

   ------------------------------------------------------------------------
   --  Rounding and hint algorithms (FIPS 204 sec. 7.4)                   --
   ------------------------------------------------------------------------

   --  Power2Round: split r into r = r1 * 2^D + r0 with r0 centered mod 2^D.
   T1_Max : constant := (Q - 1) / 8192;        --  1023 (10-bit high part)
   subtype T1_Range is Natural range 0 .. T1_Max;
   subtype T0_Range is Integer range -4095 .. 4096;

   procedure Power2Round (R : Coeff; R1 : out T1_Range; R0 : out T0_Range)
     with Global => null,
          Post => I64 (R) = I64 (R1) * 8192 + I64 (R0);

   --  Gamma2 is always one of the two standardized values; constraining it
   --  lets the prover discharge the divisions by 2*Gamma2.
   function Valid_Gamma2 (G : Positive) return Boolean is
     (G = 95_232 or else G = 261_888);

   --  High-bit range m = (q-1)/(2*gamma2): 44 (ML-DSA-44) or 16 (65/87).
   function HB_Modulus (Gamma2 : Positive) return Positive is
     ((Q - 1) / (2 * Gamma2))
     with Pre => Valid_Gamma2 (Gamma2),
          Post => HB_Modulus'Result in 16 .. 44;

   procedure Decompose
     (Gamma2 : Positive; R : Coeff; R1 : out Natural; R0 : out Integer)
     with Global => null,
          Pre  => Valid_Gamma2 (Gamma2),
          Post => R0 in -Gamma2 .. Gamma2
                  and then R1 <= HB_Modulus (Gamma2) - 1;

   function HighBits (Gamma2 : Positive; R : Coeff) return Natural
     with Global => null,
          Pre  => Valid_Gamma2 (Gamma2),
          Post => HighBits'Result <= HB_Modulus (Gamma2) - 1;

   function LowBits (Gamma2 : Positive; R : Coeff) return Integer
     with Global => null,
          Pre  => Valid_Gamma2 (Gamma2),
          Post => LowBits'Result in -Gamma2 .. Gamma2;

   function MakeHint (Gamma2 : Positive; Z, R : Coeff) return Boolean
     with Global => null,
          Pre => Valid_Gamma2 (Gamma2);

   function UseHint (Gamma2 : Positive; H : Boolean; R : Coeff) return Natural
     with Global => null,
          Pre  => Valid_Gamma2 (Gamma2),
          Post => UseHint'Result <= HB_Modulus (Gamma2) - 1;

   ------------------------------------------------------------------------
   --  Number-theoretic transform over R_q = Z_q[x]/(x^256 + 1)           --
   --  (FIPS 204 sec. 7.5).  The transform fully splits the ring, so the  --
   --  pointwise product is a plain coefficientwise multiply.             --
   ------------------------------------------------------------------------

   function NTT (Input : Poly) return Poly
     with Global => null;

   function Inv_NTT (Input : Poly) return Poly
     with Global => null;

   --  Coefficientwise product in the NTT domain.
   function Mul_NTT (A, B : Poly) return Poly
     with Global => null,
          Post => (for all I in Poly_Index =>
                     Mul_NTT'Result (I) = Mul_Q (A (I), B (I)));

   function Add_Poly (A, B : Poly) return Poly
     with Global => null,
          Post => (for all I in Poly_Index =>
                     Add_Poly'Result (I) = Add_Q (A (I), B (I)));

   function Sub_Poly (A, B : Poly) return Poly
     with Global => null,
          Post => (for all I in Poly_Index =>
                     Sub_Poly'Result (I) = Sub_Q (A (I), B (I)));

   ------------------------------------------------------------------------
   --  Bit packing (FIPS 204 sec. 7.6 / Appendix B)                       --
   --                                                                     --
   --  All coefficient encodings reduce to writing 256 unsigned values of --
   --  a fixed bit-width little-endian into a byte stream.  Widths used by --
   --  ML-DSA: 3, 4, 6, 10, 13, 18, 20.                                   --
   ------------------------------------------------------------------------

   subtype Width_Range is Positive range 1 .. 20;

   --  A signed coefficient polynomial, used at the (de)serialization edge for
   --  values that are naturally centered around zero (s1, s2, t0, z).
   type Int_Poly is array (Poly_Index) of Integer;

   --  Extract bit Bit_Pos (little-endian within each byte) of Data.
   function Bit_At (Data : Byte_Array; Bit_Pos : Natural) return Natural
     with Global => null,
          Pre =>
            Data'Length > 0
            and then Data'Length <= Natural'Last / 8
            and then Bit_Pos < Data'Length * 8
            and then Data'First <= Positive'Last - Data'Length + 1,
          Post => Bit_At'Result <= 1;

   --  SimpleBitPack / SimpleBitUnpack: unsigned coefficients in [0, 2^W - 1].
   procedure SimpleBitPack
     (Width : Width_Range; W : Poly; Output : out Byte_Array)
     with Global => null,
          Pre =>
            Output'First = 1
            and then Output'Length = 32 * Width
            and then (for all I in Poly_Index => W (I) < Pow2 (Width));

   procedure SimpleBitUnpack
     (Width : Width_Range; Input : Byte_Array; W : out Poly)
     with Global => null,
          Pre =>
            Input'Length = 32 * Width
            and then Input'First <= Positive'Last - Input'Length + 1,
          Post => (for all I in Poly_Index => W (I) < Pow2 (Width));

   --  BitPack / BitUnpack: signed coefficients encoded as (B_Off - w(i)), i.e.
   --  FIPS BitPack(w, a, b) with B_Off = b and Width = bitlen(a + b).
   procedure BitPack
     (Width : Width_Range; B_Off : Natural; W : Int_Poly; Output : out Byte_Array)
     with Global => null,
          Pre =>
            Output'First = 1
            and then Output'Length = 32 * Width
            and then B_Off < Pow2 (Width)
            and then (for all I in Poly_Index =>
                        W (I) in B_Off - (Pow2 (Width) - 1) .. B_Off);

   procedure BitUnpack
     (Width : Width_Range; B_Off : Natural; Input : Byte_Array; W : out Int_Poly)
     with Global => null,
          Pre =>
            Input'Length = 32 * Width
            and then Input'First <= Positive'Last - Input'Length + 1
            and then B_Off < Pow2 (Width),
          Post =>
            (for all I in Poly_Index =>
               W (I) in B_Off - (Pow2 (Width) - 1) .. B_Off);

   ------------------------------------------------------------------------
   --  Rejection samplers (FIPS 204 sec. 7.2 / 7.3)                       --
   --                                                                     --
   --  Each squeezes a single generously-sized fixed buffer from SHAKE    --
   --  (the XOF is a stream, so one big squeeze == concatenated squeezes) --
   --  and reads it with a guarded loop, so every access is in bounds.    --
   ------------------------------------------------------------------------

   --  RejNTTPoly / ExpandA inner: uniform coefficients in [0, q) from
   --  SHAKE128(Seed).  (Result coefficients are canonical, hence < q.)
   function RejNTTPoly (Seed : Byte_Array) return Poly
     with Global => null,
          Pre => Seed'Length <= SPARK.Crypto.SHA3.Max_Length;

   --  RejBoundedPoly / ExpandS inner: coefficients in [-eta, eta] from
   --  SHAKE256(Seed).
   function RejBoundedPoly (Eta : Positive; Seed : Byte_Array) return Int_Poly
     with Global => null,
          Pre  => (Eta = 2 or else Eta = 4)
                  and then Seed'Length <= SPARK.Crypto.SHA3.Max_Length,
          Post => (for all I in Poly_Index =>
                     RejBoundedPoly'Result (I) in -Eta .. Eta);

   --  SampleInBall: a polynomial with exactly Tau coefficients in {-1, +1}
   --  (canonical: +1 -> 1, -1 -> q-1) from SHAKE256(Seed).
   function SampleInBall (Tau : Positive; Seed : Byte_Array) return Poly
     with Global => null,
          Pre => Tau in 39 .. 60
                 and then Seed'Length <= SPARK.Crypto.SHA3.Max_Length;

   --  ExpandMask inner: one masking polynomial with coefficients in
   --  (-gamma1, gamma1], from SHAKE256(Seed) + BitUnpack.
   function ExpandMask_Poly
     (Gamma1 : Positive; C_Width : Width_Range; Seed : Byte_Array)
      return Int_Poly
     with Global => null,
          Pre  => ((Gamma1 = 131_072 and then C_Width = 18)
                   or else (Gamma1 = 524_288 and then C_Width = 20))
                  and then Seed'Length <= SPARK.Crypto.SHA3.Max_Length,
          Post => (for all I in Poly_Index =>
                     ExpandMask_Poly'Result (I) in -Gamma1 + 1 .. Gamma1);

end SPARK.Crypto.ML_DSA.Internal;
