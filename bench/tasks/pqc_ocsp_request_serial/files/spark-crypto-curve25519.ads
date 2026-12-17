--  Curve25519 prime-field arithmetic over GF(2**255 - 19), shared by
--  SPARK.Crypto.X25519 (RFC 7748) and SPARK.Crypto.Ed25519 (RFC 8032).
--
--  Representation follows TweetNaCl: a field element is 16 signed 64-bit limbs,
--  each a little-endian radix-2**16 digit ("gf").  Limb products (~2**38) and
--  their schoolbook sums stay far inside Integer_64, so every operation is
--  proved free of run-time errors with 64-bit bounds only — no 128-bit
--  arithmetic.  Correctness (the residue mod p) is validated byte-exact against
--  the RFC test vectors; the contracts here carry only the limb bounds the
--  proof of AoRTE needs.

with Interfaces;
with Ada.Numerics.Big_Numbers.Big_Integers;

package SPARK.Crypto.Curve25519
  with SPARK_Mode => On
is
   use type Interfaces.Integer_64;

   subtype I64        is Interfaces.Integer_64;
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   --  A field element: 16 little-endian radix-2**16 limbs.
   type GF is array (0 .. 15) of I64;

   --  Limb-magnitude bounds that flow through the operation contracts:
   --    * a carried / freshly-unpacked element has limbs in [-Brd, Brd]
   --      (in fact in [0, 2**16) except possibly limb 0, which stays < Brd);
   --    * Add/Sub may double that to 2*Brd;
   --    * Mul/Square accept anything up to Bin and re-reduce back to Brd.
   Brd : constant I64 := 2 ** 17;     --  reduced output bound
   Bin : constant I64 := 2 ** 20;     --  multiply/square input tolerance

   --  All limbs of X lie in [-B, B].
   function In_Bound (X : GF; B : I64) return Boolean is
     (for all K in GF'Range => X (K) >= -B and then X (K) <= B)
     with Ghost, Pre => B >= 0 and then B <= 2 ** 62;

   ---------------------------------------------------------------------------
   --  Ghost functional-correctness model.
   --
   --  A field element is the 16 signed radix-2**16 limbs G(0..15); its integer
   --  Value is  sum_{i} G(i) * 2**(16*i),  and the field element it represents
   --  is  To_Fp(G) = Value(G) mod p,  p = 2**255 - 19.  These are Ghost (no
   --  runtime cost): they let the operation contracts state exactly which
   --  element of GF(p) each result denotes, which the proofs then discharge.
   --  This mirrors the proven Bval/Pw/To_Bi value model in spark-crypto-ed25519.
   ---------------------------------------------------------------------------

   package Big renames Ada.Numerics.Big_Numbers.Big_Integers;
   use type Big.Big_Integer;

   package I64_Conv is new Big.Signed_Conversions (I64);

   --  2**(16*K) = 65536**K.
   function Pw16 (K : Natural) return Big.Big_Integer is
     (if K = 0 then Big.To_Big_Integer (1) else 65536 * Pw16 (K - 1))
     with Ghost, Subprogram_Variant => (Decreases => K), Post => Pw16'Result > 0;

   function To_Bi (X : I64) return Big.Big_Integer is (I64_Conv.To_Big_Integer (X))
     with Ghost;

   --  Integer value of the low M limbs (signed radix-2**16, little-endian).
   function Value (G : GF; M : Natural) return Big.Big_Integer is
     (if M = 0 then Big.To_Big_Integer (0)
      else Value (G, M - 1) + To_Bi (G (M - 1)) * Pw16 (M - 1))
     with Ghost, Pre => M <= 16, Subprogram_Variant => (Decreases => M);

   function Val (G : GF) return Big.Big_Integer is (Value (G, 16)) with Ghost;

   --  p = 2**255 - 19  =  2**15 * 2**(16*15) - 19.
   function P return Big.Big_Integer is (32768 * Pw16 (15) - 19) with Ghost;

   --  The element of GF(p) that G represents (canonical residue in [0, p)).
   function To_Fp (G : GF) return Big.Big_Integer is (Val (G) mod P) with Ghost;

   --  2**N.
   function Pw2 (N : Natural) return Big.Big_Integer is
     (if N = 0 then Big.To_Big_Integer (1) else 2 * Pw2 (N - 1))
     with Ghost, Subprogram_Variant => (Decreases => N), Post => Pw2'Result > 0;

   --  Little-endian integer value of the low M bytes of a byte array:
   --  sum_{i<M} O(O'First+i) * 2**(8*i).  Used to specify Pack/Unpack against the
   --  canonical 32-byte little-endian encoding (RFC 7748 §5).
   function Bytes_Val (O : Byte_Array; M : Natural) return Big.Big_Integer is
     (if M = 0 then Big.To_Big_Integer (0)
      else Bytes_Val (O, M - 1)
           + To_Bi (I64 (O (O'First + (M - 1)))) * Pw2 (8 * (M - 1)))
     with Ghost, Pre => M <= O'Length and then M <= 2 ** 20,
          Subprogram_Variant => (Decreases => M);

   --  Modular exponentiation  X**E mod p  (E >= 0): the GF(p) model of a fixed
   --  Square/Mul addition chain.  Ghost / spec-only; never executed (in Inv the
   --  exponent reaches p-2 ~ 2**255), it exists solely to state and prove which
   --  power each chain computes.  Result is the canonical residue in [0, p).
   function Fp_Pow (X, E : Big.Big_Integer) return Big.Big_Integer is
     (if E <= Big.To_Big_Integer (0) then Big.To_Big_Integer (1)
      else (Fp_Pow (X, E - 1) * X) mod P)
     with Ghost, Subprogram_Variant => (Decreases => E),
          Pre => E >= Big.To_Big_Integer (0);

   --  Field addition / subtraction (limb-wise; no reduction).  Operands may be
   --  up to 2*Brd (an Edwards point-addition feeds a once-added value into a
   --  further add/sub before the next multiply re-reduces).
   function Add (A, B : GF) return GF
     with Global => null,
          Pre  => In_Bound (A, 2 * Brd) and then In_Bound (B, 2 * Brd),
          Post => In_Bound (Add'Result, 4 * Brd)
                  and then (for all K in GF'Range => Add'Result (K) = A (K) + B (K))
                  and then Val (Add'Result) = Val (A) + Val (B)
                  and then To_Fp (Add'Result) = (To_Fp (A) + To_Fp (B)) mod P;

   function Sub (A, B : GF) return GF
     with Global => null,
          Pre  => In_Bound (A, 2 * Brd) and then In_Bound (B, 2 * Brd),
          Post => In_Bound (Sub'Result, 4 * Brd)
                  and then (for all K in GF'Range => Sub'Result (K) = A (K) - B (K))
                  and then Val (Sub'Result) = Val (A) - Val (B)
                  and then To_Fp (Sub'Result) = (To_Fp (A) - To_Fp (B)) mod P;

   --  Field multiplication / squaring (schoolbook + 2**256 = 38 fold-back +
   --  two carry passes), reducing the result back into the [-Brd, Brd] band.
   function Mul (A, B : GF) return GF
     with Global => null,
          Pre  => In_Bound (A, Bin) and then In_Bound (B, Bin),
          Post => In_Bound (Mul'Result, Brd)
                  and then To_Fp (Mul'Result) = (To_Fp (A) * To_Fp (B)) mod P;

   function Square (A : GF) return GF
     with Global => null,
          Pre  => In_Bound (A, Bin),
          Post => In_Bound (Square'Result, Brd)
                  and then To_Fp (Square'Result) = (To_Fp (A) * To_Fp (A)) mod P;

   --  Multiplicative inverse (Fermat: A**(p-2)) and the p=5 (mod 8) square-root
   --  exponent A**((p-5)/8), each a fixed addition chain of Square/Mul.
   function Inv (A : GF) return GF
     with Global => null,
          Pre  => In_Bound (A, Brd),
          Post => In_Bound (Inv'Result, Brd)
                  --  Fermat inverse: Inv computes exactly A**(p-2) in GF(p)
                  --  (the addition chain realises the exponent p-2; that this is
                  --  the multiplicative inverse is Fermat's little theorem).
                  and then To_Fp (Inv'Result) = Fp_Pow (To_Fp (A), P - 2);

   function Pow2523 (A : GF) return GF
     with Global => null,
          Pre  => In_Bound (A, Brd),
          Post => In_Bound (Pow2523'Result, Brd);

   --  Conditional swap of P and Q when Swap is True (used by the ladder).
   --  Constant-time: implemented as a branch-free arithmetic select, so no
   --  control flow or memory address depends on the secret Swap bit.
   procedure Sel (P, Q : in out GF; Swap : Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => In_Bound (P, Brd) and then In_Bound (Q, Brd),
          Post => (if Swap then P = Q'Old and then Q = P'Old
                   else P = P'Old and then Q = Q'Old)
                  --  Value-preserving (the swap only relocates field elements):
                  --  lifted to the To_Fp model so callers (the X25519 ladder) get
                  --  the field-level swap without unfolding the limb value model.
                  and then (if Swap then To_Fp (P) = To_Fp (Q'Old)
                                          and then To_Fp (Q) = To_Fp (P'Old)
                            else To_Fp (P) = To_Fp (P'Old)
                                          and then To_Fp (Q) = To_Fp (Q'Old));

   --  Encode a field element as the canonical 32-byte little-endian residue
   --  (three carries then the conditional subtraction of p).  The 32 output
   --  bytes are the little-endian encoding of To_Fp(N), the canonical residue
   --  of N in [0, p)  (RFC 7748 §5 encodeUCoordinate).
   procedure Pack (O : out Byte_Array; N : GF)
     with Global => null, Always_Terminates => True,
          Pre  => O'Length = 32 and then In_Bound (N, Bin),
          Post => Bytes_Val (O, 32) = To_Fp (N);

   --  Decode 32 little-endian bytes (masking bit 255); result limbs in [0, 2**16).
   --  Value = the 256-bit little-endian integer with bit 255 cleared, i.e.
   --  (sum b_i 2**(8i)) mod 2**255  (RFC 7748 §5 decodeUCoordinate).
   function Unpack (N : Byte_Array) return GF
     with Global => null,
          Pre  => N'Length = 32,
          Post => In_Bound (Unpack'Result, Brd)
                  and then Val (Unpack'Result) = Bytes_Val (N, 32) mod Pw2 (255);

   --  Constant field elements (all In_Bound (.., Brd)).
   function Zero return GF
     with Global => null,
          Post => In_Bound (Zero'Result, Brd)
                  and then (for all K in GF'Range => Zero'Result (K) = 0)
                  and then To_Fp (Zero'Result) = 0;
   function One  return GF
     with Global => null,
          Post => In_Bound (One'Result, Brd) and then To_Fp (One'Result) = 1;

   --  Equality of the canonical encodings (constant-time over the 32 bytes).
   function Equal_Canonical (A, B : GF) return Boolean
     with Global => null, Pre => In_Bound (A, Bin) and then In_Bound (B, Bin);

   --  Low bit (parity) of the canonical encoding.
   function Parity (A : GF) return Byte
     with Global => null, Pre => In_Bound (A, Bin);

end SPARK.Crypto.Curve25519;
