--  Generic ML-DSA scheme, instantiated once per parameter set
--  (SPARK.Crypto.ML_DSA.MLDSA_44 / _65 / _87).  All parameter-dependent dimensions are
--  generic formals, so each instantiation has statically-sized vectors and
--  matrices -- DRY in source and friendly to gnatprove (no max-size padding).
--
--  This package provides the FIPS 204 "internal" interface (Algorithms 6/7/8)
--  plus the randomized KeyGen.  The external (context) and pre-hash interfaces
--  are layered on top in SPARK.Crypto.ML_DSA.Scheme child operations declared here too.

with SPARK.Crypto.ML_DSA.Internal;
with SPARK.Crypto.Random;

generic
   K           : Positive;   --  rows of A / length of t, s2
   L           : Positive;   --  columns of A / length of s1, y, z
   Eta         : Positive;   --  secret coefficient bound (2 or 4)
   Tau         : Positive;   --  number of +-1 coefficients in c
   Gamma1      : Positive;   --  mask bound (2^17 or 2^19)
   Gamma2      : Positive;   --  low-order rounding ((q-1)/88 or (q-1)/32)
   Omega       : Positive;   --  max number of hint bits
   C_Tilde_Len : Positive;   --  commitment hash length in bytes (32/48/64)
package SPARK.Crypto.ML_DSA.Scheme
  with SPARK_Mode => On
is
   --  Byte lengths of the serialized objects (FIPS 204 Table 2).
   Seed_Length        : constant := 32;
   Rnd_Length         : constant := 32;
   Public_Key_Length  : constant Positive := 32 + 320 * K;
   Private_Key_Length : constant Positive :=
     128 + 32 * ((L + K) * (if Eta = 2 then 3 else 4) + 13 * K);
   Signature_Length   : constant Positive :=
     C_Tilde_Len + 32 * L * (if Gamma1 = 131_072 then 18 else 20) + (Omega + K);

   --  FIPS 204 Algorithm 6: deterministic key generation from a 32-byte seed.
   procedure KeyGen_Internal
     (Xi : Byte_Array; PK : out Byte_Array; SK : out Byte_Array)
     with Global => null,
          Pre =>
            Xi'Length = Seed_Length
            and then PK'Length = Public_Key_Length
            and then SK'Length = Private_Key_Length
            and then Xi'First = 1 and then PK'First = 1 and then SK'First = 1;

   --  FIPS 204 Algorithm 7: deterministic/hedged signing of a pre-formatted
   --  message representative M'.  Rnd is 32 bytes (all-zero for deterministic).
   --  Ok is False only in the (cryptographically negligible) event that the
   --  bounded rejection loop is exhausted.
   procedure Sign_Internal
     (SK       : Byte_Array;
      M_Prime  : Byte_Array;
      Rnd      : Byte_Array;
      Sig      : out Byte_Array;
      Ok       : out Boolean)
     with Global => null,
          Pre =>
            SK'Length = Private_Key_Length
            and then Rnd'Length = Rnd_Length
            and then Sig'Length = Signature_Length
            and then SK'First = 1 and then Sig'First = 1
            and then M_Prime'First = 1
            and then M_Prime'Length <= 200_000;

   --  FIPS 204 Algorithm 8: verification of a signature over M'.
   function Verify_Internal
     (PK : Byte_Array; M_Prime : Byte_Array; Sig : Byte_Array) return Boolean
     with Global => null,
          Pre =>
            PK'Length = Public_Key_Length
            and then Sig'Length = Signature_Length
            and then PK'First = 1 and then Sig'First = 1
            and then M_Prime'First = 1
            and then M_Prime'Length <= 200_000;

   --  Internal interface with an externally supplied mu (ACVP externalMu).
   procedure Sign_Mu
     (SK : Byte_Array; Mu : Byte_Array; Rnd : Byte_Array;
      Sig : out Byte_Array; Ok : out Boolean)
     with Global => null,
          Pre =>
            SK'Length = Private_Key_Length
            and then Mu'Length = 64
            and then Rnd'Length = Rnd_Length
            and then Sig'Length = Signature_Length
            and then SK'First = 1 and then Sig'First = 1 and then Mu'First = 1;

   function Verify_Mu
     (PK : Byte_Array; Mu : Byte_Array; Sig : Byte_Array) return Boolean
     with Global => null,
          Pre =>
            PK'Length = Public_Key_Length
            and then Mu'Length = 64
            and then Sig'Length = Signature_Length
            and then PK'First = 1 and then Sig'First = 1 and then Mu'First = 1;

   --  External interface with a context string (FIPS 204 Algorithms 2/3).
   procedure Sign
     (SK : Byte_Array; Message : Byte_Array; Context : Byte_Array;
      Rnd : Byte_Array; Sig : out Byte_Array; Ok : out Boolean)
     with Global => null,
          Pre =>
            SK'Length = Private_Key_Length
            and then Rnd'Length = Rnd_Length
            and then Sig'Length = Signature_Length
            and then Context'Length <= 255
            and then Message'Length <= 100_000
            and then SK'First = 1 and then Sig'First = 1
            and then Message'First = 1 and then Context'First = 1;

   function Verify
     (PK : Byte_Array; Message : Byte_Array; Sig : Byte_Array;
      Context : Byte_Array) return Boolean
     with Global => null,
          Pre =>
            PK'Length = Public_Key_Length
            and then Sig'Length = Signature_Length
            and then Context'Length <= 255
            and then Message'Length <= 100_000
            and then PK'First = 1 and then Sig'First = 1
            and then Message'First = 1 and then Context'First = 1;

   --  Pre-hash (HashML-DSA) interface (FIPS 204 Algorithms 4/5).
   procedure Sign_Prehash
     (SK : Byte_Array; Message : Byte_Array; Context : Byte_Array;
      Alg : Pre_Hash_Alg; Rnd : Byte_Array;
      Sig : out Byte_Array; Ok : out Boolean)
     with Global => null,
          Pre =>
            SK'Length = Private_Key_Length
            and then Rnd'Length = Rnd_Length
            and then Sig'Length = Signature_Length
            and then Context'Length <= 255
            and then Message'Length <= 100_000
            and then SK'First = 1 and then Sig'First = 1
            and then Message'First = 1 and then Context'First = 1;

   function Verify_Prehash
     (PK : Byte_Array; Message : Byte_Array; Sig : Byte_Array;
      Context : Byte_Array; Alg : Pre_Hash_Alg) return Boolean
     with Global => null,
          Pre =>
            PK'Length = Public_Key_Length
            and then Sig'Length = Signature_Length
            and then Context'Length <= 255
            and then Message'Length <= 100_000
            and then PK'First = 1 and then Sig'First = 1
            and then Message'First = 1 and then Context'First = 1;

   --  Randomized key generation (draws the seed from the system CSPRNG).
   procedure KeyGen (PK : out Byte_Array; SK : out Byte_Array)
     with Global => (Input => SPARK.Crypto.Random.Entropy),
          Pre =>
            PK'Length = Public_Key_Length
            and then SK'Length = Private_Key_Length
            and then PK'First = 1 and then SK'First = 1;

end SPARK.Crypto.ML_DSA.Scheme;
