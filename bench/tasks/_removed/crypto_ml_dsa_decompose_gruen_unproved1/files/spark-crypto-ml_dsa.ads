--  ML-DSA (FIPS 204) — root package.
--
--  Holds only the parameter-independent base types and the small enumerations
--  shared across the whole library.  The mathematical primitives live in the
--  child package SPARK.Crypto.ML_DSA.Internal; the parameter-dependent scheme is the generic
--  SPARK.Crypto.ML_DSA.Scheme, instantiated as SPARK.Crypto.ML_DSA.MLDSA_44 / _65 / _87.
--
--  The design follows SPARK proof-friendly conventions: tight subtypes, fixed
--  array index bases, and lookup tables instead of variable exponentiation.

with Interfaces;
with SPARK.Crypto.Random;

package SPARK.Crypto.ML_DSA
  with SPARK_Mode => On
is
   --  Octets and octet strings (1-based, like the ML-KEM case study).
   subtype Byte is Interfaces.Unsigned_8;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   --  Ring parameters, common to every parameter set (FIPS 204 §4, Table 1).
   Q    : constant := 8_380_417;   --  prime modulus, 23 bits
   N    : constant := 256;         --  polynomial degree
   D    : constant := 13;          --  dropped low-order bits in t
   Zeta : constant := 1_753;       --  primitive 512-th root of unity mod Q

   --  A canonical coefficient in Z_q, kept in the standard residue range so
   --  that "X mod Q" discharges the range check with no extra annotation.
   subtype Coeff is Natural range 0 .. Q - 1;

   --  Polynomials are always degree-256 elements of R_q.
   subtype Poly_Index is Natural range 0 .. N - 1;
   type Poly is array (Poly_Index) of Coeff;

   Zero_Poly : constant Poly := (others => 0);

   --  The three standardized parameter sets.
   type Parameter_Set is (ML_DSA_44, ML_DSA_65, ML_DSA_87);

   --  Pre-hash algorithms approved for HashML-DSA (FIPS 204 §5.4, and the
   --  ACVP test set).
   type Pre_Hash_Alg is
     (PH_SHA224, PH_SHA256, PH_SHA384, PH_SHA512,
      PH_SHA512_224, PH_SHA512_256,
      PH_SHA3_224, PH_SHA3_256, PH_SHA3_384, PH_SHA3_512,
      PH_SHAKE128, PH_SHAKE256);

end SPARK.Crypto.ML_DSA;
