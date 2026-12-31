--  Native SPARK implementation of the FIPS 202 SHA-3 family: the Keccak-f[1600]
--  sponge providing SHAKE128, SHAKE256 (extendable output) and SHA3-256,
--  SHA3-512 (fixed output).  Proved free of run-time errors; no foreign code.
--
--  ML-KEM, ML-DSA, Frodo and the by-name pre-hash all hash through this
--  package, so the whole library hashes through verified-in-SPARK code.

package SPARK.Crypto.SHA3
  with SPARK_Mode => On
is
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;
   use type Byte;  --  Byte equality in the digest/XOF postconditions

   --  Generous length cap so message/output length arithmetic cannot overflow;
   --  far above anything the PQC algorithms produce.
   Max_Length : constant := 2**28;

   --  FIPS 202 functional models (completed in the body via the verified sponge):
   --  the SHA-3 digests and the K-th SHAKE output byte.  The procedures below are
   --  proved to compute them.
   function SHA3_224_Digest (Input : Byte_Array) return Byte_Array
     with Ghost, Global => null, Pre => Input'Length <= Max_Length,
          Post => SHA3_224_Digest'Result'First = 1
                  and then SHA3_224_Digest'Result'Last = 28;

   function SHA3_256_Digest (Input : Byte_Array) return Byte_Array
     with Ghost, Global => null, Pre => Input'Length <= Max_Length,
          Post => SHA3_256_Digest'Result'First = 1
                  and then SHA3_256_Digest'Result'Last = 32;

   function SHA3_384_Digest (Input : Byte_Array) return Byte_Array
     with Ghost, Global => null, Pre => Input'Length <= Max_Length,
          Post => SHA3_384_Digest'Result'First = 1
                  and then SHA3_384_Digest'Result'Last = 48;

   function SHA3_512_Digest (Input : Byte_Array) return Byte_Array
     with Ghost, Global => null, Pre => Input'Length <= Max_Length,
          Post => SHA3_512_Digest'Result'First = 1
                  and then SHA3_512_Digest'Result'Last = 64;

   function SHAKE128_Byte (Input : Byte_Array; K : Natural) return Byte
     with Ghost, Global => null,
          Pre => Input'Length <= Max_Length and then K < Max_Length;

   function SHAKE256_Byte (Input : Byte_Array; K : Natural) return Byte
     with Ghost, Global => null,
          Pre => Input'Length <= Max_Length and then K < Max_Length;

   procedure SHAKE128 (Input : Byte_Array; Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Input'Length <= Max_Length and then Output'Length <= Max_Length,
          Post => (for all I in 0 .. Output'Length - 1 =>
                     Output (Output'First + I) = SHAKE128_Byte (Input, I));

   procedure SHAKE256 (Input : Byte_Array; Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Input'Length <= Max_Length and then Output'Length <= Max_Length,
          Post => (for all I in 0 .. Output'Length - 1 =>
                     Output (Output'First + I) = SHAKE256_Byte (Input, I));

   procedure SHA3_224 (Input : Byte_Array; Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Input'Length <= Max_Length and then Output'Length = 28,
          Post => (for all I in 0 .. 27 =>
                     Output (Output'First + I) = SHA3_224_Digest (Input) (1 + I));

   procedure SHA3_256 (Input : Byte_Array; Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Input'Length <= Max_Length and then Output'Length = 32,
          Post => (for all I in 0 .. 31 =>
                     Output (Output'First + I) = SHA3_256_Digest (Input) (1 + I));

   procedure SHA3_384 (Input : Byte_Array; Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Input'Length <= Max_Length and then Output'Length = 48,
          Post => (for all I in 0 .. 47 =>
                     Output (Output'First + I) = SHA3_384_Digest (Input) (1 + I));

   procedure SHA3_512 (Input : Byte_Array; Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Input'Length <= Max_Length and then Output'Length = 64,
          Post => (for all I in 0 .. 63 =>
                     Output (Output'First + I) = SHA3_512_Digest (Input) (1 + I));

end SPARK.Crypto.SHA3;
