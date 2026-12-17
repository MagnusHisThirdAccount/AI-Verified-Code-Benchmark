--  Native SPARK implementation of the FIPS 180-4 SHA-2 family: the SHA-256 and
--  SHA-512 compression functions and their truncated variants.  Proved free of
--  run-time errors; no foreign code.  The HashML-DSA by-name pre-hash
--  (SPARK.Crypto.Digest) routes its SHA-2 digests here.

package SPARK.Crypto.SHA2
  with SPARK_Mode => On
is
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;
   use type Byte;        --  Byte equality in the SHA256 postcondition
   use type Byte_Array;  --  Byte_Array equality in Sha256_Digest_Cong's postcondition

   --  Cap on the message length (bytes) so the bit-length never overflows;
   --  far above any input the PQC algorithms produce.
   Max_Length : constant := 2**28;

   --  The FIPS 180-4 SHA-256 function as a value (ghost): the 32-byte digest of
   --  Input.  SHA256 below is proved to compute it; the definition (over the
   --  verified Compress/pad/fold model) is private to the body, so callers --
   --  notably HMAC -- treat it as an opaque, deterministic hash function and
   --  obtain an end-to-end proof on the verified hash.
   function Sha256_Digest (Input : Byte_Array) return Byte_Array
     with Ghost, Global => null,
          Pre  => Input'Length <= Max_Length,
          Post => Sha256_Digest'Result'First = 1
                  and then Sha256_Digest'Result'Last = 32;

   --  Sha256_Digest is a deterministic function of the input bytes: two inputs
   --  of equal length and equal content hash to the same digest.  This is plain
   --  function congruence, but it can only be discharged where the (otherwise
   --  opaque) digest model unfolds -- i.e. inside this body -- so it is exposed
   --  here as a proved lemma for clients such as HMAC.
   procedure Sha256_Digest_Cong (A, B : Byte_Array)
     with Ghost, Global => null,
          Pre  => A'Length <= Max_Length and then B'Length <= Max_Length
                  and then A'Length = B'Length
                  and then (for all K in 0 .. A'Length - 1 =>
                              A (A'First + K) = B (B'First + K)),
          Post => Sha256_Digest (A) = Sha256_Digest (B);

   --  The FIPS 180-4 SHA-224 digest (28 bytes): SHA-256's compression over the
   --  SHA-224 IV, truncated.  SHA224 below is proved to compute it.
   function Sha224_Digest (Input : Byte_Array) return Byte_Array
     with Ghost, Global => null,
          Pre  => Input'Length <= Max_Length,
          Post => Sha224_Digest'Result'First = 1
                  and then Sha224_Digest'Result'Last = 28;

   procedure SHA224 (Input : Byte_Array; Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre  => Input'Length <= Max_Length and then Output'Length = 28,
          Post => (for all I in 0 .. 27 =>
                     Output (Output'First + I) = Sha224_Digest (Input) (1 + I));

   procedure SHA256 (Input : Byte_Array; Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Input'Length <= Max_Length and then Output'Length = 32,
          Post => (for all I in 0 .. 31 =>
                     Output (Output'First + I) = Sha256_Digest (Input) (1 + I));

   --  The FIPS 180-4 SHA-512-family digests (SHA-512's compression over each
   --  parameter set's IV, truncated): SHA-384 (48), SHA-512 (64),
   --  SHA-512/224 (28), SHA-512/256 (32).  The procedures below are proved to
   --  compute them.
   function Sha384_Digest (Input : Byte_Array) return Byte_Array
     with Ghost, Global => null,
          Pre  => Input'Length <= Max_Length,
          Post => Sha384_Digest'Result'First = 1
                  and then Sha384_Digest'Result'Last = 48;

   function Sha512_Digest (Input : Byte_Array) return Byte_Array
     with Ghost, Global => null,
          Pre  => Input'Length <= Max_Length,
          Post => Sha512_Digest'Result'First = 1
                  and then Sha512_Digest'Result'Last = 64;

   function Sha512_224_Digest (Input : Byte_Array) return Byte_Array
     with Ghost, Global => null,
          Pre  => Input'Length <= Max_Length,
          Post => Sha512_224_Digest'Result'First = 1
                  and then Sha512_224_Digest'Result'Last = 28;

   function Sha512_256_Digest (Input : Byte_Array) return Byte_Array
     with Ghost, Global => null,
          Pre  => Input'Length <= Max_Length,
          Post => Sha512_256_Digest'Result'First = 1
                  and then Sha512_256_Digest'Result'Last = 32;

   procedure SHA384 (Input : Byte_Array; Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Input'Length <= Max_Length and then Output'Length = 48,
          Post => (for all I in 0 .. 47 =>
                     Output (Output'First + I) = Sha384_Digest (Input) (1 + I));

   procedure SHA512 (Input : Byte_Array; Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Input'Length <= Max_Length and then Output'Length = 64,
          Post => (for all I in 0 .. 63 =>
                     Output (Output'First + I) = Sha512_Digest (Input) (1 + I));

   procedure SHA512_224 (Input : Byte_Array; Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Input'Length <= Max_Length and then Output'Length = 28,
          Post => (for all I in 0 .. 27 =>
                     Output (Output'First + I) = Sha512_224_Digest (Input) (1 + I));

   procedure SHA512_256 (Input : Byte_Array; Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Input'Length <= Max_Length and then Output'Length = 32,
          Post => (for all I in 0 .. 31 =>
                     Output (Output'First + I) = Sha512_256_Digest (Input) (1 + I));

end SPARK.Crypto.SHA2;
