--  Native SPARK implementation of the FIPS 197 AES block cipher (encryption
--  only, ECB single block) for AES-128 and AES-256.  Proved free of run-time
--  errors; no foreign code.  FrodoKEM's matrix-A generation uses AES-128-ECB;
--  the FrodoKEM NIST KAT DRBG (test-only) uses AES-256-ECB.

with SPARK.Crypto.AES_Model;

package SPARK.Crypto.AES
  with SPARK_Mode => On
is
   use type SPARK.Crypto.Byte;
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   --  The reviewable FIPS 197 block cipher value is SPARK.Crypto.AES_Model.
   --  AES_Block (shared with the bitsliced implementation); AES128/256_ECB are
   --  proved to compute it.

   --  Encrypt one 16-byte block under a 16-byte key (AES-128, ECB, no padding).
   procedure AES128_ECB (Key : Byte_Array; Input : Byte_Array; Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Key'Length = 16 and then Input'Length = 16 and then Output'Length = 16,
          Post => (for all I in 0 .. 15 =>
                     Output (Output'First + I)
                     = SPARK.Crypto.AES_Model.AES_Block (Key, Input) (1 + I));

   --  Encrypt one 16-byte block under a 32-byte key (AES-256, ECB, no padding).
   procedure AES256_ECB (Key : Byte_Array; Input : Byte_Array; Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Key'Length = 32 and then Input'Length = 16 and then Output'Length = 16,
          Post => (for all I in 0 .. 15 =>
                     Output (Output'First + I)
                     = SPARK.Crypto.AES_Model.AES_Block (Key, Input) (1 + I));

end SPARK.Crypto.AES;
