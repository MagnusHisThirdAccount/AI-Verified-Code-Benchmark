--  Native SPARK AES in Counter (CTR) mode (NIST SP 800-38A) for AES-128 and
--  AES-256, built on the verified single-block SPARK.Crypto.AES.  Proved free of
--  run-time errors; no foreign code.  This is the SSH "aesNNN-ctr" transport
--  cipher: CTR is a stream cipher, so the same operation both encrypts and
--  decrypts, and the 128-bit counter runs continuously across SSH packets.

with SPARK.Crypto.AES_CTR_Model;
with Ada.Numerics.Big_Numbers.Big_Integers;

package SPARK.Crypto.AES_CTR
  with SPARK_Mode => On
is
   use type Ada.Numerics.Big_Numbers.Big_Integers.Big_Integer;
   use type SPARK.Crypto.Byte;
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   package Model renames SPARK.Crypto.AES_CTR_Model;

   Block_Size : constant := 16;

   --  Encrypt/decrypt Input under Key, using Counter as the initial 128-bit
   --  big-endian counter block.  Counter is advanced by one per processed block
   --  and, on return, holds the counter value for the next call (so a caller can
   --  stream packet-by-packet).  Input length must be a whole number of blocks
   --  (SSH always pads packets to the cipher block size).
   procedure Crypt
     (Key     : Byte_Array;
      Counter : in out Byte_Array;
      Input   : Byte_Array;
      Output  : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => (Key'Length = 16 or else Key'Length = 32)
                 and then Counter'Length = Block_Size
                 and then Input'Length mod Block_Size = 0
                 and then Output'Length = Input'Length,
          --  CTR (SP 800-38A): every output byte is the plaintext byte XOR the
          --  AES keystream byte for its block's counter, and Counter is advanced
          --  one step per block.
          Post => (for all I in Output'Range =>
                     Output (I)
                     = Model.CTR_Byte (Key, Counter'Old, Input, I - Output'First))
                  and then Model.Ctr_Val (Counter)
                           = Model.Ctr_Val
                               (Model.Ctr_Seq (Counter'Old,
                                               Input'Length / Block_Size));

   --  One-shot convenience: copy IV into a fresh counter and encrypt/decrypt.
   procedure Crypt_From_IV
     (Key    : Byte_Array;
      IV     : Byte_Array;
      Input  : Byte_Array;
      Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => (Key'Length = 16 or else Key'Length = 32)
                 and then IV'Length = Block_Size
                 and then Input'Length mod Block_Size = 0
                 and then Output'Length = Input'Length;

end SPARK.Crypto.AES_CTR;
