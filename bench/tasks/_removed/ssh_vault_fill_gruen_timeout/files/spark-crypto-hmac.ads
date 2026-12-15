--  Native SPARK implementation of HMAC-SHA-256 (FIPS 198-1 / RFC 2104) built on
--  the verified SPARK.Crypto.SHA2.SHA256 compression function.  Proved free of
--  run-time errors; no foreign code.  Used as the SSH "hmac-sha2-256" MAC.

with SPARK.Crypto.SHA2;

package SPARK.Crypto.HMAC
  with SPARK_Mode => On
is
   use type SPARK.Crypto.Byte;
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   --  SHA-256 block size, in bytes.
   Block_Size : constant := 64;

   --  Upper bound on the message length so that the inner hash input
   --  (Block_Size || Data) stays within SHA-256's own Max_Length (2**28).
   Max_Message_Length : constant := 2**28 - Block_Size;

   --  A long key is itself hashed, so it must fit SHA-256's Max_Length.
   Max_Key_Length : constant := 2**28;

   ---------------------------------------------------------------------------
   --  Ghost RFC 2104 model, built on the verified SHA2.Sha256_Digest (the
   --  proven FIPS SHA-256 function): this makes the HMAC proof END-TO-END.
   ---------------------------------------------------------------------------

   --  Byte i (0..63) of the padded key block K0 (RFC 2104): a short key is
   --  zero-padded to a block; a long key is hashed first, then zero-padded.
   function K0_Byte (Key : Byte_Array; I : Natural) return Byte is
     (if Key'Length > Block_Size
      then (if I < 32 then SPARK.Crypto.SHA2.Sha256_Digest (Key) (1 + I) else 0)
      else (if I < Key'Length then Key (Key'First + I) else 0))
     with Ghost, Pre => Key'Length <= Max_Key_Length and then I < 64;

   --  K0 as a 64-byte block.  Expression function (iterated aggregate) so that
   --  callers unfold it directly to K0_Byte at each index -- this avoids relying
   --  on quantifier instantiation of a separate Post in proof contexts.
   function K0_Of (Key : Byte_Array) return Byte_Array is
     ([for I in 1 .. 64 => K0_Byte (Key, I - 1)])
     with Ghost, Pre => Key'Length <= Max_Key_Length,
          Post => K0_Of'Result'First = 1 and then K0_Of'Result'Last = 64;

   --  (K0 xor ipad) || Data  (inner hash input, RFC 2104).  Expression function
   --  so K0 must have 'First = 1 (the implementation's K0 is 1 .. 64).
   function Ipad_Cat (K0, Data : Byte_Array) return Byte_Array is
     ([for I in 1 .. 64 + Data'Length =>
         (if I <= 64 then K0 (K0'First + (I - 1)) xor 16#36#
          else Data (Data'First + (I - 65)))])
     with Ghost, Pre => K0'Length = 64 and then Data'Length <= Max_Message_Length,
          Post => Ipad_Cat'Result'First = 1
                  and then Ipad_Cat'Result'Last = 64 + Data'Length;

   --  (K0 xor opad) || Inner  (outer hash input, RFC 2104; Inner is 32 bytes).
   function Opad_Cat (K0, Inner : Byte_Array) return Byte_Array is
     ([for I in 1 .. 96 =>
         (if I <= 64 then K0 (K0'First + (I - 1)) xor 16#5C#
          else Inner (Inner'First + (I - 65)))])
     with Ghost, Pre => K0'Length = 64 and then Inner'Length = 32,
          Post => Opad_Cat'Result'First = 1 and then Opad_Cat'Result'Last = 96;

   --  HMAC-SHA-256 as a value (RFC 2104):
   --    H((K0 xor opad) || H((K0 xor ipad) || Data)).
   function HMAC_Spec (Key, Data : Byte_Array) return Byte_Array
     with Ghost,
          Pre  => Key'Length <= Max_Key_Length
                  and then Data'Length <= Max_Message_Length,
          Post => HMAC_Spec'Result'First = 1 and then HMAC_Spec'Result'Last = 32;

   --  Compute the 32-byte HMAC-SHA-256 of Data under Key.  Key may be any
   --  length (keys longer than Block_Size are hashed first, per RFC 2104).
   procedure HMAC_SHA256 (Key : Byte_Array; Data : Byte_Array; Mac : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Key'Length <= Max_Key_Length
                 and then Data'Length <= Max_Message_Length
                 and then Mac'Length = 32,
          Post => (for all I in 0 .. 31 =>
                     Mac (Mac'First + I) = HMAC_Spec (Key, Data) (1 + I));

end SPARK.Crypto.HMAC;
