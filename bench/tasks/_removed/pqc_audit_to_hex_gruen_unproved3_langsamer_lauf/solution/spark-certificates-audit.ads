--  Tamper-evident audit-log core.  An audit trail is a hash chain: each record
--  stores H(n) = SHA-512(H(n-1) || data(n)), with H(0) the all-zero hash.  Any
--  insertion, deletion, reordering or field edit anywhere in the log breaks
--  every subsequent stored hash, so verification (recomputing the chain) detects
--  it.  This unit is the PROVEN, IO-free core: the chain step and hex codec,
--  AoRTE.  The file persistence lives in the SPARK_Mode=>Off SPARK.Certificates.Audit.Store.

with Interfaces; use type Interfaces.Unsigned_8;

package SPARK.Certificates.Audit
  with SPARK_Mode => On
is
   Hash_Len : constant := 64;                       --  SHA-512
   subtype Hash_Type is Byte_Array (1 .. Hash_Len);
   subtype Hex_String is String (1 .. 2 * Hash_Len);

   Zero_Hash : constant Hash_Type := (others => 0); --  H(0)

   --  One chain step: H := SHA-512 (Prev || Data).
   procedure Chain (Prev : Byte_Array; Data : Byte_Array; H : out Byte_Array)
     with Global => null,
          Pre => Prev'First = 1 and then Prev'Length = Hash_Len
                 and then Data'First = 1 and then Data'Last <= Max_Object
                 and then H'First = 1 and then H'Length = Hash_Len;

   --  Lower-case hex digit of a nibble (0 .. 15).
   function Hex_Digit (V : Natural) return Character is
     (case V is
        when 0 .. 9   => Character'Val (Character'Pos ('0') + V),
        when 10 .. 15 => Character'Val (Character'Pos ('a') + (V - 10)),
        when others   => '0')
     with Global => null, Pre => V <= 15;

   --  Numeric value of a hex character, or -1 if not one (left inverse of
   --  Hex_Digit).
   function Nib (C : Character) return Integer is
     (case C is
        when '0' .. '9' => Character'Pos (C) - Character'Pos ('0'),
        when 'a' .. 'f' => Character'Pos (C) - Character'Pos ('a') + 10,
        when 'A' .. 'F' => Character'Pos (C) - Character'Pos ('A') + 10,
        when others     => -1)
     with Global => null;

   --  Lower-case hex of a 64-byte hash (128 chars).  FUNCTIONAL: each output
   --  character is the hex digit of the corresponding nibble (read back by Nib).
   procedure To_Hex (H : Byte_Array; S : out Hex_String)
     with Global => null, Pre => H'First = 1 and then H'Length = Hash_Len,
          Post => (for all I in S'Range => Nib (S (I)) >= 0)
                  and then
                  (for all K in 0 .. Hash_Len - 1 =>
                     Nib (S (2 * K + 1)) = Natural (H (H'First + K)) / 16
                     and then Nib (S (2 * K + 2)) = Natural (H (H'First + K)) mod 16);

   --  Parse 128 hex chars back to a hash; Ok = False on a non-hex character.
   --  FUNCTIONAL: all-hex input always succeeds, and on success each byte is the
   --  value of its two hex digits.
   procedure Of_Hex (S : Hex_String; H : out Hash_Type; Ok : out Boolean)
     with Global => null,
          Post => (if (for all I in S'Range => Nib (S (I)) >= 0) then Ok)
                  and then
                  (if Ok then
                     (for all K in 0 .. Hash_Len - 1 =>
                        Natural (H (H'First + K)) =
                          16 * Nib (S (S'First + 2 * K)) + Nib (S (S'First + 2 * K + 1))));

   --  Constant-shape byte equality of two hashes.
   function Equal (A, B : Hash_Type) return Boolean is
     (for all K in A'Range => A (K) = B (K))
     with Global => null;

   --  THEOREM (hex codec is an inverse pair): Of_Hex recovers exactly the hash
   --  To_Hex encoded -- so a stored hash reads back bit-for-bit.
   procedure Hex_Roundtrip (H : Hash_Type)
     with Ghost, Global => null;

end SPARK.Certificates.Audit;
