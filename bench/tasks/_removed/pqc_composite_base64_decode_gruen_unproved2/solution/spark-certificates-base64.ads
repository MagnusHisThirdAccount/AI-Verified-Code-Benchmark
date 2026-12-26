--  Base64 (RFC 4648) decode/encode over byte buffers.  Used for transfer
--  encoding at the network boundary: OCSP-over-GET request URLs (RFC 6960 A.1)
--  and EST message bodies (RFC 7030, Content-Transfer-Encoding: base64).  Both
--  directions are TOTAL and AoRTE-proven: Decode treats its input as UNTRUSTED
--  (any byte string) and never raises; it reports Ok = False on an invalid
--  character or an output overflow rather than failing.  ASCII whitespace
--  (CR/LF/space/tab) is skipped on decode so wrapped PEM-style input is accepted.

package SPARK.Certificates.Base64
  with SPARK_Mode => On
is
   --  A safe upper bound on the decoded size of Encoded_Len base64 characters
   --  (3 bytes per 4 chars; rounded up).  Useful for sizing an Output buffer.
   function Max_Decoded_Length (Encoded_Len : Natural) return Natural is
     (Encoded_Len / 4 * 3 + 3)
     with Pre => Encoded_Len <= Max_Object;

   --  Exact encoded size (no line wrapping) of Raw_Len raw bytes: 4 chars per
   --  3-byte group, padded.
   function Encoded_Length (Raw_Len : Natural) return Natural is
     ((Raw_Len + 2) / 3 * 4)
     with Pre => Raw_Len <= Max_Object;

   --  Decode base64 Input into Output.  Output_Len <= Output'Length raw bytes
   --  are produced.  Ok = False (and Output_Len is still bounded) if Input holds
   --  a non-base64, non-whitespace character or Output is too small.
   procedure Decode
     (Input      : Byte_Array;
      Output     : out Byte_Array;
      Output_Len : out Natural;
      Ok         : out Boolean)
     with Global => null,
          Pre  => Output'First = 1
                  and then Input'First = 1 and then Input'Last <= Max_Object,
          Post => Output_Len <= Output'Length;

   --  Encode Input as base64 (unwrapped) into Output.  Output_Len <= Output'Length
   --  characters are produced.  Ok = False if Output is too small.
   procedure Encode
     (Input      : Byte_Array;
      Output     : out Byte_Array;
      Output_Len : out Natural;
      Ok         : out Boolean)
     with Global => null,
          Pre  => Output'First = 1
                  and then Input'First = 1 and then Input'Last <= Max_Object,
          Post => Output_Len <= Output'Length;

   --  The base64 symbol alphabet (RFC 4648 §4) and its inverse, as total
   --  expression functions (used by the round-trip theorem below).
   function B64_Char (V : Natural) return Character is
     (case V is
        when 0 .. 25  => Character'Val (Character'Pos ('A') + V),
        when 26 .. 51 => Character'Val (Character'Pos ('a') + (V - 26)),
        when 52 .. 61 => Character'Val (Character'Pos ('0') + (V - 52)),
        when 62       => '+',
        when 63       => '/',
        when others   => 'A')
     with Global => null, Pre => V <= 63;

   function B64_Val (C : Character) return Integer is
     (case C is
        when 'A' .. 'Z' => Character'Pos (C) - Character'Pos ('A'),
        when 'a' .. 'z' => Character'Pos (C) - Character'Pos ('a') + 26,
        when '0' .. '9' => Character'Pos (C) - Character'Pos ('0') + 52,
        when '+'        => 62,
        when '/'        => 63,
        when others     => -1)
     with Global => null;

   --  THEOREM (base64 transform is invertible).  The four 6-bit symbols Encode
   --  produces from any three bytes -- using exactly Encode's packing arithmetic
   --  -- decode back, via exactly Decode's repacking arithmetic, to those three
   --  bytes.  So Decode is a left inverse of Encode at the group level (and hence,
   --  group by group, on whole buffers): nothing is lost in the round-trip.
   procedure Group_Roundtrip (B0, B1, B2 : Natural)
     with Ghost, Global => null,
          Pre => B0 <= 255 and then B1 <= 255 and then B2 <= 255;

end SPARK.Certificates.Base64;
