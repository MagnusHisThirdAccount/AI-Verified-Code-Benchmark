with Interfaces; use Interfaces;

package body SPARK.Certificates.Base64
  with SPARK_Mode => On
is
   --  Standard alphabet (RFC 4648 §4).
   Alphabet : constant String :=
     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

   Pad : constant Byte := Character'Pos ('=');

   --  6-bit value of a base64 character, or 255 if it is not one.
   function Val (C : Byte) return Unsigned_32 is
     (case C is
        when 65 .. 90  => Unsigned_32 (C) - 65,        --  'A'..'Z' -> 0..25
        when 97 .. 122 => Unsigned_32 (C) - 97 + 26,   --  'a'..'z' -> 26..51
        when 48 .. 57  => Unsigned_32 (C) - 48 + 52,   --  '0'..'9' -> 52..61
        when 43        => 62,                           --  '+'
        when 47        => 63,                           --  '/'
        when others    => 255);

   function Is_Space (C : Byte) return Boolean is
     (C = 9 or else C = 10 or else C = 13 or else C = 32);

   ------------------------------------------------------------------- Decode

   procedure Decode
     (Input      : Byte_Array;
      Output     : out Byte_Array;
      Output_Len : out Natural;
      Ok         : out Boolean)
   is
      Acc   : Unsigned_32 := 0;   --  bit accumulator (only low <14 bits used)
      NBits : Natural     := 0;   --  number of valid bits currently in Acc
      Pos   : Natural     := 0;   --  bytes written so far
   begin
      Output := (others => 0);

      for I in Input'Range loop
         pragma Loop_Invariant (Pos <= Output'Length);
         pragma Loop_Invariant (NBits < 8);
         declare
            C : constant Byte := Input (I);
         begin
            exit when C = Pad;                 --  padding -> stop consuming data
            if not Is_Space (C) then
               declare
                  V : constant Unsigned_32 := Val (C);
               begin
                  if V = 255 then
                     Output_Len := 0;
                     Ok := False;
                     return;                    --  invalid character
                  end if;
                  Acc   := Shift_Left (Acc, 6) or V;
                  NBits := NBits + 6;
                  if NBits >= 8 then
                     NBits := NBits - 8;
                     if Pos >= Output'Length then
                        Output_Len := 0;
                        Ok := False;
                        return;                 --  output overflow
                     end if;
                     Pos := Pos + 1;
                     Output (Pos) :=
                       Byte (Shift_Right (Acc, NBits) and 16#FF#);
                  end if;
               end;
            end if;
         end;
      end loop;

      Output_Len := Pos;
      Ok := True;
   end Decode;

   ------------------------------------------------------------------- Encode

   procedure Encode
     (Input      : Byte_Array;
      Output     : out Byte_Array;
      Output_Len : out Natural;
      Ok         : out Boolean)
   is
      Pos : Natural := 0;        --  characters written so far

      procedure Put (C : Character)
        with Global => (In_Out => (Pos, Output)),
             Pre  => Output'First = 1 and then Pos <= Output'Length,
             Post => Pos <= Output'Length
      is
      begin
         if Pos < Output'Length then
            Pos := Pos + 1;
            Output (Pos) := Byte (Character'Pos (C));
         end if;
      end Put;

      function Sym (V : Unsigned_32) return Character is
        (if V <= 63 then Alphabet (Alphabet'First + Natural (V)) else '=');

      I    : Natural := Input'First;
      B0, B1, B2 : Unsigned_32;
   begin
      Output := (others => 0);

      --  Need exactly Encoded_Length (Input'Length) characters of room.
      if Encoded_Length (Input'Length) > Output'Length then
         Output_Len := 0;
         Ok := False;
         return;
      end if;

      while I <= Input'Last loop
         pragma Loop_Invariant (I >= Input'First and then I <= Input'Last + 1);
         pragma Loop_Invariant (Pos <= Output'Length);
         B0 := Unsigned_32 (Input (I));
         if I + 1 <= Input'Last then
            B1 := Unsigned_32 (Input (I + 1));
         else
            B1 := 0;
         end if;
         if I + 2 <= Input'Last then
            B2 := Unsigned_32 (Input (I + 2));
         else
            B2 := 0;
         end if;

         Put (Sym (Shift_Right (B0, 2) and 16#3F#));
         Put (Sym ((Shift_Left (B0, 4) and 16#30#) or (Shift_Right (B1, 4) and 16#0F#)));
         if I + 1 <= Input'Last then
            Put (Sym ((Shift_Left (B1, 2) and 16#3C#) or (Shift_Right (B2, 6) and 16#03#)));
         else
            Put ('=');
         end if;
         if I + 2 <= Input'Last then
            Put (Sym (B2 and 16#3F#));
         else
            Put ('=');
         end if;

         exit when I > Input'Last - 3;     --  avoid wraparound on the index
         I := I + 3;
      end loop;

      Output_Len := Pos;
      Ok := True;
   end Encode;

   procedure Group_Roundtrip (B0, B1, B2 : Natural) is
      X0 : constant Unsigned_32 := Unsigned_32 (B0);
      X1 : constant Unsigned_32 := Unsigned_32 (B1);
      X2 : constant Unsigned_32 := Unsigned_32 (B2);
      --  Encode: the four 6-bit groups (exactly Encode's arithmetic).
      E0 : constant Natural := Natural (Shift_Right (X0, 2) and 16#3F#);
      E1 : constant Natural :=
        Natural ((Shift_Left (X0, 4) and 16#30#) or (Shift_Right (X1, 4) and 16#0F#));
      E2 : constant Natural :=
        Natural ((Shift_Left (X1, 2) and 16#3C#) or (Shift_Right (X2, 6) and 16#03#));
      E3 : constant Natural := Natural (X2 and 16#3F#);
   begin
      --  The alphabet is a left inverse on 0 .. 63 (the symbols decode to the
      --  same 6-bit values that were encoded).
      pragma Assert (B64_Val (B64_Char (E0)) = E0);
      pragma Assert (B64_Val (B64_Char (E1)) = E1);
      pragma Assert (B64_Val (B64_Char (E2)) = E2);
      pragma Assert (B64_Val (B64_Char (E3)) = E3);
      --  Decode: repack the four 6-bit groups (exactly Decode's arithmetic) and
      --  recover the original three bytes.
      declare
         U0 : constant Unsigned_32 := Unsigned_32 (E0);
         U1 : constant Unsigned_32 := Unsigned_32 (E1);
         U2 : constant Unsigned_32 := Unsigned_32 (E2);
         U3 : constant Unsigned_32 := Unsigned_32 (E3);
         D0 : constant Unsigned_32 := (Shift_Left (U0, 2) or Shift_Right (U1, 4)) and 16#FF#;
         D1 : constant Unsigned_32 := (Shift_Left (U1, 4) or Shift_Right (U2, 2)) and 16#FF#;
         D2 : constant Unsigned_32 := (Shift_Left (U2, 6) or U3) and 16#FF#;
      begin
         pragma Assert (Natural (D0) = B0);
         pragma Assert (Natural (D1) = B1);
         pragma Assert (Natural (D2) = B2);
      end;
   end Group_Roundtrip;

end SPARK.Certificates.Base64;
