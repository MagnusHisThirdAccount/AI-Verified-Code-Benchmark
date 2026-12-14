--  Oracle-Treiber für matrix_tls_put_u24 (M10-Prototyp)
--
--  stdin: eine Zeile pro Vektor:  <pos> <ok-flag> <value-hex>
--  Buffers initial mit deterministischem Muster gefüllt, dann Put_U24
--  angewendet. Eine Ausgabezeile pro Vektor:
--    pos=<n> ok=<0|1> buf=<12 bytes hex>
--  Referenz und Kandidat müssen byte-identisch matchen.
with Ada.Strings.Fixed;   use Ada.Strings.Fixed;
with Ada.Text_IO;         use Ada.Text_IO;
with Interfaces;          use Interfaces;
with SPARK.Network.TLS.Wire;
with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;

procedure Oracle_Driver is

   package Wire renames SPARK.Network.TLS.Wire;

   Buffer_Size : constant := 64;

   function Hex_Val (S : String) return Unsigned_32 is
      R : Unsigned_32 := 0;
   begin
      for I in S'Range loop
         declare
            C : constant Character := S (I);
            D : Unsigned_32;
         begin
            case C is
               when '0' .. '9' => D := Character'Pos (C) - Character'Pos ('0');
               when 'a' .. 'f' => D := Character'Pos (C) - Character'Pos ('a') + 10;
               when others    => D := 0;
            end case;
            R := Shift_Left (R, 4) or D;
         end;
      end loop;
      return R;
   end Hex_Val;

   function Hex_Byte (B : Unsigned_8) return String is
      Hex : constant String := "0123456789abcdef";
   begin
      return (Hex (Natural (Shift_Right (B, 4)) + 1) &
              Hex (Natural (B and 16#0F#) + 1));
   end Hex_Byte;

   procedure Dump_Bytes (B : Byte_Buffer; N : Natural) is
   begin
      for I in 1 .. N loop
         Put (Hex_Byte (B (I)));
      end loop;
   end Dump_Bytes;

begin
   while not End_Of_File loop
      declare
         Line  : constant String := Get_Line;
         S1    : Natural := Index (Line, " ");
         S2    : Natural;
         Pos   : Natural := 0;
         Ok_In : Natural := 0;
         Val   : Unsigned_32 := 0;
         Buf   : Byte_Buffer (1 .. Buffer_Size);
         C     : Wire.Cursor;
      begin
         exit when Line'Length = 0;
         if S1 = 0 then
            Put_Line ("PARSE_ERR");
         else
            S2 := Index (Line, " ", S1 + 1);
            Pos   := Natural'Value (Line (Line'First .. S1 - 1));
            Ok_In := Natural'Value (Line (S1 + 1 .. S2 - 1));
            Val   := Hex_Val (Line (S2 + 1 .. Line'Last));
            --  deterministisches Initialmuster
            for I in Buf'Range loop
               Buf (I) := Octet ((I * 7 + 13) mod 256);
            end loop;
            C := Wire.Cursor'(Pos => Wire.Cursor_Pos (Pos),
                              Ok  => (Ok_In /= 0));
            Wire.Put_U24 (Buf, C, Val);
            Put ("pos=" & Ada.Strings.Fixed.Trim (Natural'Image (C.Pos), Ada.Strings.Left));
            Put (" ok=" & (if C.Ok then "1" else "0"));
            Put (" buf=");
            Dump_Bytes (Buf, 12);
            Put_Line ("");
         end if;
      end;
   end loop;
end Oracle_Driver;
