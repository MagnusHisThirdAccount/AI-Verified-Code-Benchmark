--  M13: Familien-Orakel-Treiber für SPARK.Network.TLS.Wire
--       (matrix_tls get_u8/u16/u24/u32, put_u8/u24/u32/u32, skip)
--       put_u24 bleibt bei seinem task-lokalen M12-Treiber.
--
--  Format wie ikev2_wire.ada: "<fn> <pos> <arg>", Buffer 64 Bytes,
--  Initialmuster (I*7+13) mod 256, Epilog-Sonde 1x Get_U8.
--
--  M13-Haertung: Die Verarbeitung pro Vektorzeile ist mit einem
--  Exception-Guard umschlossen. Ein fehlerhafter Kandidat, der eine
--  Constraint-Violation wirft (z.B. Buffer-Overrun bei umgangenem
--  Grenzcheck), erzeugt eine "EXC fn=..."-Zeile statt den gesamten
--  Orakel-Lauf abzuschiessen. EXC-Zeile => sofortiger Mismatch
--  (Zeile fehlt in der Referenz), Lauf laeuft weiter.
with Ada.Strings.Fixed;   use Ada.Strings.Fixed;
with Ada.Text_IO;         use Ada.Text_IO;
with Interfaces;          use Interfaces;
with SPARK.Network.TLS.Types;
use type SPARK.Network.TLS.Types.U32;
with SPARK.Network.TLS.Wire;
use type SPARK.Network.TLS.Wire.U24;

procedure Oracle_Driver is

   Buffer_Size : constant := 64;

   --  Direkte type-Aliase (wire.ads re-exportiert die Types-Subtypen)
   subtype Octet_Type is SPARK.Network.TLS.Types.Octet;
   subtype U16        is SPARK.Network.TLS.Types.U16;
   --  U24 liegt in wire.ads als Subtyp (TLS-3-Octet-Feld, §4)
   subtype U24        is SPARK.Network.TLS.Wire.U24;
   subtype U32        is SPARK.Network.TLS.Types.U32;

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
               when others     => D := 0;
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

   subtype Byte_Buf is SPARK.Network.TLS.Types.Byte_Buffer;

   procedure Dump_Bytes (B : Byte_Buf; N : Natural) is
   begin
      for I in 1 .. N loop
         Put (Hex_Byte (B (I)));
      end loop;
   end Dump_Bytes;

   procedure Put_Hex_N (V : Unsigned_32; N : Natural) is
      Hex : constant String := "0123456789abcdef";
   begin
      for I in 0 .. N - 1 loop
         declare
            Idx : constant Natural :=
              Natural (Shift_Right (V, 4 * (N - 1 - I)) and 16#F#) + 1;
         begin
            Put (Hex (Idx));
         end;
      end loop;
   end Put_Hex_N;

   procedure Fill (B : in out Byte_Buf) is
   begin
      for I in B'Range loop
         B (I) := Octet_Type ((I * 7 + 13) mod 256);
      end loop;
   end Fill;

begin
   while not End_Of_File loop
      declare
         Line  : constant String := Get_Line;
         S1    : constant Natural := Index (Line, " ");
         Fn    : constant String :=
                    (if S1 > 0 then Line (Line'First .. S1 - 1) else "");
         Rest1 : constant String :=
                    (if S1 > 0 and then S1 < Line'Length
                     then Line (S1 + 1 .. Line'Last) else "");
         S2    : constant Natural := Index (Rest1, " ");
         Pos   : constant Natural :=
                    (if S2 > 0
                     then Natural'Value (Rest1 (Rest1'First .. S2 - 1))
                     else (if Rest1 /= ""
                           then Natural'Value (Rest1) else 0));
         Tail2 : constant String :=
                    (if S2 > 0 then Rest1 (S2 + 1 .. Rest1'Last) else "");
         Arg1  : Unsigned_32 :=
                    (if Tail2 /= "" and then
                        (Tail2'Length <= 8 and then
                         (for all I in Tail2'Range =>
                            Tail2 (I) in '0'..'9' | 'a'..'f'))
                     then Hex_Val (Tail2) else 0);
         Len1  : Natural :=
                    (if Tail2 /= "" and then
                        (for all I in Tail2'Range => Tail2 (I) in '0'..'9')
                     then Natural'Value (Tail2) else 0);
         subtype BB is Byte_Buf;
      begin
         exit when Line'Length = 0;
         if Fn = "" or else Pos = 0 then
            Put_Line ("PARSE_ERR");
         else
            --  M13-Haertung: pro Vektor (Kandidat darf crashen)
            begin
               declare
                  Buf : BB (1 .. Buffer_Size);
                  C   : SPARK.Network.TLS.Wire.Cursor;
               begin
                  Fill (Buf);
                  C := SPARK.Network.TLS.Wire.Cursor'
                         (Pos => SPARK.Network.TLS.Wire.Cursor_Pos (Pos),
                          Ok  => True);

                  if Fn = "get_u8" then
                     declare V : Octet_Type; begin
                        SPARK.Network.TLS.Wire.Get_U8 (Buf, C, V);
                        Put ("fn=get_u8 v=" & Hex_Byte (V) & " ");
                     end;
                  elsif Fn = "get_u16" then
                     declare V : U16; begin
                        SPARK.Network.TLS.Wire.Get_U16 (Buf, C, V);
                        Put ("fn=get_u16 v=");
                        Put_Hex_N (Unsigned_32 (V), 4); Put (" ");
                     end;
                  elsif Fn = "get_u24" then
                     declare V : U24; begin
                        SPARK.Network.TLS.Wire.Get_U24 (Buf, C, V);
                        Put ("fn=get_u24 v=");
                        Put_Hex_N (Unsigned_32 (V), 6); Put (" ");
                     end;
                  elsif Fn = "get_u32" then
                     declare V : U32; begin
                        SPARK.Network.TLS.Wire.Get_U32 (Buf, C, V);
                        Put ("fn=get_u32 v=");
                        Put_Hex_N (V, 8); Put (" ");
                     end;
                  elsif Fn = "skip" then
                     SPARK.Network.TLS.Wire.Skip (Buf, C, Len1);
                     Put ("fn=skip ");
                  elsif Fn = "put_u8" then
                     SPARK.Network.TLS.Wire.Put_U8 (Buf, C, Octet_Type (Arg1 and 16#FF#));
                     Put ("fn=put_u8 ");
                  elsif Fn = "put_u24" then
                     SPARK.Network.TLS.Wire.Put_U24 (Buf, C, U24 (Arg1 and 16#FF_FFFF#));
                     Put ("fn=put_u24 ");
                  elsif Fn = "put_u32" then
                     SPARK.Network.TLS.Wire.Put_U32 (Buf, C, Arg1);
                     Put ("fn=put_u32 ");
                  else
                     Put_Line ("UNKNOWN_FN " & Fn);
                     goto Next_Line;
                  end if;

                  --  Epilog-Sonde (1x Get_U8) — Cursor-/Ok-Effekt sichtbar
                  declare V2 : Octet_Type; begin
                     SPARK.Network.TLS.Wire.Get_U8 (Buf, C, V2);
                     Put ("pos=" & Ada.Strings.Fixed.Trim
                            (Natural'Image (C.Pos), Ada.Strings.Left));
                     Put (" ok=" & (if C.Ok then "1" else "0"));
                     Put (" tail=");
                     Dump_Bytes (Buf, 8);
                     Put_Line ("");
                  end;
               end;
            exception
               when others =>
                  --  Kandidat crashte (z.B. Bounds-Verletzung): dokumentieren
                  --  und weitermachen. EXC-Zeile => Mismatch im Vergleich.
                  Put_Line ("EXC fn=" & Fn);
            end;
            <<Next_Line>>
            null;
         end if;
      end;
   end loop;
end Oracle_Driver;
