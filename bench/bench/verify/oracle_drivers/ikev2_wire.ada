--  M13: Familien-Orakel-Treiber für IKEv2.Wire (alle 10 ikev2_wire_*-Tasks)
--
--  stdin: eine Zeile pro Vektor:  <fn> <pos> <arg>
--    fn    : get_u8|get_u16|get_u32|get_span|skip|put_u8|put_u16|put_u32|
--            put_bytes|poke_u8|poke_u16|poke_u32
--    pos   : Cursor-Startposition (1-basiert)
--    arg   : hex-Wert (u8: 2, u16: 4, u32: 8 Ziffern), Hexbytes (put_bytes)
--            oder dezimale Laenge (get_span/skip)
--  Deterministisches Initialmuster im Buffer (M12-konsistent):
--    Buf(I) = (I*7 + 13) mod 256
--  Pro Vektor wird die Zielfunktion ausgefuehrt, danach eine Epilog-Sonde
--  (1x Get_U8), deren Wert + Cursor-Advance + Ok-Flag mit in der Ausgabe
--  landet — Cursor-/Buffer-Effekte sind auch bei "stummen" Funktionen sichtbar.
--  Eine Ausgabezeile pro Vektor:
--    fn=<fn> pos=<n> ok=<0|1> tail=<hex 8 bytes>
--
--  M13-Haertung: Verarbeitung pro Vektorzeile unter Exception-Guard. Ein
--  fehlerhafter Kandidat, der eine Constraint-Violation wirft (z.B.
--  Buffer-Overrun bei umgangenem Grenzcheck), erzeugt eine
--  "EXC fn=..."-Zeile statt den gesamten Orakel-Lauf abzuschiessen.
--  EXC-Zeile => sofortiger Mismatch (Zeile fehlt in der Referenz).
with Ada.Strings.Fixed;   use Ada.Strings.Fixed;
with Ada.Text_IO;         use Ada.Text_IO;
with Interfaces;          use Interfaces;
with IKEv2.Types;         use IKEv2.Types;
with IKEv2.Wire;

procedure Oracle_Driver is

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

   procedure Dump_Bytes (B : Byte_Buffer; N : Natural) is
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

   --  Deterministisches Initialmuster (wie M12-Prototyp)
   procedure Fill (B : in out Byte_Buffer) is
   begin
      for I in B'Range loop
         B (I) := Octet ((I * 7 + 13) mod 256);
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
      begin
         exit when Line'Length = 0;
         if Fn = "" or else Pos = 0 then
            Put_Line ("PARSE_ERR");
         else
            --  M13-Haertung: pro Vektor (Kandidat darf crashen)
            begin
               declare
                  Buf : Byte_Buffer (1 .. Buffer_Size);
                  C   : IKEv2.Wire.Cursor;
               begin
                  Fill (Buf);
                  C := IKEv2.Wire.Cursor'(Pos => IKEv2.Wire.Cursor_Pos (Pos),
                                          Ok  => True);

                  if Fn = "get_u8" then
                     declare V : Octet; begin
                        IKEv2.Wire.Get_U8 (Buf, C, V);
                        Put ("fn=get_u8 v=" & Hex_Byte (V) & " ");
                     end;
                  elsif Fn = "get_u16" then
                     declare V : U16; begin
                        IKEv2.Wire.Get_U16 (Buf, C, V);
                        Put ("fn=get_u16 v=");
                        Put_Hex_N (Unsigned_32 (V), 4); Put (" ");
                     end;
                  elsif Fn = "get_u32" then
                     declare V : U32; begin
                        IKEv2.Wire.Get_U32 (Buf, C, V);
                        Put ("fn=get_u32 v=");
                        Put_Hex_N (V, 8); Put (" ");
                     end;
                  elsif Fn = "get_span" then
                     declare First : IKEv2.Wire.Cursor_Pos; begin
                        IKEv2.Wire.Get_Span (Buf, C, Len1, First);
                        Put ("fn=get_span first=");
                        Put_Hex_N (Unsigned_32 (First), 2); Put (" ");
                     end;
                  elsif Fn = "skip" then
                     IKEv2.Wire.Skip (Buf, C, Len1);
                     Put ("fn=skip ");
                  elsif Fn = "put_u8" then
                     IKEv2.Wire.Put_U8 (Buf, C, Octet (Arg1 and 16#FF#));
                     Put ("fn=put_u8 ");
                  elsif Fn = "put_u16" then
                     IKEv2.Wire.Put_U16 (Buf, C, U16 (Arg1 and 16#FFFF#));
                     Put ("fn=put_u16 ");
                  elsif Fn = "put_u32" then
                     IKEv2.Wire.Put_U32 (Buf, C, Arg1);
                     Put ("fn=put_u32 ");
                  elsif Fn = "put_bytes" then
                     declare
                        N  : constant Natural := Tail2'Length / 2;
                        HB : Byte_Buffer (1 .. Buffer_Size);
                     begin
                        for I in 1 .. N loop
                           HB (I) := Octet (Hex_Val (Tail2 ((I - 1) * 2 + 1 ..
                                                             (I - 1) * 2 + 2)));
                        end loop;
                        IKEv2.Wire.Put_Bytes (Buf, C, HB (1 .. N));
                        Put ("fn=put_bytes ");
                     end;
                  elsif Fn = "poke_u8" or else Fn = "poke_u16"
                        or else Fn = "poke_u32" then
                     declare Ok_Sticky : Boolean := True; begin
                        if Fn = "poke_u8" then
                           IKEv2.Wire.Poke_U8 (Buf, Pos, Octet (Arg1 and 16#FF#), Ok_Sticky);
                        elsif Fn = "poke_u16" then
                           IKEv2.Wire.Poke_U16 (Buf, Pos, U16 (Arg1 and 16#FFFF#), Ok_Sticky);
                        else
                           IKEv2.Wire.Poke_U32 (Buf, Pos, Arg1, Ok_Sticky);
                        end if;
                        C.Ok := Ok_Sticky;
                        C.Pos := Pos;
                        Put ("fn=" & Fn & " ");
                     end;
                  else
                     Put_Line ("UNKNOWN_FN " & Fn);
                     goto Next_Line;
                  end if;

                  --  Epilog-Sonde: ein Get_U8 danach (zeigt Cursor-/Ok-Effekt)
                  declare V2 : Octet; begin
                     IKEv2.Wire.Get_U8 (Buf, C, V2);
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
