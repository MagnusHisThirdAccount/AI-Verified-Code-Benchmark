--  M13: Familien-Orakel-Treiber für SPARK.JSON.Escape (json_escape +
--  json_escape_unescape) und FNV_1A_64 (hashmap_fnv64).
--
--  Zwei Funktionen in EINEM Treiber, weil beide identisches stdin-Protokoll
--  nutzen: Eine Zeile pro Vektor,
--    escape    <hex>       Escape(<Raw>) mit Raw = dekodierte Hexbytes
--    unescape  <hex>       Unescape(<Raw>) mit Raw = escaped Content als Hex
--    fnv       <hex>       Hash(Bytes) mit Bytes = Hexbytes
--  Ausgabe pro Zeile:
--    escape/unescape: ok=<0|1> out=<hex der Ausgabe-Bytes> last=<n>
--    fnv:             h=<hex16>
--  Hex-Encoding vermeidet Whitespace-/Steuerzeichen-Probleme im Diff;
--  Raw'Length <= Max_Text und Buf(1..Max_Pool) werden laut Spec vorgegeben —
--  Treiber waehlt Buf gross genug (Max_Pool aus Package? Wir allocieren fix).
with Ada.Strings.Fixed;   use Ada.Strings.Fixed;
with Ada.Text_IO;         use Ada.Text_IO;
with Interfaces;          use Interfaces;
with SPARK.JSON.Escape;
with FNV_1A_64;

procedure Oracle_Driver is

   --  Konservative Groessen; Max_Text/Max_Pool sind Package-Konstanten der
   --  JSON-Tasks (Pre der Prozeduren). Buffer gross genug fuer Worst Case.
   Buf_Size : constant := 4096;   -- >= Max_Pool laut json_escape-Spec

   subtype Raw_Str  is String (1 .. Buf_Size);

   function Hex_Val_Byte (Hi, Lo : Character) return Interfaces.Unsigned_8 is
      function Nyb (C : Character) return Interfaces.Unsigned_8 is
      begin
         case C is
            when '0' .. '9' => return Interfaces.Unsigned_8
                 (Character'Pos (C) - Character'Pos ('0'));
            when 'a' .. 'f' => return Interfaces.Unsigned_8
                 (Character'Pos (C) - Character'Pos ('a') + 10);
            when 'A' .. 'F' => return Interfaces.Unsigned_8
                 (Character'Pos (C) - Character'Pos ('A') + 10);
            when others     => return 0;
         end case;
      end Nyb;
   begin
      return Interfaces.Shift_Left (Nyb (Hi), 4) or Nyb (Lo);
   end Hex_Val_Byte;

   function Hex_Byte (B : Interfaces.Unsigned_8) return String is
      Hex : constant String := "0123456789abcdef";
   begin
      return (Hex (Natural (Interfaces.Shift_Right (B, 4)) + 1) &
              Hex (Natural (B and 16#0F#) + 1));
   end Hex_Byte;

   procedure Dump (S : String; N : Natural) is
   begin
      for I in 1 .. N loop
         Put (Hex_Byte (Character'Pos (S (I)) mod 256));
      end loop;
   end Dump;

begin
   while not End_Of_File loop
      declare
         Line  : constant String := Get_Line;
         S1    : constant Natural := Index (Line, " ");
         Fn    : constant String :=
                    (if S1 > 0 then Line (Line'First .. S1 - 1) else "");
         HexTxt: constant String :=
                    (if S1 > 0 and then S1 < Line'Length
                     then Line (S1 + 1 .. Line'Last) else "");
         N     : constant Natural := HexTxt'Length / 2;
      begin
         exit when Line'Length = 0;
         if Fn = "" or else HexTxt = "" then
            Put_Line ("PARSE_ERR");
         else
            begin
               if Fn = "fnv" then
                  declare
                     use type FNV_1A_64.Hash_Type;
                     Bytes : FNV_1A_64.Byte_Array (1 .. N);
                     H     : FNV_1A_64.Hash_Type;
                  begin
                     for I in 1 .. N loop
                        Bytes (I) := Interfaces.Unsigned_8
                          (Hex_Val_Byte (HexTxt ((I - 1) * 2 + 1),
                                         HexTxt ((I - 1) * 2 + 2)));
                     end loop;
                     H := FNV_1A_64.Hash (Bytes);
                     Put ("h=");
                     for S in reverse 0 .. 7 loop
                        Put (Hex_Byte
                               (Interfaces.Unsigned_8
                                  (Interfaces.Shift_Right
                                     (Interfaces.Unsigned_64 (H),
                                      8 * S) and 16#FF#)));
                     end loop;
                     Put_Line ("");
                  end;
               elsif Fn = "escape" or else Fn = "unescape" then
                  declare
                     Raw  : Raw_Str;
                     Buf  : Raw_Str;
                     Last : Natural := 0;
                     Ok   : Boolean := False;
                  begin
                     for I in 1 .. N loop
                        Raw (I) := Character'Val
                          (Hex_Val_Byte (HexTxt ((I - 1) * 2 + 1),
                                         HexTxt ((I - 1) * 2 + 2)));
                     end loop;
                     if Fn = "escape" then
                        SPARK.JSON.Escape.Escape
                          (Raw (1 .. N), Buf (1 .. Buf_Size), Last, Ok);
                     else
                        SPARK.JSON.Escape.Unescape
                          (Raw (1 .. N), Buf (1 .. Buf_Size), Last, Ok);
                     end if;
                     Put ("ok=" & (if Ok then "1" else "0")
                          & " last=" & Ada.Strings.Fixed.Trim
                              (Natural'Image (Last), Ada.Strings.Left)
                          & " out=");
                     Dump (Buf, Last);
                     Put_Line ("");
                  end;
               else
                  Put_Line ("UNKNOWN_FN " & Fn);
               end if;
            exception
               when others =>
                  Put_Line ("EXC fn=" & Fn);
            end;
         end if;
      end;
   end loop;
end Oracle_Driver;
