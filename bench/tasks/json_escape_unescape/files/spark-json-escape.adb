package body SPARK.JSON.Escape
  with SPARK_Mode => On
is
   --  Append the octet V (0 .. 255) to Buf; sticky Ok on overflow.
   procedure Emit (Buf : in out String; P : in out Natural; V : Natural;
                   Ok : in out Boolean)
     with Pre  => Buf'First = 1 and then V <= 255 and then P <= Buf'Last,
          Post => P <= Buf'Last and then P >= P'Old
   is
   begin
      if Ok and then P < Buf'Last then
         Buf (P + 1) := Character'Val (V);
         P := P + 1;
      else
         Ok := False;
      end if;
   end Emit;

   procedure Emit_Ch (Buf : in out String; P : in out Natural; C : Character;
                      Ok : in out Boolean)
     with Pre  => Buf'First = 1 and then P <= Buf'Last,
          Post => P <= Buf'Last and then P >= P'Old
   is
   begin
      Emit (Buf, P, Character'Pos (C), Ok);
   end Emit_Ch;

   function Hex_Digit (N : Natural) return Character
     with Pre => N <= 15
   is
   begin
      if N < 10 then
         return Character'Val (Character'Pos ('0') + N);
      else
         return Character'Val (Character'Pos ('a') + (N - 10));
      end if;
   end Hex_Digit;

   function Hex_Val (C : Character) return Natural is
     (case C is
        when '0' .. '9' => Character'Pos (C) - Character'Pos ('0'),
        when 'a' .. 'f' => Character'Pos (C) - Character'Pos ('a') + 10,
        when 'A' .. 'F' => Character'Pos (C) - Character'Pos ('A') + 10,
        when others     => 0)
     with Post => Hex_Val'Result <= 15;

   --  Encode a Unicode code point as UTF-8 (RFC 3629) into Buf.
   procedure Emit_CP (Buf : in out String; P : in out Natural; CP : Natural;
                      Ok : in out Boolean)
     with Pre  => Buf'First = 1 and then P <= Buf'Last and then CP <= 16#10FFFF#,
          Post => P <= Buf'Last and then P >= P'Old
   is
   begin
      if CP < 16#80# then
         Emit (Buf, P, CP, Ok);
      elsif CP < 16#800# then
         Emit (Buf, P, 16#C0# + CP / 64, Ok);
         Emit (Buf, P, 16#80# + CP mod 64, Ok);
      elsif CP < 16#1_0000# then
         Emit (Buf, P, 16#E0# + CP / 4096, Ok);
         Emit (Buf, P, 16#80# + (CP / 64) mod 64, Ok);
         Emit (Buf, P, 16#80# + CP mod 64, Ok);
      else
         Emit (Buf, P, 16#F0# + CP / 262_144, Ok);
         Emit (Buf, P, 16#80# + (CP / 4096) mod 64, Ok);
         Emit (Buf, P, 16#80# + (CP / 64) mod 64, Ok);
         Emit (Buf, P, 16#80# + CP mod 64, Ok);
      end if;
   end Emit_CP;

   ---------------------------------------------------------------------------

   procedure Escape
     (Raw : String; Buf : out String; Last : out Natural; Ok : out Boolean)
   is
      P : Natural := 0;
   begin
      Buf := (others => ' ');
      Ok  := True;
      for I in Raw'Range loop
         pragma Loop_Invariant (P <= Buf'Last);
         declare
            C  : constant Character := Raw (I);
            Cp : constant Natural := Character'Pos (C);
         begin
            case C is
               when '"'  => Emit_Ch (Buf, P, '\', Ok); Emit_Ch (Buf, P, '"', Ok);
               when '\'  => Emit_Ch (Buf, P, '\', Ok); Emit_Ch (Buf, P, '\', Ok);
               when Character'Val (8)  =>
                  Emit_Ch (Buf, P, '\', Ok); Emit_Ch (Buf, P, 'b', Ok);
               when Character'Val (12) =>
                  Emit_Ch (Buf, P, '\', Ok); Emit_Ch (Buf, P, 'f', Ok);
               when Character'Val (10) =>
                  Emit_Ch (Buf, P, '\', Ok); Emit_Ch (Buf, P, 'n', Ok);
               when Character'Val (13) =>
                  Emit_Ch (Buf, P, '\', Ok); Emit_Ch (Buf, P, 'r', Ok);
               when Character'Val (9)  =>
                  Emit_Ch (Buf, P, '\', Ok); Emit_Ch (Buf, P, 't', Ok);
               when others =>
                  if Cp < 32 then
                     Emit_Ch (Buf, P, '\', Ok);
                     Emit_Ch (Buf, P, 'u', Ok);
                     Emit_Ch (Buf, P, '0', Ok);
                     Emit_Ch (Buf, P, '0', Ok);
                     Emit_Ch (Buf, P, Hex_Digit (Cp / 16), Ok);
                     Emit_Ch (Buf, P, Hex_Digit (Cp mod 16), Ok);
                  else
                     Emit (Buf, P, Cp, Ok);
                  end if;
            end case;
         end;
      end loop;
      Last := P;
   end Escape;

   ---------------------------------------------------------------------------

   procedure Unescape
     (Raw : String; Buf : out String; Last : out Natural; Ok : out Boolean)
   is

   begin
      null;
   end Unescape;

end SPARK.JSON.Escape;
