with Interfaces; use Interfaces;

package body SPARK.Network.TLS.Wire
  with SPARK_Mode => On
is
   ----------------------------------------------------------------------------
   --  Reading
   ----------------------------------------------------------------------------

   procedure Get_U8 (Buf : Byte_Buffer; C : in out Cursor; V : out Octet) is
   begin
      if C.Ok and then Remaining (Buf, C) >= 1 then
         V := Buf (C.Pos);
         C.Pos := C.Pos + 1;
      else
         V := 0;
         C.Ok := False;
      end if;
   end Get_U8;

   procedure Get_U16 (Buf : Byte_Buffer; C : in out Cursor; V : out U16) is
      P : Cursor_Pos;
   begin
      if C.Ok and then Remaining (Buf, C) >= 2 then
         P := C.Pos;
         V := Shift_Left (U16 (Buf (P)), 8) or U16 (Buf (P + 1));
         C.Pos := C.Pos + 2;
      else
         V := 0;
         C.Ok := False;
      end if;
   end Get_U16;

   procedure Get_U24 (Buf : Byte_Buffer; C : in out Cursor; V : out U24) is
      P : Cursor_Pos;
   begin
      if C.Ok and then Remaining (Buf, C) >= 3 then
         P := C.Pos;
         V := Shift_Left (U32 (Buf (P)),     16) or
              Shift_Left (U32 (Buf (P + 1)),  8) or
                          U32 (Buf (P + 2));
         C.Pos := C.Pos + 3;
      else
         V := 0;
         C.Ok := False;
      end if;
   end Get_U24;

   procedure Get_U32 (Buf : Byte_Buffer; C : in out Cursor; V : out U32) is
      P : Cursor_Pos;
   begin
      if C.Ok and then Remaining (Buf, C) >= 4 then
         P := C.Pos;
         V := Shift_Left (U32 (Buf (P)),     24) or
              Shift_Left (U32 (Buf (P + 1)), 16) or
              Shift_Left (U32 (Buf (P + 2)),  8) or
                          U32 (Buf (P + 3));
         C.Pos := C.Pos + 4;
      else
         V := 0;
         C.Ok := False;
      end if;
   end Get_U32;

   procedure Get_Bytes (Buf : Byte_Buffer; C : in out Cursor;
                        Out_Bytes : out Byte_Buffer)
   is
      P : Cursor_Pos;
   begin
      if C.Ok and then Remaining (Buf, C) >= Out_Bytes'Length then
         P := C.Pos;
         for I in Out_Bytes'Range loop
            Out_Bytes (I) := Buf (P + (I - Out_Bytes'First));
            pragma Loop_Invariant
              (P + (I - Out_Bytes'First) <= Buf'Last);
         end loop;
         C.Pos := C.Pos + Out_Bytes'Length;
      else
         Out_Bytes := (others => 0);
         C.Ok := False;
      end if;
   end Get_Bytes;

   procedure Get_Span (Buf : Byte_Buffer; C : in out Cursor; Len : Natural;
                       First : out Cursor_Pos)
   is
   begin
      if C.Ok and then Remaining (Buf, C) >= Len then
         First := C.Pos;
         C.Pos := C.Pos + Len;
      else
         First := 1;
         C.Ok := False;
      end if;
   end Get_Span;

   procedure Skip (Buf : Byte_Buffer; C : in out Cursor; Len : Natural) is
   begin
      if C.Ok and then Remaining (Buf, C) >= Len then
         C.Pos := C.Pos + Len;
      else
         C.Ok := False;
      end if;
   end Skip;

   ----------------------------------------------------------------------------
   --  Writing
   ----------------------------------------------------------------------------

   procedure Put_U8 (Buf : in out Byte_Buffer; C : in out Cursor; V : Octet) is
   begin
      if C.Ok and then Remaining (Buf, C) >= 1 then
         Buf (C.Pos) := V;
         C.Pos := C.Pos + 1;
      else
         C.Ok := False;
      end if;
   end Put_U8;

   procedure Put_U16 (Buf : in out Byte_Buffer; C : in out Cursor; V : U16) is
      P : Cursor_Pos;
   begin
      if C.Ok and then Remaining (Buf, C) >= 2 then
         P := C.Pos;
         Buf (P)     := Octet (Shift_Right (V, 8));
         Buf (P + 1) := Octet (V and 16#FF#);
         C.Pos := C.Pos + 2;
      else
         C.Ok := False;
      end if;
   end Put_U16;

   procedure Put_U24 (Buf : in out Byte_Buffer; C : in out Cursor; V : U24) is
      P : Cursor_Pos;
   begin
      if C.Ok and then Remaining (Buf, C) >= 3 then
         P := C.Pos;
         Buf (P)     := Octet (Shift_Right (V, 16) and 16#FF#);
         Buf (P + 1) := Octet (Shift_Right (V,  8) and 16#FF#);
         Buf (P + 2) := Octet (V and 16#FF#);
         C.Pos := C.Pos + 3;
      else
         C.Ok := False;
      end if;
   end Put_U24;

   procedure Put_U32 (Buf : in out Byte_Buffer; C : in out Cursor; V : U32) is
      P : Cursor_Pos;
   begin
      if C.Ok and then Remaining (Buf, C) >= 4 then
         P := C.Pos;
         Buf (P)     := Octet (Shift_Right (V, 24) and 16#FF#);
         Buf (P + 1) := Octet (Shift_Right (V, 16) and 16#FF#);
         Buf (P + 2) := Octet (Shift_Right (V,  8) and 16#FF#);
         Buf (P + 3) := Octet (V and 16#FF#);
         C.Pos := C.Pos + 4;
      else
         C.Ok := False;
      end if;
   end Put_U32;

   procedure Put_Bytes (Buf : in out Byte_Buffer; C : in out Cursor;
                        In_Bytes : Byte_Buffer)
   is
      P : Cursor_Pos;
   begin
      if C.Ok and then Remaining (Buf, C) >= In_Bytes'Length then
         P := C.Pos;
         for I in In_Bytes'Range loop
            Buf (P + (I - In_Bytes'First)) := In_Bytes (I);
            pragma Loop_Invariant
              (P + (I - In_Bytes'First) <= Buf'Last);
         end loop;
         C.Pos := C.Pos + In_Bytes'Length;
      else
         C.Ok := False;
      end if;
   end Put_Bytes;

   procedure Poke_U8 (Buf : in out Byte_Buffer; Pos : Positive; V : Octet;
                      Ok : in out Boolean) is
   begin
      if Ok and then Pos <= Buf'Last then
         Buf (Pos) := V;
      else
         Ok := False;
      end if;
   end Poke_U8;

   procedure Poke_U16 (Buf : in out Byte_Buffer; Pos : Positive; V : U16;
                       Ok : in out Boolean) is
   begin
      if Ok and then Pos <= Buf'Last - 1 then
         Buf (Pos)     := Octet (Shift_Right (V, 8));
         Buf (Pos + 1) := Octet (V and 16#FF#);
      else
         Ok := False;
      end if;
   end Poke_U16;

   procedure Poke_U24 (Buf : in out Byte_Buffer; Pos : Positive; V : U24;
                       Ok : in out Boolean) is
   begin
      if Ok and then Pos <= Buf'Last - 2 then
         Buf (Pos)     := Octet (Shift_Right (V, 16) and 16#FF#);
         Buf (Pos + 1) := Octet (Shift_Right (V,  8) and 16#FF#);
         Buf (Pos + 2) := Octet (V and 16#FF#);
      else
         Ok := False;
      end if;
   end Poke_U24;

end SPARK.Network.TLS.Wire;
