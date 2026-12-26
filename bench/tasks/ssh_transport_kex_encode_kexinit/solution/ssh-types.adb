with Interfaces; use Interfaces;

package body SSH.Types with SPARK_Mode => On is

   procedure Encode_Uint32 (Value : Interfaces.Unsigned_32;
                            Buffer : in out Stream_Element_Array;
                            Offset : in out Stream_Element_Offset) is
      Off : constant Stream_Element_Offset := Offset;
      V   : constant Unsigned_32 := Value;
   begin
      pragma Assert (Off in Buffer'Range);
      pragma Assert (Off + 3 in Buffer'Range);
      
      Buffer (Off)     := Stream_Element (Unsigned_8 (Shift_Right (V, 24) mod 256));
      Buffer (Off + 1) := Stream_Element (Unsigned_8 (Shift_Right (V, 16) mod 256));
      Buffer (Off + 2) := Stream_Element (Unsigned_8 (Shift_Right (V, 8) mod 256));
      Buffer (Off + 3) := Stream_Element (Unsigned_8 (V mod 256));
      Offset := Off + 4;
   end Encode_Uint32;

   procedure Encode_String (Value : String;
                            Buffer : in out Stream_Element_Array;
                            Offset : in out Stream_Element_Offset) is
      Start : constant Stream_Element_Offset := Offset;
   begin
      Encode_Uint32 (Interfaces.Unsigned_32 (Value'Length), Buffer, Offset);
      if Value'Length > 0 then
         for I in Value'Range loop
            pragma Loop_Invariant (Offset = Start + 4 + Stream_Element_Offset (I - Value'First));
            pragma Loop_Invariant (Offset >= Buffer'First);
            pragma Loop_Invariant (Offset <= Buffer'Last - Stream_Element_Offset (Value'Last - I));
            Buffer (Offset) := Stream_Element (Character'Pos (Value (I)));
            Offset := Offset + 1;
         end loop;
      end if;
   end Encode_String;

   procedure Encode_Blob (Value : Stream_Element_Array;
                           Buffer : in out Stream_Element_Array;
                           Offset : in out Stream_Element_Offset) is
      Start : constant Stream_Element_Offset := Offset;
   begin
      Encode_Uint32 (Interfaces.Unsigned_32 (Value'Length), Buffer, Offset);
      if Value'Length > 0 then
         for I in Value'Range loop
            pragma Loop_Invariant (Offset = Start + 4 + (I - Value'First));
            pragma Loop_Invariant (Offset >= Buffer'First);
            pragma Loop_Invariant (Offset <= Buffer'Last - (Value'Last - I));
            Buffer (Offset) := Value (I);
            Offset := Offset + 1;
         end loop;
      end if;
   end Encode_Blob;

   procedure Decode_Uint32 (Value : out Interfaces.Unsigned_32;
                            Buffer : Stream_Element_Array;
                            Offset : in out Stream_Element_Offset) is
      Off : constant Stream_Element_Offset := Offset;
   begin
      Value := Shift_Left (Unsigned_32 (Buffer (Off)), 24) or
               Shift_Left (Unsigned_32 (Buffer (Off + 1)), 16) or
               Shift_Left (Unsigned_32 (Buffer (Off + 2)), 8) or
               Unsigned_32 (Buffer (Off + 3));
      Offset := Off + 4;
   end Decode_Uint32;

   procedure Decode_String (Value : out String;
                            Len   : out Natural;
                            Buffer : Stream_Element_Array;
                            Offset : in out Stream_Element_Offset) is
      U32_Len      : Unsigned_32;
      Start_Offset : constant Stream_Element_Offset := Offset;
      Available    : Stream_Element_Count;
   begin
      Len := 0;
      Value := (others => ' ');

      Decode_Uint32 (U32_Len, Buffer, Offset);

      -- After Decode_Uint32, Offset = Start_Offset + 4
      if Offset > Buffer'Last then
         Available := 0;
      else
         Available := Buffer'Last - Offset + 1;
      end if;

      if U32_Len > 35000 or else
         Stream_Element_Count (U32_Len) > Available
      then
         return;
      end if;

      Len := Natural (U32_Len);
      if Len > Value'Length then
         Len := Value'Length;
      end if;
      
      if Len > 0 then
         for J in 1 .. Len loop
            pragma Loop_Invariant (Offset + Stream_Element_Offset (J - 1) <= Buffer'Last);
            pragma Loop_Invariant (Value'First + (J - 1) <= Value'Last);
            Value (Value'First + (J - 1)) :=
              Character'Val (Buffer (Offset + Stream_Element_Offset (J - 1)));
         end loop;
      end if;

      Offset := Start_Offset + 4 + Stream_Element_Offset (U32_Len);
   end Decode_String;

   procedure Encode_Mpint (Value : Ada.Streams.Stream_Element_Array;
                            Buffer : in out Stream_Element_Array;
                            Offset : in out Stream_Element_Offset) is
      use Ada.Streams;
      First_Non_Zero : Stream_Element_Offset;
   begin
      if Value'Length = 0 then
         Encode_Uint32 (0, Buffer, Offset);
         return;
      end if;

      First_Non_Zero := Value'First;
      while First_Non_Zero < Value'Last and then Value (First_Non_Zero) = 0 loop
         pragma Loop_Invariant (First_Non_Zero >= Value'First and First_Non_Zero < Value'Last);
         pragma Loop_Variant (Increases => First_Non_Zero);
         First_Non_Zero := First_Non_Zero + 1;
      end loop;
      
      if Value (First_Non_Zero) = 0 then
         Encode_Uint32 (0, Buffer, Offset);
         return;
      end if;

      declare
         V_First : constant Stream_Element_Offset := First_Non_Zero;
         V_Last  : constant Stream_Element_Offset := Value'Last;
         V_Len   : constant Stream_Element_Count := Stream_Element_Count (V_Last - V_First) + 1;
         
         Extra_Zero : constant Boolean := (Value (V_First) and 16#80#) /= 0;
         Len_Val : constant Interfaces.Unsigned_32 := Interfaces.Unsigned_32 (V_Len) + (if Extra_Zero then 1 else 0);
         Start : constant Stream_Element_Offset := Offset;
      begin
         Encode_Uint32 (Len_Val, Buffer, Offset);
         if Extra_Zero then
            Buffer (Offset) := 0;
            Offset := Offset + 1;
         end if;
         for I in V_First .. V_Last loop
            pragma Loop_Invariant (Offset >= Buffer'First and then Offset <= Buffer'Last);
            pragma Loop_Invariant (Offset = Start + 4 + (if Extra_Zero then 1 else 0) + (I - V_First));
            Buffer (Offset) := Value (I);
            Offset := Offset + 1;
         end loop;
      end;
   end Encode_Mpint;

   procedure Copy_String (Target     : out Stream_Element_Array;
                          Target_Len : out Stream_Element_Count;
                          Source     : String)
   is
   begin
      Target := (others => 0);
      for I in 1 .. Source'Length loop
         pragma Loop_Invariant (Stream_Element_Offset (I) <= Target'Last);
         Target (Stream_Element_Offset (I)) :=
           Stream_Element (Character'Pos (Source (I)));
      end loop;
      Target_Len := Stream_Element_Count (Source'Length);
   end Copy_String;

end SSH.Types;
