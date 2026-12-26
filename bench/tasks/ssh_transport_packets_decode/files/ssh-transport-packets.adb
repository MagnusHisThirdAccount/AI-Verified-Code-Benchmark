with Ada.Streams;
with Interfaces; use Interfaces;

package body SSH.Transport.Packets with SPARK_Mode => On is

   procedure Decode
     (Data   : Ada.Streams.Stream_Element_Array;
      Packet : out Binary_Packet;
      Status : out Decode_Status)
   is

   begin
      null;
   end Decode;

   procedure Encode
     (Payload    : Ada.Streams.Stream_Element_Array;
      Padding    : Ada.Streams.Stream_Element_Array;
      Data       : out Ada.Streams.Stream_Element_Array;
      Last       : out Ada.Streams.Stream_Element_Offset)
   is
      use Ada.Streams;
      Packet_Length : constant Stream_Element_Count :=
        1 + Payload'Length + Padding'Length;
      
      End_Index : constant Stream_Element_Offset :=
        Data'First + 4 + Stream_Element_Offset (Payload'Length) + Stream_Element_Offset (Padding'Length);
      
      U32_Len : constant Unsigned_32 := Unsigned_32 (Packet_Length);
   begin
      -- Fully initialize Data to satisfy SPARK
      Data := (others => 0);
      
      Data (Data'First)     := Stream_Element (Shift_Right (U32_Len, 24));
      Data (Data'First + 1) := Stream_Element (Shift_Right (U32_Len, 16) and 16#FF#);
      Data (Data'First + 2) := Stream_Element (Shift_Right (U32_Len, 8) and 16#FF#);
      Data (Data'First + 3) := Stream_Element (U32_Len and 16#FF#);
      Data (Data'First + 4) := Stream_Element (Padding'Length);

      Data (Data'First + 5 .. Data'First + 4 + Stream_Element_Offset (Payload'Length)) := Payload;
      Data (Data'First + 5 + Stream_Element_Offset (Payload'Length) .. End_Index) := Padding;

      Last := End_Index;
   end Encode;

end SSH.Transport.Packets;
