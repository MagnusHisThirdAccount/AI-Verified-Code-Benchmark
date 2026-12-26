with Ada.Streams;
with Interfaces; use Interfaces;

package body SSH.Transport.Packets with SPARK_Mode => On is

   procedure Decode
     (Data   : Ada.Streams.Stream_Element_Array;
      Packet : out Binary_Packet;
      Status : out Decode_Status)
   is
      use Ada.Streams;
      Packet_Length : Stream_Element_Count;
      Padding_Length : Stream_Element_Count;
      L0, L1, L2, L3 : Unsigned_32;
      U32_Len : Unsigned_32;
   begin
      Packet := (others => <>);
      
      if Data'Length < 5 then
         Status := Incomplete;
         return;
      end if;
      pragma Assert (Data'Last >= Data'First + 4);

      --  Read packet_length (4 bytes, big-endian)
      L0 := Unsigned_32 (Data (Data'First));
      L1 := Unsigned_32 (Data (Data'First + 1));
      L2 := Unsigned_32 (Data (Data'First + 2));
      L3 := Unsigned_32 (Data (Data'First + 3));

      U32_Len := Shift_Left (L0, 24) or Shift_Left (L1, 16) or Shift_Left (L2, 8) or L3;

      if U32_Len > 35000 then -- Reasonable limit for now
         Status := Invalid_Length;
         return;
      end if;
      
      -- U32_Len is at most 35000, which definitely fits in Stream_Element_Count
      Packet_Length := Stream_Element_Count (U32_Len);

      if Stream_Element_Count (Data'Length) < Packet_Length + 4 then
         Status := Incomplete;
         return;
      end if;
      
      pragma Assert (Data'Length >= Packet_Length + 4);

      Padding_Length := Stream_Element_Count (Data (Data'First + 4));

      if Padding_Length < 4 or else Padding_Length > Packet_Length - 1 then
         Status := Invalid_Padding;
         return;
      end if;

      Packet.Payload_Length := Natural (Packet_Length - Padding_Length - 1);
      Packet.Padding_Length := Natural (Padding_Length);
      Status := Success;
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
