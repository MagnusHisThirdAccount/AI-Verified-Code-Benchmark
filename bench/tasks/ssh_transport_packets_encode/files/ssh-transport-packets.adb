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

   begin
      null;
   end Encode;

end SSH.Transport.Packets;
