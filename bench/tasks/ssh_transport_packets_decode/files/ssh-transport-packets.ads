with Ada.Streams;

package SSH.Transport.Packets with SPARK_Mode => On is
   pragma Pure;
   use type Ada.Streams.Stream_Element_Offset;

   type Decode_Status is
     (Success, Incomplete, Invalid_Length, Invalid_Padding);

   type Binary_Packet is record
      Payload_Length : Natural := 0;
      Padding_Length : Natural := 0;
   end record;

   procedure Decode
     (Data   : Ada.Streams.Stream_Element_Array;
      Packet : out Binary_Packet;
      Status : out Decode_Status)
   with
     Pre  => Data'Length > 0 and then
             Data'Length <= 40000,
     Post => (if Status = Success then
                Ada.Streams.Stream_Element_Count (Packet.Payload_Length) + 5
                  <= Data'Length);

   procedure Encode
     (Payload    : Ada.Streams.Stream_Element_Array;
      Padding    : Ada.Streams.Stream_Element_Array;
      Data       : out Ada.Streams.Stream_Element_Array;
      Last       : out Ada.Streams.Stream_Element_Offset)
   with
     Pre => Payload'Length < 35000
            and then Padding'Length in 4 .. 255
            and then Data'Length >= 5 + Payload'Length + Padding'Length,
     --  Last is the exact framed length (4-byte length + 1-byte pad-count + payload
     --  + padding), so callers can prove the record is block-aligned for the cipher.
     Post => Last = Data'First + 4
                    + Ada.Streams.Stream_Element_Offset (Payload'Length)
                    + Ada.Streams.Stream_Element_Offset (Padding'Length)
             and then Last in Data'First + 4 .. Data'Last;

end SSH.Transport.Packets;
