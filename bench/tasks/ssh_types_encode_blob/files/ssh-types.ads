with Ada.Streams;
with Interfaces;

package SSH.Types with SPARK_Mode is
   pragma Pure;
   use Ada.Streams;

   procedure Encode_Uint32 (Value : Interfaces.Unsigned_32;
                            Buffer : in out Stream_Element_Array;
                            Offset : in out Stream_Element_Offset)
   with
     Pre => Buffer'First = 1 and then
            Buffer'Last >= 4 and then
            Buffer'Last <= 100_000 and then
            Offset >= Buffer'First and then
            Offset <= Buffer'Last - 3,
     Post => Offset = Offset'Old + 4;

   procedure Encode_String (Value : String;
                            Buffer : in out Stream_Element_Array;
                            Offset : in out Stream_Element_Offset)
   with
     Pre => Buffer'First = 1 and then
            Buffer'Last >= 4 and then
            Buffer'Last <= 100_000 and then
            Value'Length <= 35000 and then
            Offset >= Buffer'First and then
            Offset <= Buffer'Last - 3 - Stream_Element_Offset (Value'Length),
     Post => Offset = Offset'Old + 4 + Stream_Element_Offset (Value'Length);

   procedure Encode_Blob (Value : Stream_Element_Array;
                           Buffer : in out Stream_Element_Array;
                           Offset : in out Stream_Element_Offset)
   with
     Pre => Buffer'First = 1 and then
            Buffer'Last >= 4 and then
            Buffer'Last <= 100_000 and then
            Value'Length <= 35000 and then
            Offset >= Buffer'First and then
            Offset <= Buffer'Last - 3 - Value'Length,
     Post => Offset = Offset'Old + 4 + Value'Length;

   procedure Encode_Mpint (Value : Ada.Streams.Stream_Element_Array;
                            Buffer : in out Stream_Element_Array;
                            Offset : in out Stream_Element_Offset)
   with
     Pre => Buffer'First = 1 and then
            Buffer'Last >= 5 and then
            Buffer'Last <= 100_000 and then
            Value'Length <= 35000 and then
            Offset >= Buffer'First and then
            Offset <= Buffer'Last - 4 - Value'Length,
     Post => Offset >= Offset'Old + 4 and then
             Offset <= Offset'Old + 5 + Value'Length;

   procedure Decode_Uint32 (Value : out Interfaces.Unsigned_32;
                            Buffer : Stream_Element_Array;
                            Offset : in out Stream_Element_Offset)
   with
     Pre => Buffer'First = 1 and then
            Buffer'Last >= 4 and then
            Buffer'Last <= 100_000 and then
            Offset >= Buffer'First and then
            Offset <= Buffer'Last - 3,
     Post => Offset = Offset'Old + 4;

   procedure Decode_String (Value : out String;
                            Len   : out Natural;
                            Buffer : Stream_Element_Array;
                            Offset : in out Stream_Element_Offset)
   with
     Pre => Value'First = 1 and then
            Buffer'First = 1 and then
            Buffer'Last >= 4 and then
            Buffer'Last <= 100_000 and then
            Offset >= Buffer'First and then
            Offset <= Buffer'Last - 3,
     Post => Offset >= Offset'Old + 4 and then
             Offset <= Offset'Old + 4 + 35000 and then
             Len <= 35000 and then
             Len <= Value'Length;

   --  Copy an already-decoded SSH "string" (a Latin-1 String) into a zero-filled
   --  byte blob.  Shared by the transport shell and the message logic (each of which
   --  previously carried its own byte-identical copy, Copy_String / Copy_Blob).
   procedure Copy_String (Target     : out Stream_Element_Array;
                          Target_Len : out Stream_Element_Count;
                          Source     : String)
   with
     Global => null,
     Pre  => Target'First = 1 and then Source'First = 1
             and then Source'Length <= Target'Length,
     Post => Target_Len = Stream_Element_Count (Source'Length);

end SSH.Types;
