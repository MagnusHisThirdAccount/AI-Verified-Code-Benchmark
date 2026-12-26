with Ada.Streams;
with SSH.Types;

package SSH.Transport.KEX with SPARK_Mode is
   pragma Pure;
   use Ada.Streams;

   type Algorithms is record
      --  KEX is wide enough to hold a full client name-list so the negotiated
      --  algorithm can be selected from it (clients list many KEX methods).
      KEX             : String (1 .. 512);
      KEX_Len         : Natural := 0;
      Host_Key        : String (1 .. 64);
      Host_Key_Len    : Natural := 0;
      Cipher_C2S      : String (1 .. 64);
      Cipher_C2S_Len  : Natural := 0;
      Cipher_S2C      : String (1 .. 64);
      Cipher_S2C_Len  : Natural := 0;
      MAC_C2S         : String (1 .. 64);
      MAC_C2S_Len     : Natural := 0;
      MAC_S2C         : String (1 .. 64);
      MAC_S2C_Len     : Natural := 0;
   end record;

   --  A blank Algorithms (all name fields spaces, all lengths 0).
   function Empty_Algorithms return Algorithms with Global => null;

   procedure Encode_KEXINIT (Cookie  : Ada.Streams.Stream_Element_Array;
                             Payload : out Ada.Streams.Stream_Element_Array;
                             Last    : out Ada.Streams.Stream_Element_Offset)
   with
     Pre => Cookie'Length = 16 and then
            Payload'First = 1 and then
            Payload'Length >= 2048 and then
            Payload'Last <= 100_000,
     Post => Last in Payload'First .. Payload'Last;

   procedure Negotiate (Client_Payload : Ada.Streams.Stream_Element_Array;
                        Result         : out Algorithms)
   with
     Pre => Client_Payload'First = 1 and then
            Client_Payload'Length >= 17 and then
            Client_Payload'Length <= 35004 and then
            Client_Payload'Last < Stream_Element_Offset'Last - 5;

end SSH.Transport.KEX;
