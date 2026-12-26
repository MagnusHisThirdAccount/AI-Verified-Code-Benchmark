with Ada.Streams;
with Interfaces;
with SSH.Types;

package body SSH.Transport.KEX with SPARK_Mode => On is

   use Ada.Streams;
   use type Ada.Streams.Stream_Element_Offset;

   procedure Encode_KEXINIT (Cookie : Stream_Element_Array;
                             Payload : out Stream_Element_Array;
                             Last : out Stream_Element_Offset) is

   begin
      null;
   end Encode_KEXINIT;

   procedure Negotiate (Client_Payload : Stream_Element_Array;
                        Result : out Algorithms) is
      use type Interfaces.Unsigned_32;
      Offset : Stream_Element_Offset := Client_Payload'First + 1;
      Buffer : String (1 .. 512);
      Len    : Natural := 0;
   begin
      Result := (KEX            => (others => ' '), KEX_Len        => 0,
                 Host_Key       => (others => ' '), Host_Key_Len   => 0,
                 Cipher_C2S     => (others => ' '), Cipher_C2S_Len => 0,
                 Cipher_S2C     => (others => ' '), Cipher_S2C_Len => 0,
                 MAC_C2S        => (others => ' '), MAC_C2S_Len    => 0,
                 MAC_S2C        => (others => ' '), MAC_S2C_Len    => 0);

      if Client_Payload'Length < 17 then
         return;
      end if;
      
      Offset := Offset + 16; -- skip cookie

      if Offset <= Client_Payload'Last - 3 then
         SSH.Types.Decode_String (Buffer, Len, Client_Payload, Offset);
         if Len > 0 and Len <= 512 then
            Result.KEX (1 .. Len) := Buffer (1 .. Len);
            Result.KEX_Len := Len;
         end if;
      end if;

      if Offset <= Client_Payload'Last - 3 then
         SSH.Types.Decode_String (Buffer, Len, Client_Payload, Offset);
         if Len > 0 and Len <= 64 then
            Result.Host_Key (1 .. Len) := Buffer (1 .. Len);
            Result.Host_Key_Len := Len;
         end if;
      end if;

      if Offset <= Client_Payload'Last - 3 then
         SSH.Types.Decode_String (Buffer, Len, Client_Payload, Offset);
         if Len > 0 and Len <= 64 then
            Result.Cipher_C2S (1 .. Len) := Buffer (1 .. Len);
            Result.Cipher_C2S_Len := Len;
         end if;
      end if;

      if Offset <= Client_Payload'Last - 3 then
         SSH.Types.Decode_String (Buffer, Len, Client_Payload, Offset);
         if Len > 0 and Len <= 64 then
            Result.Cipher_S2C (1 .. Len) := Buffer (1 .. Len);
            Result.Cipher_S2C_Len := Len;
         end if;
      end if;

      if Offset <= Client_Payload'Last - 3 then
         SSH.Types.Decode_String (Buffer, Len, Client_Payload, Offset);
         if Len > 0 and Len <= 64 then
            Result.MAC_C2S (1 .. Len) := Buffer (1 .. Len);
            Result.MAC_C2S_Len := Len;
         end if;
      end if;

      if Offset <= Client_Payload'Last - 3 then
         SSH.Types.Decode_String (Buffer, Len, Client_Payload, Offset);
         if Len > 0 and Len <= 64 then
            Result.MAC_S2C (1 .. Len) := Buffer (1 .. Len);
            Result.MAC_S2C_Len := Len;
         end if;
      end if;

   end Negotiate;

   function Empty_Algorithms return Algorithms is
   begin
      return
        (KEX            => [others => ' '], KEX_Len        => 0,
         Host_Key       => [others => ' '], Host_Key_Len   => 0,
         Cipher_C2S     => [others => ' '], Cipher_C2S_Len => 0,
         Cipher_S2C     => [others => ' '], Cipher_S2C_Len => 0,
         MAC_C2S        => [others => ' '], MAC_C2S_Len    => 0,
         MAC_S2C        => [others => ' '], MAC_S2C_Len    => 0);
   end Empty_Algorithms;

end SSH.Transport.KEX;
