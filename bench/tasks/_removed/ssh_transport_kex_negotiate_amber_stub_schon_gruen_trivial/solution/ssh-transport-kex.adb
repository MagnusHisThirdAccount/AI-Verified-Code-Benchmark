with Ada.Streams;
with Interfaces;
with SSH.Types;

package body SSH.Transport.KEX with SPARK_Mode => On is

   use Ada.Streams;
   use type Ada.Streams.Stream_Element_Offset;

   procedure Encode_KEXINIT (Cookie : Stream_Element_Array;
                             Payload : out Stream_Element_Array;
                             Last : out Stream_Element_Offset) is
      Offset : Stream_Element_Offset := Payload'First;
   begin
      Payload := (others => 0);
      Last := Payload'First;
      if Payload'Length < 17 then
         return;
      end if;
      
      Payload (Offset) := 20; -- MSG_KEXINIT
      Offset := Offset + 1;
      
      if Cookie'Length = 16 then
         Payload (Offset .. Offset + 15) := Cookie;
         Offset := Offset + 16;
      else
         Payload (Offset .. Offset + 15) := (others => 0);
         Offset := Offset + 16;
      end if;

      if Offset <= Payload'Last - 100 then
         SSH.Types.Encode_String
           ("mlkem768x25519-sha256,curve25519-sha256", Payload, Offset);
         SSH.Types.Encode_String ("ssh-ed25519", Payload, Offset);
         --  Advertise only the cipher we actually implement (32-byte key), so
         --  negotiation can never select aes128-ctr and mismatch the key length.
         SSH.Types.Encode_String ("aes256-ctr", Payload, Offset);
         SSH.Types.Encode_String ("aes256-ctr", Payload, Offset);
         SSH.Types.Encode_String ("hmac-sha2-256", Payload, Offset);
         SSH.Types.Encode_String ("hmac-sha2-256", Payload, Offset);
         SSH.Types.Encode_String ("none", Payload, Offset);
         SSH.Types.Encode_String ("none", Payload, Offset);
         SSH.Types.Encode_String ("", Payload, Offset);
         SSH.Types.Encode_String ("", Payload, Offset);

         if Offset <= Payload'Last - 4 then
            Payload (Offset) := 0; -- first_kex_packet_follows
            Offset := Offset + 1;
            SSH.Types.Encode_Uint32 (0, Payload, Offset); -- reserved
         end if;
      end if;

      Last := Offset - 1;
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
