with Ada.Streams;
with Interfaces;
with SSH.Crypto;
with SSH.Types;

package body SSH.Transport.Key_Derivation with SPARK_Mode => On is

   use Ada.Streams;
   use SSH.Types;

   procedure Compute_Exchange_Hash
     (Data : SSH.Transport.Handshake.Handshake_Data;
      Hash : out Ada.Streams.Stream_Element_Array)
   is
      Buffer : Stream_Element_Array (1 .. 20000) := (others => 0);
      Offset : Stream_Element_Offset := 1;
   begin
      if Data.V_C_Len <= 1024 and then Data.V_S_Len <= 1024 and then
         Data.I_C_Len <= 2048 and then Data.I_S_Len <= 2048 and then
         Data.K_S_Len <= 2048 and then Data.Q_C_Len <= 2048 and then
         Data.Q_S_Len <= 2048 and then Data.K_Len <= 2048
      then
         Encode_Blob (Data.V_C (1 .. Data.V_C_Len), Buffer, Offset);
         Encode_Blob (Data.V_S (1 .. Data.V_S_Len), Buffer, Offset);
         Encode_Blob (Data.I_C (1 .. Data.I_C_Len), Buffer, Offset);
         Encode_Blob (Data.I_S (1 .. Data.I_S_Len), Buffer, Offset);
         Encode_Blob (Data.K_S (1 .. Data.K_S_Len), Buffer, Offset);
         Encode_Blob (Data.Q_C (1 .. Data.Q_C_Len), Buffer, Offset);
         Encode_Blob (Data.Q_S (1 .. Data.Q_S_Len), Buffer, Offset);
         --  Hybrid K is a hash output encoded as an SSH string; classical K is
         --  the raw ECDH secret encoded as an mpint.
         if Data.K_As_String then
            Encode_Blob (Data.K (1 .. Data.K_Len), Buffer, Offset);
         else
            Encode_Mpint (Data.K (1 .. Data.K_Len), Buffer, Offset);
         end if;

         Hash := SSH.Crypto.SHA256 (Buffer (1 .. Offset - 1));
      else
         Hash := (others => 0);
      end if;
   end Compute_Exchange_Hash;

   procedure Derive_Session_Keys
     (K           : Stream_Element_Array;
      H           : Ada.Streams.Stream_Element_Array;
      Session_ID  : Ada.Streams.Stream_Element_Array;
      K_As_String : Boolean;
      Keys        : out Session_Keys)
   is
      function Derive (Char : Character; Target_Len : Stream_Element_Count)
                       return Stream_Element_Array
      with
        Pre  => Target_Len <= 32
                and then H'Length = 32
                and then Session_ID'Length = 32,
        Post => Derive'Result'Length = Target_Len
      is
         Buffer : Stream_Element_Array (1 .. 1024) := (others => 0);
         Len    : Stream_Element_Offset := 1;
         Digest : SSH.Crypto.Digest_32;
      begin
         if K'Length <= 512 then
            --  RFC 4253 s7.2: HASH(K || H || "X" || session_id).  Hybrid K is a
            --  hash output encoded as an SSH string; classical K is an mpint.
            if K_As_String then
               Encode_Blob (K, Buffer, Len);
            else
               Encode_Mpint (K, Buffer, Len);
            end if;
            Buffer (Len .. Len + 31) := H;
            Len := Len + 32;
            Buffer (Len) := Stream_Element (Character'Pos (Char));
            Len := Len + 1;
            Buffer (Len .. Len + 31) := Session_ID;
            Len := Len + 32;

            Digest := SSH.Crypto.SHA256 (Buffer (1 .. Len - 1));
            return Digest (1 .. Target_Len);
         else
            return (1 .. Target_Len => 0);
         end if;
      end Derive;
   begin
      Keys.IV_C2S  := Derive ('A', 16);
      Keys.IV_S2C  := Derive ('B', 16);
      Keys.Key_C2S := Derive ('C', 32);
      Keys.Key_S2C := Derive ('D', 32);
      Keys.MAC_C2S := Derive ('E', 32);
      Keys.MAC_S2C := Derive ('F', 32);
      --  Counters start at the direction IVs (CTR initial counter block).
      Keys.Ctr_S2C := Keys.IV_S2C;
      Keys.Ctr_C2S := Keys.IV_C2S;
   end Derive_Session_Keys;

   procedure Vault_KDF
     (Shared : Stream_Element_Array; Hash : Stream_Element_Array; SessID : Stream_Element_Array;
      K_As_String : Boolean; Raw : out Stream_Element_Array)
   is
      SK : Session_Keys;
      B  : constant Stream_Element_Offset := Raw'First;
   begin
      Raw := (others => 0);   --  fully initialise before the slice-wise fill below
      Derive_Session_Keys (Shared, Hash, SessID, K_As_String, SK);
      Raw (B ..       B + 15)  := SK.IV_C2S;
      Raw (B + 16 ..  B + 31)  := SK.IV_S2C;
      Raw (B + 32 ..  B + 63)  := SK.Key_C2S;
      Raw (B + 64 ..  B + 95)  := SK.Key_S2C;   --  Key_S2C at bytes 65..96 (the vault's cipher slice)
      Raw (B + 96 ..  B + 127) := SK.MAC_C2S;
      Raw (B + 128 .. B + 159) := SK.MAC_S2C;
   end Vault_KDF;

end SSH.Transport.Key_Derivation;
