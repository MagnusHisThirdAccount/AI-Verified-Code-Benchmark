with Ada.Streams;
with SSH.Types;
with SSH.Transport.Handshake;

package SSH.Transport.Key_Derivation with SPARK_Mode => On is
   use type Ada.Streams.Stream_Element_Offset;

   -- RFC 4253 Section 7.2
   -- K1 = HASH(K || H || "A" || session_id)
   -- K2 = HASH(K || H || "B" || session_id)
   -- K3 = HASH(K || H || "C" || session_id)
   -- K4 = HASH(K || H || "D" || session_id)
   -- K5 = HASH(K || H || "E" || session_id)
   -- K6 = HASH(K || H || "F" || session_id)

   type Session_Keys is record
      IV_C2S    : Ada.Streams.Stream_Element_Array (1 .. 16);
      IV_S2C    : Ada.Streams.Stream_Element_Array (1 .. 16);
      Key_C2S   : Ada.Streams.Stream_Element_Array (1 .. 32);
      Key_S2C   : Ada.Streams.Stream_Element_Array (1 .. 32);
      MAC_C2S   : Ada.Streams.Stream_Element_Array (1 .. 32);
      MAC_S2C   : Ada.Streams.Stream_Element_Array (1 .. 32);
      --  Running AES-CTR counters (server->client / client->server); each starts
      --  at the corresponding IV and advances one block per encrypted block.
      Ctr_S2C   : Ada.Streams.Stream_Element_Array (1 .. 16);
      Ctr_C2S   : Ada.Streams.Stream_Element_Array (1 .. 16);
   end record;

   procedure Derive_Session_Keys (K           : Ada.Streams.Stream_Element_Array;
                                  H           : Ada.Streams.Stream_Element_Array;
                                  Session_ID  : Ada.Streams.Stream_Element_Array;
                                  K_As_String : Boolean;
                                  Keys        : out Session_Keys)
   with
     Pre => K'First = 1 and then
            K'Length = 32 and then
            H'First = 1 and then
            H'Length = 32 and then
            Session_ID'First = 1 and then
            Session_ID'Length = 32;


   procedure Compute_Exchange_Hash (Data : SSH.Transport.Handshake.Handshake_Data;
                                    Hash : out Ada.Streams.Stream_Element_Array)
   with
     Pre => Hash'First = 1 and then
            Hash'Length = 32;

   --  Session-vault helper: derive the session keys and flatten them into
   --  Raw = IV_C2S | IV_S2C | Key_C2S | Key_S2C | MAC_C2S | MAC_S2C (160 bytes), the layout the
   --  vault's Key_Store holds.  The vault calls this and keeps the result; the key bytes surface
   --  only transiently here and then live only inside the vault.
   procedure Vault_KDF
     (Shared : Ada.Streams.Stream_Element_Array;
      Hash   : Ada.Streams.Stream_Element_Array;
      SessID : Ada.Streams.Stream_Element_Array;
      K_As_String : Boolean;
      Raw    : out Ada.Streams.Stream_Element_Array)
   with
     Global => null,
     Pre    => Shared'First = 1 and then Shared'Length = 32
               and then Hash'First = 1 and then Hash'Length = 32
               and then SessID'First = 1 and then SessID'Length = 32
               and then Raw'Length = 160;

end SSH.Transport.Key_Derivation;
