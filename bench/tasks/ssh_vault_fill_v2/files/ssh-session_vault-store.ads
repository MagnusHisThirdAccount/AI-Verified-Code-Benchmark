with Ada.Streams;
--  =====================================================================
--  SSH.Session_Vault.Store -- the private child that OWNS the raw session keys.
--
--  One package deeper than SSH.Session_Vault's body, so the key bytes (Key_Store)
--  are unnameable even there.  There is NO raw-byte accessor: the only things that
--  leave are ciphertext, plaintext and MACs -- never key material.  It also holds the
--  two running AES-CTR counters (seeded here from the derived IVs, so the IVs never
--  leave either) and performs the per-direction cipher + MAC.
--
--  State is split three ways so each op's data-flow mode is exact: Key_Bytes (read for the
--  crypto value), Presence (read only in preconditions), Counters (the running nonces).
--  =====================================================================

private package SSH.Session_Vault.Store with
   SPARK_Mode     => On,
   Abstract_State => ((Key_Bytes with Part_Of => SSH.Session_Vault.Key_State),
                      (Presence  with Part_Of => SSH.Session_Vault.Key_State),
                      (Counters  with Part_Of => SSH.Session_Vault.Cipher_State)),
   Initializes    => (Key_Bytes, Presence, Counters)
is
   use type Ada.Streams.Stream_Element_Offset;

   Material_Len : constant := 160;   --  IV_C2S|IV_S2C|Key_C2S|Key_S2C|MAC_C2S|MAC_S2C (16+16+32+32+32+32)

   --  Deep ghost meanings (the outer Key_Loaded / Key_Strong relay into these).
   function Loaded return Boolean with Ghost, Global => Presence;
   function Strong return Boolean with Ghost, Global => Key_Bytes;

   --  Non-ghost "keys present and non-degenerate", so the outer Ready guard can be a run-time
   --  check that discharges the cipher's Loaded/Strong preconditions instead of a proof obligation.
   function Provisioned return Boolean with
      Global => (Input => (Key_Bytes, Presence)),
      Post   => Provisioned'Result = (Loaded and then Strong);

   --  Derive the RFC 4253 session keys from the completed key exchange and hold them, and seed each
   --  direction's running counter from its IV.  Its Post supplies the non-degeneracy Strong needs.
   procedure Fill (Shared, Hash, SessID : Byte_Array; K_As_String : Boolean) with
      Global => (Output => (Key_Bytes, Presence, Counters)),
      Pre    => Shared'First = 1 and then Shared'Length = 32
                and then Hash'First = 1 and then Hash'Length = 32
                and then SessID'First = 1 and then SessID'Length = 32,
      Post   => Loaded and then Strong;

   --  Outgoing (server->client) AES-256-CTR step under the hidden S2C key, advancing the S2C
   --  counter.  Decrypt_C2S is the incoming mirror under the client->server key + counter.  CTR is
   --  symmetric, so both are the same primitive over different confined key slices.
   procedure Encrypt_S2C (Cipher : out Byte_Array; Plain : Byte_Array) with
      Global => (Input => Key_Bytes, In_Out => Counters, Proof_In => Presence),
      Pre    => Loaded
                and then Plain'First = Cipher'First and then Plain'Last = Cipher'Last
                and then Plain'Length mod 16 = 0 and then Plain'Length <= 2 ** 24,
      Post   => Cipher'Length = Plain'Length;

   procedure Decrypt_C2S (Plain : out Byte_Array; Cipher : Byte_Array) with
      Global => (Input => Key_Bytes, In_Out => Counters, Proof_In => Presence),
      Pre    => Loaded
                and then Cipher'First = Plain'First and then Cipher'Last = Plain'Last
                and then Cipher'Length mod 16 = 0 and then Cipher'Length <= 2 ** 24,
      Post   => Plain'Length = Cipher'Length;

   --  HMAC-SHA-256 under the hidden per-direction MAC key (RFC 6668).  Returns only the tag.
   function Mac_S2C (Data : Byte_Array) return Byte_Array with
      Global => (Input => Key_Bytes, Proof_In => Presence),
      Pre    => Loaded and then Data'Length <= 2 ** 24,
      Post   => Mac_S2C'Result'First = 1 and then Mac_S2C'Result'Last = 32;

   function Mac_C2S (Data : Byte_Array) return Byte_Array with
      Global => (Input => Key_Bytes, Proof_In => Presence),
      Pre    => Loaded and then Data'Length <= 2 ** 24,
      Post   => Mac_C2S'Result'First = 1 and then Mac_C2S'Result'Last = 32;

   procedure Wipe with
      Global => (Output => (Key_Bytes, Presence, Counters)),
      Post   => not Loaded;

end SSH.Session_Vault.Store;
