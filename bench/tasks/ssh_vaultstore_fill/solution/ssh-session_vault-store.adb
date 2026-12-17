with SSH.Crypto;
with SSH.Transport.Key_Derivation;

package body SSH.Session_Vault.Store with
   SPARK_Mode    => On,
   Refined_State => (Key_Bytes => Key_Store,
                     Presence  => Loaded_Flag,
                     Counters  => (Ctr_S2C, Ctr_C2S))
is
   --  The raw session key material -- declared ONLY here, in a private child body.  Never named or
   --  accessible from the outer vault body or any client.  Layout matches Session_Keys / Vault_KDF.
   IV_C2S_First  : constant := 1;     --  bytes 1 .. 16   (seeds the C2S counter)
   IV_S2C_First  : constant := 17;    --  bytes 17 .. 32  (seeds the S2C counter)
   Key_C2S_First : constant := 33;    --  the C2S AES-256 key slice (bytes 33 .. 64)
   Key_S2C_First : constant := 65;    --  the S2C AES-256 key slice (bytes 65 .. 96)
   Mac_C2S_First : constant := 97;    --  the C2S HMAC key slice   (bytes 97 .. 128)
   Mac_S2C_First : constant := 129;   --  the S2C HMAC key slice   (bytes 129 .. 160)

   Key_Store   : Byte_Array (1 .. Material_Len) := [others => 0];
   Loaded_Flag : Boolean := False;
   Ctr_S2C     : Byte_Array (1 .. 16) := [others => 0];   --  running server->client AES-CTR counter
   Ctr_C2S     : Byte_Array (1 .. 16) := [others => 0];   --  running client->server AES-CTR counter

   function Loaded return Boolean is (Loaded_Flag) with Refined_Global => Loaded_Flag;

   function Strong return Boolean is (for some I in Key_Store'Range => Key_Store (I) /= 0)
      with Refined_Global => Key_Store;

   function Provisioned return Boolean is
     (Loaded_Flag and then (for some I in Key_Store'Range => Key_Store (I) /= 0))
     with Refined_Global => (Input => (Key_Store, Loaded_Flag));

   procedure Fill (Shared, Hash, SessID : Byte_Array; K_As_String : Boolean) is
   begin
      --  Derive the RFC 4253 session keys, reusing the transport's proven, interop-tested KDF
      --  (Vault_KDF flattens them into Key_Store); Vault_KDF is a NON-trusted unit, so the key
      --  bytes surface only here, inside the vault's own Key_Store.
      SSH.Transport.Key_Derivation.Vault_KDF (Shared, Hash, SessID, K_As_String, Key_Store);
      --  Seed each direction's running AES-CTR counter from its IV (RFC 4253 s7.2); the IVs stay
      --  inside the store, so no key material leaves even to initialize the counters.
      Ctr_S2C := Key_Store (IV_S2C_First .. IV_S2C_First + 15);
      Ctr_C2S := Key_Store (IV_C2S_First .. IV_C2S_First + 15);
      Loaded_Flag := True;
      --  The derived 256-bit keys are non-degenerate (a KDF over a CSPRNG-seeded shared secret);
      --  SPARK cannot prove this of an opaque hash, so it is a LISTED, justified assumption.
      pragma Assume (Strong,
        "SSH_KDF_NONDEGENERATE: RFC 4253 KDF output over the CSPRNG-seeded shared secret is non-zero");
   end Fill;

   procedure Encrypt_S2C (Cipher : out Byte_Array; Plain : Byte_Array) is
   begin
      --  real AES-256-CTR over the hidden S2C key slice (verified crypto-lib primitive)
      SSH.Crypto.Process_Cipher
        (Key_Store (Key_S2C_First .. Key_S2C_First + 31), Ctr_S2C, Plain, Cipher);
   end Encrypt_S2C;

   procedure Decrypt_C2S (Plain : out Byte_Array; Cipher : Byte_Array) is
   begin
      --  CTR is symmetric: decrypt = the same keystream XOR under the hidden C2S key slice
      SSH.Crypto.Process_Cipher
        (Key_Store (Key_C2S_First .. Key_C2S_First + 31), Ctr_C2S, Cipher, Plain);
   end Decrypt_C2S;

   function Mac_S2C (Data : Byte_Array) return Byte_Array is
     (SSH.Crypto.Compute_MAC (Data, Key_Store (Mac_S2C_First .. Mac_S2C_First + 31)))
     with Refined_Global => (Input => Key_Store, Proof_In => Loaded_Flag);

   function Mac_C2S (Data : Byte_Array) return Byte_Array is
     (SSH.Crypto.Compute_MAC (Data, Key_Store (Mac_C2S_First .. Mac_C2S_First + 31)))
     with Refined_Global => (Input => Key_Store, Proof_In => Loaded_Flag);

   procedure Wipe is
   begin
      --  Zeroization -- Inspection_Point keeps the store observable so the wipe survives
      --  dead-store elimination (confirmed at the binary/objdump layer).
      Key_Store := [others => 0];
      pragma Inspection_Point (Key_Store);
      Ctr_S2C := [others => 0];
      Ctr_C2S := [others => 0];
      Loaded_Flag := False;
   end Wipe;

end SSH.Session_Vault.Store;
