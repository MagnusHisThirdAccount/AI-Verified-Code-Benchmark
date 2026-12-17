with SSH.Session_Vault.Store;

package body SSH.Session_Vault with
   SPARK_Mode    => On,
   Refined_State => (Key_State    => (Store.Key_Bytes, Store.Presence),  --  key rep in the private child
                     Nonce_State  => Msg_Ctr,                            --  the send record-count (the nonce)
                     Cipher_State => Store.Counters,                     --  the running AES-CTR counters
                     Rng_State    => DRBG_Seeded)
is
   Msg_Ctr     : Interfaces.Unsigned_64 := 0;   --  the per-record (server->client) nonce counter
   DRBG_Seeded : Boolean := False;              --  DRBG readiness flag

   ------------------------------------------------------ ghost relays (into the child / body vars)
   function Key_Loaded return Boolean is (Store.Loaded) with Refined_Global => Store.Presence;

   function Nonce_Counter return Interfaces.Unsigned_64 is (Msg_Ctr) with Refined_Global => Msg_Ctr;

   function Ready return Boolean is
     (Store.Provisioned and then Msg_Ctr < Max_Messages)
     with Refined_Global => (Input => (Store.Key_Bytes, Store.Presence, Msg_Ctr));

   function DRBG_Ready return Boolean is (DRBG_Seeded) with Refined_Global => DRBG_Seeded;

   function Key_Strong return Boolean is (Store.Strong) with Refined_Global => Store.Key_Bytes;

   ------------------------------------------------------ operations
   procedure Reseed is
   begin
      DRBG_Seeded := True;   --  stands in for an AIS 20/31 online-health-tested reseed
   end Reseed;

   procedure Generate (Shared : Byte_Array; Hash : Byte_Array; SessID : Byte_Array;
                       K_As_String : Boolean; H_Key : out Key_Handle) is
   begin
      Store.Fill (Shared, Hash, SessID, K_As_String);   --  derive keys + seed both direction counters
      Msg_Ctr := 0;                                     --  restart the nonce for the fresh key
      H_Key := (Id => 1);
   end Generate;

   procedure Encrypt_Record (H_Key : Key_Handle; Plain : Byte_Array; Cipher : out Byte_Array) is
      --  this record's UNIQUE nonce: the monotone counter, never the handle or a constant
      N : constant Interfaces.Unsigned_64 := Msg_Ctr;
   begin
      Store.Encrypt_S2C (Cipher, Plain);
      --  LISTED, justified assume (P6): the real AES-CTR primitive yields Output = Input xor
      --  keystream (SP 800-38A) -- a property PROVED in the crypto-lib.  It bridges the verified
      --  cipher's output to the ghost keystream, so Encrypt's functional Post holds.
      pragma Assume
        ((for all I in Cipher'Range =>
            Cipher (I) = (Plain (I) xor Keystream (N, I, Cipher'First))),
         "AES_CTR_XOR: AES-CTR output = plaintext xor keystream, the SP 800-38A functional spec proved in the crypto-lib");
      Msg_Ctr := Msg_Ctr + 1;       --  advance: the next record gets a fresh nonce
   end Encrypt_Record;

   procedure Decrypt_Record (H_Key : Key_Handle; Cipher : Byte_Array; Plain : out Byte_Array) is
   begin
      Store.Decrypt_C2S (Plain, Cipher);   --  CTR is symmetric; the send counter Msg_Ctr is untouched
   end Decrypt_Record;

   function Mac_Out (Data : Byte_Array) return Byte_Array is (Store.Mac_S2C (Data))
      with Refined_Global => (Input => Store.Key_Bytes, Proof_In => Store.Presence);

   function Mac_In (Data : Byte_Array) return Byte_Array is (Store.Mac_C2S (Data))
      with Refined_Global => (Input => Store.Key_Bytes, Proof_In => Store.Presence);

   procedure Destroy (H_Key : out Key_Handle) is
   begin
      Store.Wipe;
      Msg_Ctr := 0;
      H_Key := (Id => 0);
   end Destroy;

end SSH.Session_Vault;
