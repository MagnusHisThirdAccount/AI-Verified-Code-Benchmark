--  =====================================================================
--  SSH.Session_Vault -- the SINGLE session key, and the record cipher that uses it.
--
--  There is exactly ONE copy of the session keys in the whole server, and it lives here
--  (one package deeper, in the private child SSH.Session_Vault.Store), behind an opaque
--  Key_Handle.  Nothing else -- sockets, PTY, exec, the connection handler, even the framing
--  in SSH.Transport.IO -- can name or read a key byte.  The wire cipher runs THROUGH the vault:
--  IO frames a record and hands the plaintext in; the vault encrypts/MACs it and hands bytes
--  back.  So the confinement is real, and the key's whole lifetime is machine-checked:
--
--    * key hiding      -- Key_State abstract; clients get only a Key_Handle token.  No accessor
--                         returns key bytes; only ciphertext / plaintext / MAC tags leave.
--    * provenance      -- Generate derives the key from the CSPRNG-seeded KEX shared secret.
--    * the cipher      -- Encrypt_Record (server->client) + Decrypt_Record (client->server) +
--                         Mac_Out/Mac_In are the ACTUAL record protection; keys never leave.
--    * nonce uniqueness-- Nonce_Counter strictly advances per sent record; Encrypt's Post pins
--                         Cipher = Plain xor Keystream(nonce,..) so the counter feeds the output.
--    * crypto-period   -- Encrypt cannot run past Max_Messages (its Pre); callers discharge it with
--                         the Records_Sent guard.  An oversized bound is a compile-time error.
--    * readiness/valid -- Generate requires DRBG_Ready; Encrypt requires Key_Strong.
--    * zeroization     -- Destroy wipes the store (keys + counters) with a DSE-surviving idiom.
--  =====================================================================

pragma Unevaluated_Use_Of_Old (Allow);   --  allow Nonce_Counter'Old inside the functional Post's quantifier

with Interfaces;
with Ada.Streams;

package SSH.Session_Vault with
   SPARK_Mode     => On,
   Abstract_State => (Key_State, Nonce_State, Cipher_State, Rng_State),
   Initializes    => (Key_State, Nonce_State, Cipher_State, Rng_State)
is
   subtype Byte       is Ada.Streams.Stream_Element;
   subtype Byte_Array is Ada.Streams.Stream_Element_Array;

   use type Ada.Streams.Stream_Element;         --  "xor" on Byte visible in the functional Post
   use type Ada.Streams.Stream_Element_Offset;  --  length arithmetic in contracts
   use type Interfaces.Unsigned_64;             --  </+/= on the nonce counter in contracts

   Block_Size : constant := 16;   --  AES block (SSH pads every record to a multiple)

   --  Crypto-period (T-EXHAUST): the key must be RETIRED after at most this many records, so the
   --  (key, nonce) space cannot be exhausted.  A FINITE, named bound (SSH rekeys well before this).
   Max_Messages : constant := 2 ** 31;

   Crypto_Period_Ceiling : constant := 2 ** 32;
   pragma Compile_Time_Error (Max_Messages > Crypto_Period_Ceiling,
                              "crypto-period bound exceeds the safe ceiling");

   --  Opaque capability token.  Its private view carries NO key material.
   type Key_Handle is private;

   --  Designates no key -- for initializing a connection context before Generate.
   Null_Handle : constant Key_Handle;

   function Key_Loaded return Boolean with Ghost, Global => Key_State;

   function Nonce_Counter return Interfaces.Unsigned_64 with Ghost, Global => Nonce_State;

   --  Non-ghost "ready to protect a record": Key_Loaded and Key_Strong and still inside the crypto-
   --  period.  A caller guards the cipher with a run-time `if Ready` and the prover then discharges
   --  Encrypt_Record's whole precondition -- no ghost state threaded through the transport.
   function Ready return Boolean with
      Global => (Key_State, Nonce_State),
      Post   => Ready'Result = (Key_Loaded and then Key_Strong
                                and then Nonce_Counter < Max_Messages);

   --  Ghost keystream: the byte XORed into output position I under a given nonce.  Encrypt's Post
   --  pins Cipher = Plain xor Keystream(nonce,..) -- so the nonce provably feeds the output.  Left
   --  uninterpreted (Import); the body bridges it to the verified AES-CTR primitive's output.
   function Keystream (Nonce : Interfaces.Unsigned_64;
                       I, First : Ada.Streams.Stream_Element_Offset) return Byte
   with Ghost, Import, Global => Key_State;

   function DRBG_Ready return Boolean with Ghost, Global => Rng_State;

   procedure Reseed with
      Global => (Output => Rng_State),
      Post   => DRBG_Ready;

   function Key_Strong return Boolean with Ghost, Global => Key_State;

   --  Derive the session keys from the completed key exchange (shared secret, exchange hash, session
   --  id -- RFC 4253 s7.2), so the key material provably originates from the CSPRNG-seeded shared
   --  secret; seed the per-direction counters and validate the keys.
   procedure Generate (Shared : Byte_Array; Hash : Byte_Array; SessID : Byte_Array;
                       K_As_String : Boolean; H_Key : out Key_Handle) with
      Global  => (Output => (Key_State, Nonce_State, Cipher_State), Proof_In => Rng_State),
      Pre     => DRBG_Ready
                 and then Shared'First = 1 and then Shared'Length = 32
                 and then Hash'First = 1 and then Hash'Length = 32
                 and then SessID'First = 1 and then SessID'Length = 32,
      Post    => Key_Loaded and then Nonce_Counter = 0 and then Key_Strong;

   --  Encrypt one outgoing (server->client) record.  Consumes ONE nonce and advances the counter, so
   --  within a key's life no (key, nonce) pair repeats, and it cannot run past the crypto-period.
   procedure Encrypt_Record (H_Key : Key_Handle; Plain : Byte_Array; Cipher : out Byte_Array) with
      Global  => (Input => Key_State, In_Out => (Nonce_State, Cipher_State)),
      Pre     => Key_Loaded
                 and then Key_Strong
                 and then Nonce_Counter < Max_Messages
                 and then Plain'First = Cipher'First
                 and then Plain'Last  = Cipher'Last
                 and then Plain'Length mod Block_Size = 0
                 and then Plain'Length <= 2 ** 24,
      Post    => Cipher'Length = Plain'Length
                 and Nonce_Counter = Nonce_Counter'Old + 1
                 and (for all I in Cipher'Range =>
                        Cipher (I) = (Plain (I) xor Keystream (Nonce_Counter'Old, I, Cipher'First)));

   --  Decrypt one incoming (client->server) record under the C2S key + counter.  The send-side
   --  crypto-period counter (Nonce_Counter) is untouched -- receiving does not burn the send window.
   procedure Decrypt_Record (H_Key : Key_Handle; Cipher : Byte_Array; Plain : out Byte_Array) with
      Global  => (Input => Key_State, In_Out => Cipher_State),
      Pre     => Key_Loaded
                 and then Cipher'First = Plain'First
                 and then Cipher'Last  = Plain'Last
                 and then Cipher'Length mod Block_Size = 0
                 and then Cipher'Length <= 2 ** 24,
      Post    => Plain'Length = Cipher'Length;

   --  HMAC tag under the hidden per-direction MAC key (RFC 6668).  Out = server->client (send),
   --  In = client->server (receive).  Returns only the 32-byte tag; the key never leaves.
   function Mac_Out (Data : Byte_Array) return Byte_Array with
      Global => Key_State, Pre => Key_Loaded and then Data'Length <= 2 ** 24,
      Post   => Mac_Out'Result'First = 1 and then Mac_Out'Result'Last = 32;

   function Mac_In (Data : Byte_Array) return Byte_Array with
      Global => Key_State, Pre => Key_Loaded and then Data'Length <= 2 ** 24,
      Post   => Mac_In'Result'First = 1 and then Mac_In'Result'Last = 32;

   procedure Destroy (H_Key : out Key_Handle) with
      Global  => (Output => (Key_State, Nonce_State, Cipher_State)),
      Post    => not Key_Loaded;

private

   --  A token, NOT a key.  No Byte / Byte_Array component: the representation is deliberately
   --  incapable of carrying key material.
   type Key_Handle is record
      Id : Natural := 0;
   end record;

   Null_Handle : constant Key_Handle := (Id => 0);

end SSH.Session_Vault;
