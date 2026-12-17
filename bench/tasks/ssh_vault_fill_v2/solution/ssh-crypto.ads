with Ada.Streams;
with Interfaces.C;
use type Ada.Streams.Stream_Element_Offset;   --  "<=" on lengths in the contracts below

--  All-Ada cryptographic boundary for the SSH server, in SPARK.  Every operation
--  delegates to the formally-verified SPARK.Crypto library (no OpenSSL, no foreign
--  crypto); spec AND body are SPARK_Mode => On, so the marshalling is verified too.
--  Keys are plain 32-byte values -- no opaque handles to load or free.  The
--  Interfaces.C.int "Result" out-params are a vestigial uniform-return convention
--  (always 1; the Ada primitives never fail), kept for call-site compatibility.
package SSH.Crypto with SPARK_Mode => On is

   subtype Digest_32 is Ada.Streams.Stream_Element_Array (1 .. 32);
   subtype Key_32 is Ada.Streams.Stream_Element_Array (1 .. 32);
   subtype Signature_64 is Ada.Streams.Stream_Element_Array (1 .. 64);

   function SHA256 (Data : Ada.Streams.Stream_Element_Array)
                   return Digest_32
     with Pre => Data'Length <= 2 ** 24;

   procedure Random_Bytes (Data : out Ada.Streams.Stream_Element_Array)
     with Pre => Data'Length <= 2 ** 24;   --  fits the internal Byte_Array bound (see To_Bytes)

   --  Ed25519 host-key operations (RFC 8709).  The private key is the 32-byte
   --  seed; the public key is derived from it.
   procedure Ed25519_Public_Key (Priv_Key : Key_32; Pub_Key : out Key_32);

   procedure Sign
     (Priv_Key : Key_32;
      Data     : Ada.Streams.Stream_Element_Array;
      Sig      : out Signature_64)
     with Pre => Data'Length <= 2 ** 24;

   function Verify
     (Pub_Key : Key_32;
      Data    : Ada.Streams.Stream_Element_Array;
      Sig     : Signature_64) return Boolean
     with Pre => Data'Length <= 2 ** 24;

   --  X25519 ephemeral key exchange (RFC 7748).  Result is kept (always 1) so
   --  callers can branch uniformly; the Ada primitives never fail.
   procedure Generate_Ephemeral_Keypair
     (Pub_Key  : out Key_32;
      Priv_Key : out Key_32;
      Result   : out Interfaces.C.int);

   procedure Derive_Shared_Secret
     (Priv_Key     : Key_32;
      Peer_Pub_Key : Key_32;
      Secret       : out Key_32;
      Result       : out Interfaces.C.int);

   --  ML-KEM-768 (FIPS 203) encapsulation, for the mlkem768x25519-sha256 hybrid
   --  KEX.  Given the client's 1184-byte encapsulation key, produce the
   --  1088-byte ciphertext and the 32-byte shared secret (randomized).
   ML_KEM_768_EK_Length : constant := 1184;
   ML_KEM_768_CT_Length : constant := 1088;

   procedure ML_KEM_768_Encaps
     (EK     : Ada.Streams.Stream_Element_Array;
      CT     : out Ada.Streams.Stream_Element_Array;
      Secret : out Key_32)
     with Pre => EK'Length = ML_KEM_768_EK_Length
                 and then CT'Length = ML_KEM_768_CT_Length;

   --  Record-layer symmetric primitives (RFC 4253 / RFC 6668).

   --  AES-CTR keystream step.  Key is 16 or 32 bytes; Counter is the running 16-byte counter
   --  block, advanced by one per processed block.  Encrypt and decrypt are the same operation,
   --  and AES-CTR consumes a whole number of cipher blocks (SSH always pads to it).
   procedure Process_Cipher
     (Key     : Ada.Streams.Stream_Element_Array;
      Counter : in out Ada.Streams.Stream_Element_Array;
      Input   : Ada.Streams.Stream_Element_Array;
      Output  : out Ada.Streams.Stream_Element_Array)
   with
     Global => null,
     Pre => (Key'Length = 16 or else Key'Length = 32)
            and then Counter'Length = 16
            and then Output'Length = Input'Length
            and then Input'Length mod 16 = 0
            and then Input'Length <= 2 ** 24;

   --  HMAC-SHA-256 of Data under Key (RFC 6668 hmac-sha2-256).
   function Compute_MAC
     (Data : Ada.Streams.Stream_Element_Array;
      Key  : Ada.Streams.Stream_Element_Array)
      return Ada.Streams.Stream_Element_Array
   with
     Global => null,
     Pre    => Data'Length <= 2 ** 24
               and then Key'Length <= 2 ** 24,
     Post   => Compute_MAC'Result'First = 1
               and then Compute_MAC'Result'Last = 32;

end SSH.Crypto;
