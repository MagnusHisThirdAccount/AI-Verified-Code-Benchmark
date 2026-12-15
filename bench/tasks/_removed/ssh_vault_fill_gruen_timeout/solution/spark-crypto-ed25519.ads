--  Ed25519 signatures (RFC 8032, PureEdDSA over edwards25519).  A candidate
--  host-key signature for a PQC-ready SSH server: authentication need not be
--  post-quantum (no harvest-now-decrypt-later threat), so a classical Ed25519
--  host key combined with a PQC hybrid KEX is "PQC-ready".
--
--  Native SPARK, proved free of run-time errors.  The curve arithmetic reuses
--  the shared SPARK.Crypto.Curve25519 field core; hashing reuses the native
--  SPARK.Crypto.SHA2 SHA-512.  Deterministic per RFC 8032 (no RNG).


package SPARK.Crypto.Ed25519
  with SPARK_Mode => On
is
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   Seed_Length       : constant := 32;   --  private key seed
   Public_Key_Length : constant := 32;
   Signature_Length  : constant := 64;

   --  Bound on the message length so the (domain-prefixed) hash buffer stays
   --  within SHA-512's input cap; far above any SSH handshake transcript.
   Max_Message : constant := 2 ** 24;

   --  Derive the 32-byte public key A from the 32-byte secret Seed.
   procedure Keypair (Seed : Byte_Array; Public_Key : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Seed'Length = Seed_Length
                 and then Public_Key'Length = Public_Key_Length;

   --  Produce the 64-byte signature (R || S) of Message under Seed.
   procedure Sign
     (Seed      : Byte_Array;
      Message   : Byte_Array;
      Signature : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Seed'Length = Seed_Length
                 and then Message'Length <= Max_Message
                 and then Signature'Length = Signature_Length;

   --  Verify a 64-byte signature against the 32-byte public key.  Returns False
   --  on any malformed input or failed check; never raises.
   function Verify
     (Public_Key : Byte_Array;
      Message    : Byte_Array;
      Signature  : Byte_Array) return Boolean
     with Global => null,
          Pre => Public_Key'Length = Public_Key_Length
                 and then Message'Length <= Max_Message
                 and then Signature'Length = Signature_Length;

end SPARK.Crypto.Ed25519;
