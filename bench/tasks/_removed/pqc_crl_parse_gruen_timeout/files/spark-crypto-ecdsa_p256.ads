--  SPARK.Crypto.ECDSA_P256 — ECDSA *verification* on NIST P-256 (secp256r1),
--  SHA-256 (the ecdsa_secp256r1_sha256 TLS 1.3 signature scheme, 0x0403).
--
--  Developed in the matrix project tree for the TLS PKIX path (public CAs and
--  many homeserver leaves use ECDSA P-256); intended to be refactored verbatim
--  into crypto-lib later, hence the SPARK.Crypto.* parent namespace.
--
--  Scope: verification only.  256-bit field/scalar arithmetic on fixed 8-limb
--  representations, Jacobian point arithmetic (single final inversion), Fermat
--  inverse.  Proved free of run-time errors (AoRTE) to zero verification
--  conditions; functional correctness is established by KAT + OpenSSL interop.
--
--  All multi-byte values are big-endian, as in X.509 / TLS.


package SPARK.Crypto.ECDSA_P256
  with SPARK_Mode => On
is
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   --  Verify with the raw signature/key integers, each a 32-octet big-endian
   --  field/scalar value.  Qx,Qy is the public point; (R,S) the signature.
   function Verify_SHA256
     (Qx, Qy, R, S, Message : Byte_Array) return Boolean
     with Global => null,
          Pre => Qx'Length = 32 and then Qy'Length = 32
                 and then R'Length = 32 and then S'Length = 32
                 and then Message'Length <= 2 ** 28;

   --  Verify with the uncompressed public point (65 octets: 0x04 || X || Y)
   --  and an ASN.1 DER ECDSA-Sig-Value (SEQUENCE { r INTEGER, s INTEGER }) as
   --  emitted by OpenSSL and carried in TLS CertificateVerify / X.509.
   function Verify_DER_SHA256
     (Pub, Sig, Message : Byte_Array) return Boolean
     with Global => null,
          Pre => Pub'Length = 65
                 and then Sig'Length in 1 .. 150
                 and then Message'Length <= 2 ** 28;

end SPARK.Crypto.ECDSA_P256;
