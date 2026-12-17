--  SPARK.Crypto.RSA — RSA signature *verification* (public-key only), SHA-256.
--
--  Developed in the matrix project tree for the TLS PKIX path (real homeservers
--  present RSA-signed certificate chains); intended to be refactored verbatim
--  into crypto-lib later, hence the SPARK.Crypto.* parent namespace.
--
--  Scope: verification only (no key generation, no signing, no blinding, no
--  constant-time requirement — the public verify operates on public data).
--  Supported: RSASSA-PKCS1-v1_5 (RFC 8017 §8.2.2) and RSASSA-PSS (§8.1.2),
--  both with SHA-256 and salt length = digest length (the TLS 1.3 profile).
--  Moduli up to 4096 bits.
--
--  Proved free of run-time errors (AoRTE) to zero verification conditions;
--  functional correctness is established by KAT + OpenSSL interop tests.
--
--  All multi-byte values are big-endian, as they appear in X.509 / TLS.


package SPARK.Crypto.RSA
  with SPARK_Mode => On
is
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   Max_Modulus_Bytes : constant := 512;   --  4096-bit
   Max_Exponent_Bytes : constant := 8;

   --  Verify an RSASSA-PKCS1-v1_5 signature over Message using SHA-256.
   --    N   : public modulus, big-endian (most significant byte first).
   --    E   : public exponent, big-endian (e.g. 1..3 bytes for 65537).
   --    Sig : signature, big-endian, exactly N'Length octets.
   --  Returns True iff the signature is valid.  Never raises.
   function Verify_PKCS1_SHA256
     (N, E, Sig, Message : Byte_Array) return Boolean
     with Global => null,
          Pre => N'Length in 1 .. Max_Modulus_Bytes
                 and then E'Length in 1 .. Max_Exponent_Bytes
                 and then Sig'Length = N'Length
                 and then Message'Length <= 2 ** 28;

   --  Verify an RSASSA-PSS signature over Message using SHA-256 (MGF1-SHA-256,
   --  salt length 32 — the rsa_pss_rsae_sha256 TLS 1.3 profile).
   function Verify_PSS_SHA256
     (N, E, Sig, Message : Byte_Array) return Boolean
     with Global => null,
          Pre => N'Length in 1 .. Max_Modulus_Bytes
                 and then E'Length in 1 .. Max_Exponent_Bytes
                 and then Sig'Length = N'Length
                 and then Message'Length <= 2 ** 28;

end SPARK.Crypto.RSA;
