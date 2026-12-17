--  Certificate signature algorithm dispatch.  Supports the composite
--  id-MLDSA65-Ed25519-SHA512, the pure ML-DSA-44/65/87 (FIPS 204) families, and
--  the classical RSA (PKCS#1 v1.5 / SHA-256) and ECDSA-P256 (SHA-256) families,
--  using the AoRTE-proven SPARK.Crypto primitives.  Total and AoRTE-proven.

with SPARK.Certificates.Composite_Sig;

package SPARK.Certificates.Algorithms
  with SPARK_Mode => On
is
   type Algorithm is
     (Composite_65, ML_DSA_44, ML_DSA_65, ML_DSA_87,
      RSA_PKCS1_SHA256, ECDSA_P256_SHA256);

   --  Expected SubjectPublicKeyInfo key length and signature length.  RSA and
   --  ECDSA are variable-length (DER-encoded), so their entries are only
   --  nominal placeholders -- Verify handles those algorithms directly and
   --  never consults these functions for them.
   function Pub_Key_Length (A : Algorithm) return Positive is
     (case A is
        when Composite_65       => Composite_Sig.Composite_PK_Len,
        when ML_DSA_44          => 1312,
        when ML_DSA_65          => 1952,
        when ML_DSA_87          => 2592,
        when RSA_PKCS1_SHA256   => 270,
        when ECDSA_P256_SHA256  => 65);

   function Sig_Length (A : Algorithm) return Positive is
     (case A is
        when Composite_65       => Composite_Sig.Composite_Sig_Len,
        when ML_DSA_44          => 2420,
        when ML_DSA_65          => 3309,
        when ML_DSA_87          => 4627,
        when RSA_PKCS1_SHA256   => 256,
        when ECDSA_P256_SHA256  => 72);

   --  Map an AlgorithmIdentifier OID *value* to an Algorithm.
   procedure Identify (OID_Value : Byte_Array; Found : out Boolean; A : out Algorithm)
     with Global => null;

   --  Verify signature Sig over Message under public key PK with context Ctx.
   --  Returns False on any wrong-length input.  Total; never raises.
   function Verify
     (A       : Algorithm;
      PK      : Byte_Array;
      Message : Byte_Array;
      Sig     : Byte_Array;
      Ctx     : Byte_Array) return Boolean
     with Global => null,
          Pre => Message'Length <= SPARK.Certificates.Max_Object and then Ctx'Length <= 255;

end SPARK.Certificates.Algorithms;
