--  SPARK.Network.TLS.HKDF — HMAC-based Extract-and-Expand Key Derivation
--  Function (RFC 5869), built on the verified SPARK.Crypto.HMAC.HMAC_SHA256.
--  This is the cryptographic substrate of the TLS 1.3 key schedule
--  (SPARK.Network.TLS.Schedule), which adds the labelled layer of RFC 8446 §7.1.
--
--  RFC 5869 §2.2:  HKDF-Extract(salt, IKM) = HMAC-Hash(salt, IKM)        -> PRK
--  RFC 5869 §2.3:  HKDF-Expand(PRK, info, L) = T(1) | T(2) | ... truncated to L
--                  T(0) = empty; T(i) = HMAC-Hash(PRK, T(i-1) | info | i)
--
--  Hash is SHA-256, so PRK and each T(i) are 32 octets.

with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;
with SPARK.Crypto.HMAC;

package SPARK.Network.TLS.HKDF
  with SPARK_Mode => On
is
   use type Octet;
   --  Largest info string we accept.  A TLS 1.3 HkdfLabel (RFC 8446 §7.1) is at
   --  most 2 + (1+255) + (1+255) = 514 octets, which bounds every real use.
   Max_Info : constant := 514;

   --  RFC 5869 §2.3: L <= 255 * HashLen.  With HashLen = 32 that is 8160.
   Max_OKM : constant := 255 * Hash_Len;

   --  HKDF-Extract (RFC 5869 §2.2): PRK = HMAC-SHA-256(salt, IKM).  The
   --  postcondition equates PRK to the verified HMAC model, so the derivation
   --  is functionally proven, not merely AoRTE.
   procedure Extract
     (Salt : Byte_Buffer; IKM : Byte_Buffer; PRK : out Hash_Output)
     with Global => null, Always_Terminates => True,
          Pre  => Salt'Length <= SPARK.Crypto.HMAC.Max_Key_Length
                  and then IKM'Length <= SPARK.Crypto.HMAC.Max_Message_Length,
          Post => (for all I in 1 .. Hash_Len =>
                     PRK (I) = SPARK.Crypto.HMAC.HMAC_Spec (Salt, IKM) (I));

   --  HKDF-Expand (RFC 5869 §2.3): fill OKM with the first OKM'Length octets of
   --  T(1) | T(2) | ...  The output length is carried by OKM's own bounds;
   --  byte-exact correctness against RFC 5869 Appendix A is checked by KAT.
   procedure Expand
     (PRK : Byte_Buffer; Info : Byte_Buffer; OKM : out Byte_Buffer)
     with Global => null, Always_Terminates => True,
          Pre  => PRK'Length = Hash_Len
                  and then Info'Length <= Max_Info
                  and then OKM'First = 1
                  and then OKM'Length in 1 .. Max_OKM;

end SPARK.Network.TLS.HKDF;
