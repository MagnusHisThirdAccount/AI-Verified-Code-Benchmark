--  X.509 CRL (RFC 5280 §5) parsing, signature/validity verification and
--  serial-number revocation lookup, built on SPARK.Certificates.DER / X509 and the
--  multi-algorithm SPARK.Certificates.Algorithms verifier.  Offline: the caller
--  supplies the CRL bytes, the issuing CA certificate, and the wall-clock time.
--  All entry points are TOTAL and never raise; AoRTE-proven.

with SPARK.Certificates.DER;
with SPARK.Certificates.X509;

package SPARK.Certificates.CRL
  with SPARK_Mode => On
is
   package X renames SPARK.Certificates.X509;

   subtype Time_String is String (1 .. 13);   --  YYMMDDHHMMSSZ (UTCTime)

   --  Byte-spans into a CRL's DER (mirrors X509.Cert_Info; no copying).
   type CRL_Info is record
      Status      : Parse_Status := Unexpected;
      TBS         : X.Span;          --  full tbsCertList DER (the signed message)
      Issuer      : X.Span;          --  full issuer Name DER (for linkage)
      This_Update : X.Span;          --  thisUpdate time value octets
      TU_Kind     : X.Time_Kind := X.Absent;
      Next_Update : X.Span;          --  nextUpdate time value octets (optional)
      NU_Kind     : X.Time_Kind := X.Absent;
      Revoked     : X.Span;          --  revokedCertificates SEQUENCE OF (full TLV)
      Sig_Alg     : X.Span;          --  signatureAlgorithm OID value octets
      Sig_Value   : X.Span;          --  signature (BIT STRING payload)
   end record;

   function Valid_Spans (I : CRL_Info; Buf : Byte_Array) return Boolean is
     (X.In_Buf (I.TBS, Buf) and then X.In_Buf (I.Issuer, Buf)
      and then X.In_Buf (I.This_Update, Buf) and then X.In_Buf (I.Next_Update, Buf)
      and then X.In_Buf (I.Revoked, Buf) and then X.In_Buf (I.Sig_Alg, Buf)
      and then X.In_Buf (I.Sig_Value, Buf))
     with Ghost;

   procedure Parse (Buf : Byte_Array; Info : out CRL_Info)
     with Global => null,
          Pre  => Valid_Buffer (Buf),
          Post => (if Info.Status = Parse_OK then Valid_Spans (Info, Buf));

   --  True iff Serial (a serialNumber's value octets) appears in the CRL's
   --  revokedCertificates list.
   function Is_Revoked
     (Buf : Byte_Array; Info : CRL_Info; Serial : Byte_Array) return Boolean
     with Global => null,
          Pre => Valid_Buffer (Buf)
                 and then Valid_Spans (Info, Buf)
                 and then Valid_Buffer (Serial);

   --  Full offline revocation decision for a certificate with serialNumber
   --  Serial issued by the CA certificate Issuer_Buf:
   --    * Bad_Encoding   — CRL or issuer cert does not parse
   --    * Unknown_Algorithm — CRL signature alg / issuer key alg mismatch
   --    * Broken_Chain   — CRL issuer Name /= issuer certificate subject
   --    * Bad_Signature  — CRL signature does not verify under the issuer key
   --    * Not_Yet_Valid / Expired — Now outside [thisUpdate, nextUpdate]
   --    * Revoked        — Serial is on the list
   --    * Valid          — a valid CRL that does not list Serial
   function Check
     (CRL_Buf    : Byte_Array;
      Issuer_Buf : Byte_Array;
      Serial     : Byte_Array;
      Now        : Time_String) return Verify_Status
     with Global => null,
          Pre => Valid_Buffer (CRL_Buf)
                 and then Valid_Buffer (Issuer_Buf)
                 and then Valid_Buffer (Serial);

end SPARK.Certificates.CRL;
