--  X.509 OCSP (RFC 6960) response parsing and verification.  Offline: the
--  caller supplies a DER OCSPResponse, the responder's certificate (commonly the
--  issuing CA), the target serialNumber and the wall-clock time; this unit parses
--  the BasicOCSPResponse, verifies its signature under the responder key (same
--  multi-algorithm dispatch as the chain verifier), checks the validity window,
--  and reports the single-response certStatus for the serial.  The network
--  exchange itself is out of scope.  All entry points are TOTAL; AoRTE-proven.

with SPARK.Certificates.DER;
with SPARK.Certificates.X509;
with SPARK.Certificates.Writer;
with SPARK.Certificates.Composite_Sig;

package SPARK.Certificates.OCSP
  with SPARK_Mode => On
is
   package X renames SPARK.Certificates.X509;

   --  GeneralizedTime "YYYYMMDDHHMMSSZ" (OCSP uses GeneralizedTime, not UTCTime).
   subtype Gen_Time_String is String (1 .. 15);

   type OCSP_Info is record
      Status    : Parse_Status := Unexpected;
      TBS       : X.Span;       --  tbsResponseData DER (the signed message)
      Sig_Alg   : X.Span;       --  signatureAlgorithm OID value octets
      Sig_Value : X.Span;       --  signature (BIT STRING payload)
      Responses : X.Span;       --  responses SEQUENCE OF SingleResponse (full TLV)
   end record;

   function Valid_Spans (I : OCSP_Info; Buf : Byte_Array) return Boolean is
     (X.In_Buf (I.TBS, Buf) and then X.In_Buf (I.Sig_Alg, Buf)
      and then X.In_Buf (I.Sig_Value, Buf) and then X.In_Buf (I.Responses, Buf))
     with Ghost;

   --  Parse OCSPResponse -> BasicOCSPResponse spans.  Fails (Status /= Parse_OK)
   --  unless responseStatus = successful and responseType = id-pkix-ocsp-basic.
   procedure Parse (Buf : Byte_Array; Info : out OCSP_Info)
     with Global => null,
          Pre  => Valid_Buffer (Buf),
          Post => (if Info.Status = Parse_OK then Valid_Spans (Info, Buf));

   --  Full offline status decision for the certificate with serialNumber Serial,
   --  whose OCSP response is OCSP_Buf, signed by Responder_Buf:
   --    * Bad_Encoding        — response / responder cert does not parse, or the
   --                            response is not a successful basic response
   --    * Unknown_Algorithm   — response signature alg / responder key mismatch
   --    * Bad_Signature       — signature does not verify under the responder key
   --    * Not_Yet_Valid / Expired — Now outside [thisUpdate, nextUpdate]
   --    * Revoked             — the matching SingleResponse says revoked
   --    * Cert_Status_Unknown — the responder reports "unknown", or no response
   --                            matches the serial
   --    * Valid               — a fresh "good" status for the serial
   function Check
     (OCSP_Buf     : Byte_Array;
      Responder_Buf : Byte_Array;
      Serial       : Byte_Array;
      Now          : Gen_Time_String) return Verify_Status
     with Global => null,
          Pre => Valid_Buffer (OCSP_Buf)
                 and then Responder_Buf'First = 1
                 and then Responder_Buf'Last in DER.Buf_Index
                 and then Valid_Buffer (Serial);

   --  Extract the first requested serialNumber from a DER OCSPRequest.  This is
   --  UNTRUSTED network input, so it is TOTAL and AoRTE-proven; Ok = False if the
   --  request does not parse.  Serial_Len <= Serial'Length value octets are copied.
   procedure Request_Serial
     (Buf : Byte_Array; Serial : out Byte_Array; Serial_Len : out Natural; Ok : out Boolean)
     with Global => null,
          Pre  => Valid_Buffer (Buf)
                  and then Serial'First = 1 and then Serial'Length in 1 .. 32,
          Post => Serial_Len <= Serial'Length;

   --  Extract the OCSP nonce (RFC 8954) from an OCSPRequest, if present.
   --  Untrusted input -> TOTAL + AoRTE-proven.
   procedure Request_Nonce
     (Buf : Byte_Array; Nonce : out Byte_Array; Nonce_Len : out Natural;
      Has_Nonce : out Boolean)
     with Global => null,
          Pre  => Valid_Buffer (Buf)
                  and then Nonce'First = 1 and then Nonce'Length in 1 .. 128,
          Post => Nonce_Len <= Nonce'Length;

   --  Build a composite-signed OCSPResponse (responseStatus successful,
   --  BasicOCSPResponse) for one serial.  Responder_SK / Responder_Ed_Seed are
   --  the responder's composite private key; Revoked selects good vs revoked.
   --  Times are 15-char GeneralizedTime.  When Has_Nonce, the nonce is echoed in
   --  responseExtensions (request<->response binding).  Ok = False on overflow.
   procedure Build_Response
     (Responder_SK      : Byte_Array;
      Responder_Ed_Seed : Byte_Array;
      Responder_CN      : String;
      Serial            : Byte_Array;
      Revoked           : Boolean;
      This_Update       : Gen_Time_String;
      Next_Update       : Gen_Time_String;
      Revoked_At        : Gen_Time_String;
      Nonce             : Byte_Array;
      Has_Nonce         : Boolean;
      Resp              : out SPARK.Certificates.Writer.Builder;
      Ok                : out Boolean)
     with Global => null,
          Pre => Composite_Sig.Is_SK (Responder_SK)
                 and then Composite_Sig.Is_Ed_Seed (Responder_Ed_Seed)
                 and then Responder_CN'Length in 1 .. 64
                 and then Serial'Length in 1 .. 32
                 and then Nonce'Length <= 128;

end SPARK.Certificates.OCSP;
