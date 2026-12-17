--  Structural X.509 (RFC 5280) certificate reader, built on SPARK.Certificates.DER.
--  Parse is TOTAL and never raises; it extracts byte-spans into the original
--  buffer (no allocation, no copying).  On success its postcondition guarantees
--  every returned span lies fully inside Buf, so the verifier slices with no
--  further run-time checks.  Composite-specific size/OID checks are left to the
--  Composite_Sig and Chain layers; this unit is purely structural.

with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.DER;

package SPARK.Certificates.X509
  with SPARK_Mode => On
is
   package D renames SPARK.Certificates.DER;

   --  A contiguous run Buf (First .. First + Length - 1); Length = 0 ⇒ absent.
   type Span is record
      First  : D.Buf_Pos  := 1;
      Length : D.Length_T := 0;
   end record;

   function In_Buf (S : Span; Buf : Byte_Array) return Boolean is
     (S.Length = 0
      or else (S.First <= Buf'Last and then S.Length <= Buf'Last - S.First + 1))
     with Ghost;

   --  The span covering a DER element's content (shared by the sub-parsers,
   --  where it was copy-pasted identically).
   function Content_Span (E : D.Element) return Span is
     (First => E.Content_First, Length => E.Length);

   --  The bytes of a span as a fresh Byte_Array (empty when the span is absent).
   --  GHOST / proof-only: an unconstrained result needs the secondary stack, so
   --  executable code slices the span directly --
   --  Buf (S.First .. S.First + S.Length - 1) -- instead of calling Get.  Kept
   --  for contracts and downstream proofs.
   function Get (Buf : Byte_Array; S : Span) return Byte_Array is
     (if S.Length = 0 then Buf (Buf'First .. Buf'First - 1)
      else Buf (S.First .. S.First + S.Length - 1))
     with Ghost,
          Pre  => Valid_Buffer (Buf) and then In_Buf (S, Buf),
          Post => Get'Result'Length = S.Length;

   type Time_Kind is (Absent, UTC, Generalized);

   --  Decoded keyUsage bits we act on (RFC 5280 §4.2.1.3).
   type Key_Usage_Bits is record
      Digital_Signature : Boolean := False;
      Key_Cert_Sign     : Boolean := False;
      CRL_Sign          : Boolean := False;
   end record;

   type Cert_Info is record
      Status     : Parse_Status := Unexpected;
      TBS        : Span;          --  full TBSCertificate DER (the signed message)
      Serial     : Span;          --  serialNumber value octets
      Issuer     : Span;          --  full issuer Name DER (for linkage)
      Subject    : Span;          --  full subject Name DER
      Not_Before : Span;          --  notBefore time value octets
      NB_Kind    : Time_Kind := Absent;
      Not_After  : Span;          --  notAfter time value octets
      NA_Kind    : Time_Kind := Absent;
      SPKI_Alg   : Span;          --  SPKI algorithm OID value octets
      Pub_Key    : Span;          --  composite public key (BIT STRING payload)
      Sig_Alg    : Span;          --  signatureAlgorithm OID value octets
      Sig_Value  : Span;          --  composite signature (BIT STRING payload)
      --  Extensions (RFC 5280 §4.2).
      Is_CA            : Boolean := False;  --  basicConstraints cA = TRUE
      Path_Len_Present : Boolean := False;
      Path_Len         : Natural := 0;
      Has_Key_Usage    : Boolean := False;
      Key_Usage        : Key_Usage_Bits;
      Has_EKU          : Boolean := False;  EKU              : Span;  --  extnValue inner DER
      Has_SAN          : Boolean := False;  SAN              : Span;
      Has_AKI          : Boolean := False;  AKI              : Span;
      Has_SKI          : Boolean := False;  SKI              : Span;
      Has_NC           : Boolean := False;  Name_Constraints : Span;
      Has_CP           : Boolean := False;  Cert_Policies    : Span;
      Has_CRLDP        : Boolean := False;  CRL_DP           : Span;
      Has_AIA          : Boolean := False;  AIA              : Span;
      Has_Pol_Map      : Boolean := False;  Pol_Map          : Span;  --  policyMappings
      Has_Pol_Con      : Boolean := False;  Pol_Con          : Span;  --  policyConstraints
      Has_Inhibit_Any  : Boolean := False;  Inhibit_Any      : Span;  --  inhibitAnyPolicy
      Has_Unknown_Critical : Boolean := False;  --  any unrecognized critical ext
   end record;

   function Valid_Spans (I : Cert_Info; Buf : Byte_Array) return Boolean is
     (In_Buf (I.TBS, Buf) and then In_Buf (I.Serial, Buf)
      and then In_Buf (I.Issuer, Buf) and then In_Buf (I.Subject, Buf)
      and then In_Buf (I.Not_Before, Buf) and then In_Buf (I.Not_After, Buf)
      and then In_Buf (I.SPKI_Alg, Buf) and then In_Buf (I.Pub_Key, Buf)
      and then In_Buf (I.Sig_Alg, Buf) and then In_Buf (I.Sig_Value, Buf)
      and then In_Buf (I.EKU, Buf) and then In_Buf (I.SAN, Buf)
      and then In_Buf (I.AKI, Buf) and then In_Buf (I.SKI, Buf)
      and then In_Buf (I.Name_Constraints, Buf) and then In_Buf (I.Cert_Policies, Buf)
      and then In_Buf (I.CRL_DP, Buf) and then In_Buf (I.AIA, Buf)
      and then In_Buf (I.Pol_Map, Buf) and then In_Buf (I.Pol_Con, Buf)
      and then In_Buf (I.Inhibit_Any, Buf))
     with Ghost;

   --  A span is EXACTLY one well-formed SEQUENCE element: Read at its start
   --  succeeds, tags SEQUENCE, and ends precisely where the span ends.  So the
   --  byte run is that element, no more and no less.
   function Span_Is_Sequence (S : Span; Buf : Byte_Array) return Boolean is
     (S.Length >= 2
      and then S.First <= Buf'Last
      and then D.Read (Buf, S.First).Status = Parse_OK
      and then D.Read (Buf, S.First).Tag = D.Tag_Sequence
      and then D.Read (Buf, S.First).Next = S.First + S.Length)
     with Ghost, Pre => Valid_Buffer (Buf);

   --  The TBS span is that tbsCertificate SEQUENCE the chain verifier hashes;
   --  the issuer / subject spans are the Name DERs it links on (same property).
   function TBS_Is_Sequence (I : Cert_Info; Buf : Byte_Array) return Boolean is
     (Span_Is_Sequence (I.TBS, Buf))
     with Ghost, Pre => Valid_Buffer (Buf);

   procedure Parse (Buf : Byte_Array; Info : out Cert_Info)
     with Global => null,
          Pre  => Valid_Buffer (Buf),
          Post => (if Info.Status = Parse_OK then
                     Valid_Spans (Info, Buf)
                     and then TBS_Is_Sequence (Info, Buf)
                     and then Span_Is_Sequence (Info.Issuer, Buf)
                     and then Span_Is_Sequence (Info.Subject, Buf));

end SPARK.Certificates.X509;
