--  Object identifiers we need to recognize, as their DER *value* octets (the
--  content of an OBJECT IDENTIFIER, without the 06 tag / length).  Comparison
--  is a total expression function, trivially free of run-time errors.

with Interfaces; use type Interfaces.Unsigned_8;

package SPARK.Certificates.OID
  with SPARK_Mode => On
is
   --  id-MLDSA65-Ed25519-SHA512  =  1.3.6.1.5.5.7.6.48
   --  (draft-ietf-lamps-pq-composite-sigs-19 §6).  Used for both the SPKI
   --  AlgorithmIdentifier and the certificate signatureAlgorithm.
   Composite_MLDSA65_Ed25519 : constant Byte_Array :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#06#, 16#30#);

   --  Pure ML-DSA (FIPS 204) signature OIDs (id-ml-dsa-44/65/87 =
   --  2.16.840.1.101.3.4.3.17/18/19).
   Pure_MLDSA_44 : constant Byte_Array :=
     (16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#03#, 16#11#);
   Pure_MLDSA_65 : constant Byte_Array :=
     (16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#03#, 16#12#);
   Pure_MLDSA_87 : constant Byte_Array :=
     (16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#03#, 16#13#);

   --  Classical RSA: rsaEncryption (SPKI key) = 1.2.840.113549.1.1.1 and
   --  sha256WithRSAEncryption (signature) = 1.2.840.113549.1.1.11.
   RSA_Encryption : constant Byte_Array :=
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#01#);
   RSA_SHA256     : constant Byte_Array :=
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0B#);

   --  Classical ECDSA on P-256: id-ecPublicKey (SPKI key) = 1.2.840.10045.2.1
   --  and ecdsa-with-SHA256 (signature) = 1.2.840.10045.4.3.2.
   EC_Public_Key  : constant Byte_Array :=
     (16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#02#, 16#01#);
   ECDSA_SHA256   : constant Byte_Array :=
     (16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#04#, 16#03#, 16#02#);

   --  Standard certificate extensions (RFC 5280 §4.2).  All id-ce = 2.5.29.x
   --  except authorityInfoAccess (id-pe = 1.3.6.1.5.5.7.1.1).
   Basic_Constraints     : constant Byte_Array := (16#55#, 16#1D#, 16#13#);  --  .19
   Key_Usage             : constant Byte_Array := (16#55#, 16#1D#, 16#0F#);  --  .15
   Subject_Key_Id        : constant Byte_Array := (16#55#, 16#1D#, 16#0E#);  --  .14
   Authority_Key_Id      : constant Byte_Array := (16#55#, 16#1D#, 16#23#);  --  .35
   Subject_Alt_Name      : constant Byte_Array := (16#55#, 16#1D#, 16#11#);  --  .17
   Ext_Key_Usage         : constant Byte_Array := (16#55#, 16#1D#, 16#25#);  --  .37
   Name_Constraints      : constant Byte_Array := (16#55#, 16#1D#, 16#1E#);  --  .30
   Cert_Policies         : constant Byte_Array := (16#55#, 16#1D#, 16#20#);  --  .32
   Policy_Mappings       : constant Byte_Array := (16#55#, 16#1D#, 16#21#);  --  .33
   Policy_Constraints    : constant Byte_Array := (16#55#, 16#1D#, 16#24#);  --  .36
   Inhibit_Any_Policy    : constant Byte_Array := (16#55#, 16#1D#, 16#36#);  --  .54
   CRL_Dist_Points       : constant Byte_Array := (16#55#, 16#1D#, 16#1F#);  --  .31
   CRL_Number            : constant Byte_Array := (16#55#, 16#1D#, 16#14#);  --  .20
   CRL_Reason            : constant Byte_Array := (16#55#, 16#1D#, 16#15#);  --  .21
   OCSP_Nonce            : constant Byte_Array :=                             --  ocsp.2
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#30#, 16#01#, 16#02#);
   Authority_Info_Access : constant Byte_Array :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#01#, 16#01#);

   --  anyExtendedKeyUsage  =  2.5.29.37.0  (a wildcard in an EKU extension).
   Any_Ext_Key_Usage : constant Byte_Array := (16#55#, 16#1D#, 16#25#, 16#00#);

   --  id-pkix-ocsp-basic  =  1.3.6.1.5.5.7.48.1.1  (BasicOCSPResponse, RFC 6960).
   OCSP_Basic : constant Byte_Array :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#30#, 16#01#, 16#01#);

   --  id-ad-ocsp  =  1.3.6.1.5.5.7.48.1  (authorityInfoAccess accessMethod).
   AD_OCSP : constant Byte_Array :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#30#, 16#01#);

   --  anyPolicy  =  2.5.29.32.0  (certificatePolicies wildcard, RFC 5280 §4.2.1.4).
   Any_Policy : constant Byte_Array := (16#55#, 16#1D#, 16#20#, 16#00#);

   --  Extended key usage purposes (id-kp = 1.3.6.1.5.5.7.3.x).
   EKU_Server_Auth  : constant Byte_Array :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#03#, 16#01#);
   EKU_Client_Auth  : constant Byte_Array :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#03#, 16#02#);
   EKU_Code_Signing : constant Byte_Array :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#03#, 16#03#);

   --  True iff the two octet strings are byte-for-byte equal.
   function Equals (Slice, Id : Byte_Array) return Boolean is
     (Slice'Length = Id'Length
      and then (for all I in 0 .. Slice'Length - 1 =>
                  Slice (Slice'First + I) = Id (Id'First + I)))
     with Global => null;

end SPARK.Certificates.OID;
