--  Composite-PQC X.509 CA chain verifier — root namespace package.
--
--  Verifies X.509 certificate chains whose CA signatures use the IETF LAMPS
--  composite algorithm id-MLDSA65-Ed25519-SHA512
--  (draft-ietf-lamps-pq-composite-sigs-19): a post-quantum ML-DSA-65 signature
--  AND a classical Ed25519 signature, both over the same message representative.
--
--  Pure namespace + shared types.  Byte_Array is the SPARK.Crypto byte
--  string (shared by the Ed25519 and SHA-2 primitives we call); the ML-DSA
--  primitive uses a distinct-but-convertible array type, converted at the call
--  boundary in SPARK.Certificates.Composite_Sig.

with Interfaces;
with SPARK.Crypto;

package SPARK.Certificates
  with SPARK_Mode => On
is
   subtype Byte       is Interfaces.Unsigned_8;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;  --  1-based, Positive index

   --  Upper bound on any single DER object we parse (one certificate's DER).
   --  A composite cert is ~6 KB (1984-byte SPKI + 3373-byte signature + names);
   --  64 KiB is a comfortable, proof-friendly ceiling.
   Max_Object : constant := 65_535;

   --  The canonical precondition shared by every routine that parses untrusted
   --  bytes: a non-empty, 1-based buffer no larger than one object.  Named once
   --  here so the contracts read `Pre => Valid_Buffer (Buf)` instead of repeating
   --  `Buf'First = 1 and then Buf'Last in 1 .. Max_Object` in ~30 places.
   function Valid_Buffer (Buf : Byte_Array) return Boolean is
     (Buf'First = 1 and then Buf'Last in 1 .. Max_Object)
     with Global => null;

   --  Result of a structural DER/X.509 parse.
   type Parse_Status is
     (Parse_OK,
      Truncated,        --  ran past the end of the buffer
      Bad_Tag,          --  unexpected ASN.1 tag
      Bad_Length,       --  malformed or oversized length octets
      Too_Deep,         --  nesting exceeded the bounded depth
      Unexpected);      --  structurally valid DER but not the shape we require

   --  Result of a signature / chain verification.
   type Verify_Status is
     (Valid,
      Bad_Signature,        --  a component signature did not verify
      Bad_Encoding,         --  could not parse a certificate or key
      Unknown_Algorithm,    --  signature/SPKI algorithm OID is not the composite OID
      Not_Yet_Valid,        --  current time is before notBefore
      Expired,              --  current time is after notAfter
      Broken_Chain,         --  subject/issuer linkage does not hold
      Not_A_CA,             --  an issuer lacks basicConstraints cA = TRUE
      Unknown_Critical_Ext,    --  a certificate has an unrecognized critical extension
      Bad_Key_Usage,           --  keyUsage inconsistency (issuer lacks keyCertSign,
                               --  or a non-CA asserts keyCertSign)
      Bad_Ext_Key_Usage,       --  a child's EKU is not permitted by its issuer's EKU
      Path_Len_Exceeded,       --  basicConstraints pathLenConstraint violated
      Name_Constraint_Violation, --  a name violates an ancestor's nameConstraints
      Revoked,                 --  the certificate's serial is revoked (CRL or OCSP)
      Cert_Status_Unknown,     --  an OCSP responder does not know the certificate
      Policy_Violation);       --  the chain does not satisfy a required certificate policy

end SPARK.Certificates;
