--  IKEv2.Types — fundamental octet buffers, bounded sizes, protocol code
--  points, and the uniform failure-reason type used across the SPARK core.
--
--  Wire scalar fields stay as raw modular integers (Octet/U16/U32) and protocol
--  code points are named constants of those types, rather than enumerations with
--  representation clauses: parsing untrusted input then never needs a validity
--  check on a conversion, which keeps the proof obligations linear and the
--  fail-fast comparisons explicit.
--
--  References: RFC 7296 §3 (payload formats and code points), IANA "IKEv2
--  Parameters"; RFC 8031 (DH group 31); RFC 8247 §2 (transform IDs).

with Interfaces;
with SPARK.Crypto;

package IKEv2.Types
  with SPARK_Mode => On
is
   --  ---- Base scalar and buffer types ------------------------------------
   --  Byte_Buffer is *the same type* as the crypto library's Byte_Array
   --  (array (Positive range <>) of Unsigned_8), so slices pass straight into
   --  SPARK.Crypto.* with no copy or conversion.
   subtype Octet       is SPARK.Crypto.Byte;
   subtype Byte_Buffer is SPARK.Crypto.Byte_Array;

   subtype U16 is Interfaces.Unsigned_16;
   subtype U32 is Interfaces.Unsigned_32;

   use type Octet;
   use type U16;
   use type U32;

   --  Largest IKEv2 message we will assemble or accept.  Matches the X.509
   --  parser's Max_Object so certificates carried in CERT payloads fit, and
   --  keeps every length field inside a 16-bit range.
   Max_Message : constant := 65_535;

   --  A buffer that is non-empty, 1-based, and within the message bound — the
   --  precondition shape every public codec entry point shares (and exactly
   --  what SPARK.Certificates.Valid_Buffer requires of cert buffers).
   function Valid_Message_Buffer (B : Byte_Buffer) return Boolean is
     (B'First = 1 and then B'Last in 1 .. Max_Message)
     with Ghost;

   subtype Message_Index  is Positive range 1 .. Max_Message;
   subtype Message_Length is Natural  range 0 .. Max_Message;

   --  ---- Fixed sizes (RFC 7296 §3.1, §3.3.2) -----------------------------
   SPI_Size        : constant := 8;   --  IKE SPI, two per header
   Header_Size     : constant := 28;  --  fixed IKE header length
   Gen_Payload_Hdr : constant := 4;   --  generic payload header (§3.2)

   subtype SPI is Byte_Buffer (1 .. SPI_Size);

   --  ---- Major/minor version (RFC 7296 §3.1) -----------------------------
   IKE_Major_Version : constant Octet := 2;

   --  ---- Exchange types (RFC 7296 §3.1) ----------------------------------
   Exch_IKE_SA_INIT      : constant Octet := 34;
   Exch_IKE_AUTH         : constant Octet := 35;
   Exch_CREATE_CHILD_SA  : constant Octet := 36;
   Exch_INFORMATIONAL    : constant Octet := 37;
   Exch_IKE_INTERMEDIATE : constant Octet := 43;  --  RFC 9242

   --  ---- Header flags (RFC 7296 §3.1) ------------------------------------
   Flag_Initiator   : constant Octet := 16#08#;  --  bit 3: sent by initiator
   Flag_Version     : constant Octet := 16#10#;  --  bit 4: higher version
   Flag_Response    : constant Octet := 16#20#;  --  bit 5: response message

   --  ---- Payload types (RFC 7296 §3.2, Table 1) --------------------------
   PL_None     : constant Octet := 0;
   PL_SA       : constant Octet := 33;
   PL_KE       : constant Octet := 34;
   PL_IDi      : constant Octet := 35;
   PL_IDr      : constant Octet := 36;
   PL_CERT     : constant Octet := 37;
   PL_CERTREQ  : constant Octet := 38;
   PL_AUTH     : constant Octet := 39;
   PL_Nonce    : constant Octet := 40;
   PL_Notify   : constant Octet := 41;
   PL_Delete   : constant Octet := 42;
   PL_Vendor   : constant Octet := 43;
   PL_TSi      : constant Octet := 44;
   PL_TSr      : constant Octet := 45;
   PL_SK       : constant Octet := 46;  --  Encrypted and Authenticated
   PL_CP       : constant Octet := 47;
   PL_EAP      : constant Octet := 48;

   --  ---- Protocol IDs (RFC 7296 §3.3.1) ----------------------------------
   Proto_IKE : constant Octet := 1;
   Proto_ESP : constant Octet := 3;

   --  ---- Transform types (RFC 7296 §3.3.2) -------------------------------
   TT_ENCR  : constant Octet := 1;
   TT_PRF   : constant Octet := 2;
   TT_INTEG : constant Octet := 3;
   TT_DH    : constant Octet := 4;   --  "Key Exchange Method" (RFC 9370 rename)
   TT_ESN   : constant Octet := 5;
   --  Additional Key Exchange transform types (RFC 9370 §2.2.1); they share the
   --  Transform Type 4 ID registry.  We only use ADDKE1 (one PQ KEM).
   TT_ADDKE1 : constant Octet := 6;

   --  ---- Transform IDs we negotiate (RFC 8247 §2, RFC 8031, RFC 5282) ----
   ENCR_AES_GCM_16       : constant U16 := 20;   --  AES-GCM, 16-octet ICV
   PRF_HMAC_SHA2_256     : constant U16 := 5;
   DH_Curve25519         : constant U16 := 31;   --  group 31 (RFC 8031)
   ESN_No                : constant U16 := 0;     --  no extended sequence numbers

   --  Key Exchange Method IDs for ML-KEM (FIPS 203) in the Transform Type 4
   --  registry, used as ADDKE1 transforms for post-quantum key exchange.
   --  (IANA values; confirm against the registry for cross-vendor interop.)
   KE_ML_KEM_512  : constant U16 := 35;
   KE_ML_KEM_768  : constant U16 := 36;
   KE_ML_KEM_1024 : constant U16 := 37;

   --  Transform attribute: Key Length (RFC 7296 §3.3.5), type 14, format TV.
   Attr_Key_Length       : constant U16 := 14;
   AES_256_Key_Bits      : constant U16 := 256;

   --  ---- Identification types (RFC 7296 §3.5) ----------------------------
   ID_IPV4_ADDR : constant Octet := 1;
   ID_FQDN      : constant Octet := 2;
   ID_RFC822    : constant Octet := 3;  --  email address
   ID_IPV6_ADDR : constant Octet := 5;
   ID_KEY_ID    : constant Octet := 11;

   --  ---- Certificate encodings (RFC 7296 §3.6) ---------------------------
   Cert_X509_Sig : constant Octet := 4;   --  X.509 Certificate - Signature

   --  ---- Authentication methods (RFC 7296 §3.8, RFC 7427 §3) -------------
   Auth_RSA_Sig      : constant Octet := 1;
   Auth_Shared_Key   : constant Octet := 2;
   Auth_Digital_Sig  : constant Octet := 14;  --  RFC 7427 generic signature

   --  ---- Traffic selector types (RFC 7296 §3.13.1) -----------------------
   TS_IPV4_ADDR_RANGE : constant Octet := 7;
   TS_IPV6_ADDR_RANGE : constant Octet := 8;
   IP_Proto_Any       : constant Octet := 0;

   --  An IPv4 traffic selector (one address range + port range + protocol),
   --  used both to express gateway policy and to carry the negotiated selector.
   type Traffic_Selector is record
      Protocol   : Octet := IP_Proto_Any;
      Start_Port : U16   := 0;
      End_Port   : U16   := 16#FFFF#;
      Start_Addr : U32   := 0;             --  0.0.0.0
      End_Addr   : U32   := 16#FFFF_FFFF#; --  255.255.255.255
   end record;

   --  "Any" selector (0.0.0.0/0, all ports, all protocols).
   TS_Any : constant Traffic_Selector :=
     (Protocol => IP_Proto_Any, Start_Port => 0, End_Port => 16#FFFF#,
      Start_Addr => 0, End_Addr => 16#FFFF_FFFF#);

   --  ---- Notify message types we may send/recognise (RFC 7296 §3.10.1) ---
   N_INVALID_KE_PAYLOAD     : constant U16 := 17;
   N_NO_PROPOSAL_CHOSEN     : constant U16 := 14;
   N_AUTHENTICATION_FAILED  : constant U16 := 24;
   --  Status notify advertising supported signature hashes (RFC 7427 §4); its
   --  presence is what selects AUTH method 14 (Digital Signature, RFC 8420).
   N_SIGNATURE_HASH_ALGORITHMS : constant U16 := 16431;
   --  Status notify: support for the IKE_INTERMEDIATE exchange (RFC 9242 §3.1).
   N_INTERMEDIATE_EXCHANGE_SUPPORTED : constant U16 := 16438;
   Hash_SHA2_256 : constant U16 := 2;
   Hash_SHA2_384 : constant U16 := 3;
   Hash_SHA2_512 : constant U16 := 4;
   --  "Identity" hash: REQUIRED for EdDSA/Ed25519 signature auth (RFC 8420 §2);
   --  a peer must advertise it to signal it can verify Ed25519 signatures.
   Hash_Identity : constant U16 := 5;

   --  ---- Uniform failure reasons (fail-fast Success/early-stop) ----------
   --  Every parsing or protocol step that can fail reports one of these, then
   --  the caller stops.  No exception is ever raised in the SPARK core.
   type Error_Kind is
     (No_Error,
      Truncated,            --  ran past the end of the input buffer
      Bad_Length,           --  a length field is malformed or out of range
      Bad_Version,          --  IKE major version is not 2
      Unexpected_Payload,   --  a required payload is missing or duplicated
      No_Proposal_Match,    --  peer offered no acceptable transform set
      Bad_Nonce,            --  nonce length outside RFC 7296 §2.10 bounds
      Bad_KE,               --  key-exchange payload wrong group or length
      Decrypt_Failed,       --  AEAD tag check failed on an SK payload
      Auth_Failed,          --  AUTH signature did not verify
      Cert_Failed,          --  certificate parse or trust check failed
      Buffer_Overflow,      --  output would exceed Max_Message
      State_Error);         --  message arrived in an unexpected state

end IKEv2.Types;
