--  SPARK.Network.TLS.Types — fundamental octet buffers, bounded sizes, the
--  TLS 1.3 protocol code points, and the uniform failure-reason type used
--  across the SPARK core.
--
--  As in IKEv2.Types, wire scalar fields stay raw modular integers
--  (Octet/U16/U32) and code points are named constants of those types rather
--  than enumerations with representation clauses: parsing untrusted input then
--  never needs a validity check on a conversion, which keeps proof obligations
--  linear and the fail-fast comparisons explicit.
--
--  References: RFC 8446 (TLS 1.3); section numbers are cited at each group.
--  IANA "TLS Parameters" for the registries.

with Interfaces;
with SPARK.Crypto;

package SPARK.Network.TLS.Types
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
   subtype U64 is Interfaces.Unsigned_64;

   use type Octet;
   use type U16;
   use type U32;
   use type U64;

   --  ---- Bounds (RFC 8446 §5.1, §5.2) ------------------------------------
   --  A TLSPlaintext fragment is at most 2^14 octets (§5.1).  A TLSCiphertext
   --  inner plaintext may add up to 256 octets of content-type+padding, and
   --  the record adds a 5-octet header (§5.2).
   Max_Fragment   : constant := 2 ** 14;            --  16384, §5.1
   Record_Header  : constant := 5;                  --  type(1)+version(2)+len(2)
   Max_Cipher_Len : constant := Max_Fragment + 256; --  §5.2 length ceiling
   Max_Record     : constant := Max_Cipher_Len + Record_Header;  --  16645

   --  Largest single handshake message body we assemble or accept, and the
   --  largest running transcript (concatenation of handshake messages through
   --  the peer's Finished).  Comfortably fits an Ed25519 cert chain plus the
   --  hybrid key shares (CH ~1.3 kB, SH ~1.2 kB).
   Max_Handshake  : constant := 65_535;
   Max_Transcript : constant := 32_768;

   --  A buffer that is non-empty, 1-based, and within the record bound — the
   --  precondition shape the record/codec entry points share.
   function Valid_Buffer (B : Byte_Buffer) return Boolean is
     (B'First = 1 and then B'Last in 1 .. Max_Record)
     with Ghost;

   --  A 1-based buffer bounded by Max_Handshake (codec entry points).
   function Valid_HS_Buffer (B : Byte_Buffer) return Boolean is
     (B'First = 1 and then B'Last in 1 .. Max_Handshake)
     with Ghost;

   subtype Record_Index  is Positive range 1 .. Max_Record;
   subtype Record_Length is Natural  range 0 .. Max_Record;

   --  ---- Fixed cryptographic sizes for TLS_AES_128_GCM_SHA256 ------------
   Hash_Len   : constant := 32;  --  SHA-256 output / HMAC / secrets (§7.1)
   Key_Len    : constant := 16;  --  AES-128 key (§7.3)
   IV_Len     : constant := 12;  --  AEAD nonce / write_iv (§5.3, §7.3)
   Tag_Len    : constant := 16;  --  AES-GCM authentication tag (§5.2)
   Random_Len : constant := 32;  --  Hello random (§4.1.2, §4.1.3)
   X25519_Len : constant := 32;  --  RFC 7748 public/shared value

   subtype Hash_Output is Byte_Buffer (1 .. Hash_Len);
   subtype AEAD_Key     is Byte_Buffer (1 .. Key_Len);
   subtype AEAD_IV      is Byte_Buffer (1 .. IV_Len);
   subtype Hello_Random is Byte_Buffer (1 .. Random_Len);

   --  ---- Legacy / supported versions (RFC 8446 §4.1.2, §4.2.1) -----------
   TLS12_Version : constant U16 := 16#0303#;  --  legacy_record_version
   TLS13_Version : constant U16 := 16#0304#;  --  selected via supported_versions

   --  ---- Record content types (RFC 8446 §5.1) ----------------------------
   CT_Invalid           : constant Octet := 0;
   CT_Change_Cipher_Spec : constant Octet := 20;  --  accepted & dropped (§5)
   CT_Alert             : constant Octet := 21;
   CT_Handshake         : constant Octet := 22;
   CT_Application_Data  : constant Octet := 23;    --  also outer type of ciphertext

   --  ---- Handshake message types (RFC 8446 §4, Table) --------------------
   HT_Client_Hello         : constant Octet := 1;    --  §4.1.2
   HT_Server_Hello         : constant Octet := 2;    --  §4.1.3
   HT_New_Session_Ticket   : constant Octet := 4;    --  §4.6.1 (parsed, ignored)
   HT_End_Of_Early_Data    : constant Octet := 5;    --  §4.5 (unused: no 0-RTT)
   HT_Encrypted_Extensions : constant Octet := 8;    --  §4.3.1
   HT_Certificate          : constant Octet := 11;   --  §4.4.2
   HT_Certificate_Request  : constant Octet := 13;   --  §4.3.2
   HT_Certificate_Verify   : constant Octet := 15;   --  §4.4.3
   HT_Finished             : constant Octet := 20;   --  §4.4.4
   HT_Key_Update           : constant Octet := 24;   --  §4.6.3
   HT_Message_Hash         : constant Octet := 254;  --  §4.4.1 (HRR synthetic)

   --  ---- Extension types (RFC 8446 §4.2; RFC 6066 server_name) -----------
   EXT_Server_Name              : constant U16 := 0;    --  RFC 6066 §3
   EXT_Supported_Groups         : constant U16 := 10;   --  §4.2.7
   EXT_Signature_Algorithms     : constant U16 := 13;   --  §4.2.3
   EXT_Supported_Versions       : constant U16 := 43;   --  §4.2.1
   EXT_Cookie                   : constant U16 := 44;   --  §4.2.2
   EXT_PSK_Key_Exchange_Modes   : constant U16 := 45;   --  §4.2.9 (not sent)
   EXT_Signature_Algorithms_Cert : constant U16 := 50;  --  §4.2.3
   EXT_Key_Share                : constant U16 := 51;   --  §4.2.8

   --  ---- Named groups (RFC 8446 §4.2.7; X25519MLKEM768 draft §6) ---------
   Group_X25519        : constant U16 := 16#001D#;  --  29
   Group_X25519MLKEM768 : constant U16 := 16#11EC#; --  4588, hybrid

   --  ---- Signature schemes (RFC 8446 §4.2.3; RFC 8422 ed25519) -----------
   Sig_Ed25519        : constant U16 := 16#0807#;
   Sig_ECDSA_P256     : constant U16 := 16#0403#;  --  ecdsa_secp256r1_sha256
   Sig_RSA_PSS_SHA256 : constant U16 := 16#0804#;  --  rsa_pss_rsae_sha256

   --  ---- Cipher suite (RFC 8446 §B.4) ------------------------------------
   TLS_AES_128_GCM_SHA256 : constant U16 := 16#1301#;

   --  ---- Certificate type for CertificateEntry (RFC 8446 §4.4.2) ---------
   Cert_Type_X509 : constant Octet := 0;  --  certificate_type in legacy form

   --  ---- KeyUpdate request (RFC 8446 §4.6.3) -----------------------------
   Key_Update_Not_Requested : constant Octet := 0;
   Key_Update_Requested     : constant Octet := 1;

   --  ---- Alert levels and descriptions (RFC 8446 §6) ---------------------
   Alert_Level_Warning : constant Octet := 1;
   Alert_Level_Fatal   : constant Octet := 2;

   AD_Close_Notify            : constant Octet := 0;    --  §6.1
   AD_Unexpected_Message      : constant Octet := 10;
   AD_Bad_Record_MAC          : constant Octet := 20;
   AD_Record_Overflow         : constant Octet := 22;
   AD_Handshake_Failure       : constant Octet := 40;
   AD_Bad_Certificate         : constant Octet := 42;
   AD_Unsupported_Certificate : constant Octet := 43;
   AD_Certificate_Expired     : constant Octet := 45;
   AD_Certificate_Unknown     : constant Octet := 46;
   AD_Illegal_Parameter       : constant Octet := 47;
   AD_Unknown_CA              : constant Octet := 48;
   AD_Decode_Error            : constant Octet := 50;
   AD_Decrypt_Error           : constant Octet := 51;
   AD_Protocol_Version        : constant Octet := 70;
   AD_Internal_Error          : constant Octet := 80;
   AD_Missing_Extension       : constant Octet := 109;
   AD_Unsupported_Extension   : constant Octet := 110;
   AD_Certificate_Required    : constant Octet := 116;

   --  HelloRetryRequest sentinel: a ServerHello whose Random equals the
   --  SHA-256 of "HelloRetryRequest" is an HRR (RFC 8446 §4.1.3).
   HRR_Random : constant Hello_Random :=
     (16#CF#, 16#21#, 16#AD#, 16#74#, 16#E5#, 16#9A#, 16#61#, 16#11#,
      16#BE#, 16#1D#, 16#8C#, 16#02#, 16#1E#, 16#65#, 16#B8#, 16#91#,
      16#C2#, 16#A2#, 16#11#, 16#16#, 16#7A#, 16#BB#, 16#8C#, 16#5E#,
      16#07#, 16#9E#, 16#09#, 16#E2#, 16#C8#, 16#A8#, 16#33#, 16#9C#);

   --  Downgrade-protection sentinels: a TLS 1.3 client MUST abort if the last
   --  8 octets of a (non-HRR) ServerHello Random equal either of these
   --  (RFC 8446 §4.1.3).  "DOWNGRD" || 0x01 (TLS 1.2) or 0x00 (TLS 1.1-).
   Downgrade_TLS12 : constant Byte_Buffer (1 .. 8) :=
     (16#44#, 16#4F#, 16#57#, 16#4E#, 16#47#, 16#52#, 16#44#, 16#01#);
   Downgrade_TLS11 : constant Byte_Buffer (1 .. 8) :=
     (16#44#, 16#4F#, 16#57#, 16#4E#, 16#47#, 16#52#, 16#44#, 16#00#);

   --  ---- Uniform failure reasons (fail-fast Success/early-stop) ----------
   --  Every parsing or protocol step that can fail reports one of these, then
   --  the caller stops.  No exception is ever raised in the SPARK core.  Each
   --  maps to a TLS alert (see SPARK.Network.TLS.Alert).
   type Error_Kind is
     (No_Error,
      Truncated,            --  ran past the end of the input buffer
      Bad_Length,           --  a length field is malformed or out of range
      Decode_Error,         --  structurally malformed message (§6 decode_error)
      Bad_Version,          --  not TLS 1.3 / bad legacy version (protocol_version)
      Illegal_Parameter,    --  value out of range / downgrade sentinel (§4.1.3)
      Unexpected_Message,   --  message arrived in a state that forbids it
      Missing_Extension,    --  a required extension is absent (§4.2 / §9.2)
      Unsupported_Extension, --  a forbidden extension appeared (§4.2)
      No_Group_Match,       --  no mutually supported named group
      No_Cipher_Match,      --  peer did not offer TLS_AES_128_GCM_SHA256
      No_Sig_Match,         --  no mutually supported signature scheme
      Bad_Record_MAC,       --  AEAD tag check failed (§5.2)
      Record_Overflow,      --  record longer than the §5.2 ceiling
      Decrypt_Error,        --  Finished / CertificateVerify check failed (§4.4)
      Bad_Certificate,      --  certificate parse failed
      Cert_Untrusted,       --  chain did not validate to the trust anchor
      Seq_Exhausted,        --  record sequence number would wrap (§5.3)
      Buffer_Overflow,      --  output would exceed its buffer
      Internal_Error);      --  unexpected internal condition

end SPARK.Network.TLS.Types;
