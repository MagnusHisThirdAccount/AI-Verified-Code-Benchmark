--  SPARK.Network.TLS.Handshake — structural parse/serialize of the TLS 1.3
--  handshake messages and extensions in our scope (RFC 8446 §4).  This unit is
--  stateless and does no crypto: it turns bytes into the few fields the state
--  machine needs (as spans into the input buffer, like the X.509 parser) and
--  assembles outgoing messages.  All reads go through the bounds-checked Wire
--  cursor, so parsing untrusted input is AoRTE by construction.
--
--  Messages: ClientHello (§4.1.2), ServerHello/HelloRetryRequest (§4.1.3/§4.1.4),
--  EncryptedExtensions (§4.3.1), CertificateRequest (§4.3.2), Certificate
--  (§4.4.2), CertificateVerify (§4.4.3), Finished (§4.4.4), KeyUpdate (§4.6.3).
--  Extensions: supported_versions, supported_groups, key_share,
--  signature_algorithms(_cert), server_name, cookie.

with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;

package SPARK.Network.TLS.Handshake
  with SPARK_Mode => On
is
   --  A region of the buffer being parsed: bytes First .. First + Len - 1.
   type Span is record
      First : Positive := 1;
      Len   : Natural  := 0;
   end record;

   --  Fixed key-share sizes for our groups (RFC 8446 §4.2.8.2; hybrid draft §3).
   X25519_Share_Len : constant := 32;
   Hybrid_Share_CH  : constant := 1216;   --  ML-KEM-768 ek (1184) || x25519 (32)
   Hybrid_Share_SH  : constant := 1120;   --  ML-KEM-768 ct (1088) || x25519 (32)
   --  Upper bound on any key_share (the ML-KEM length functions are symbolic to
   --  the prover, so shares are bounded rather than fixed; see Groups.Max_Share).
   Max_Key_Share    : constant := 1_700;

   ---------------------------------------------------------------------------
   --  Handshake framing
   ---------------------------------------------------------------------------

   --  Read the 4-octet handshake header (type || uint24 length) at the start of
   --  Buf and return the body span.  Err /= No_Error if truncated or the body
   --  length exceeds the buffer.
   procedure Read_Header
     (Buf      : Byte_Buffer;
      Msg_Type : out Octet;
      Body_Sp  : out Span;
      Err      : out Error_Kind)
     with Global => null, Always_Terminates => True,
          Pre  => Valid_HS_Buffer (Buf),
          Post => (if Err = No_Error then
                     Body_Sp.First = Buf'First + 4
                     and then (if Body_Sp.Len > 0 then
                                 Body_Sp.First + Body_Sp.Len - 1 <= Buf'Last));

   ---------------------------------------------------------------------------
   --  ClientHello (§4.1.2)
   ---------------------------------------------------------------------------

   type Client_Hello is record
      Status        : Error_Kind := Decode_Error;
      Random        : Hello_Random := (others => 0);
      Legacy_Sid    : Span;            --  legacy_session_id, to echo (§4.1.3)
      Has_AES128GCM : Boolean := False; --  offered TLS_AES_128_GCM_SHA256
      Has_TLS13     : Boolean := False; --  supported_versions has 0x0304
      Offer_X25519  : Boolean := False; --  supported_groups has x25519
      Offer_Hybrid  : Boolean := False; --  supported_groups has X25519MLKEM768
      X25519_Share  : Span;            --  key_share entry for x25519 (if any)
      Has_X_Share   : Boolean := False;
      Hybrid_Share  : Span;            --  key_share entry for hybrid (if any)
      Has_H_Share   : Boolean := False;
      Has_Ed25519   : Boolean := False; --  signature_algorithms has ed25519
      SNI           : Span;            --  server_name host (if any)
      Has_SNI       : Boolean := False;
      Cookie        : Span;            --  cookie echo (if any, post-HRR)
      Has_Cookie    : Boolean := False;
   end record;

   --  Parse a complete ClientHello message (4-octet header included).
   procedure Parse_Client_Hello (Msg : Byte_Buffer; CH : out Client_Hello)
     with Global => null, Always_Terminates => True,
          Pre => Valid_HS_Buffer (Msg);

   --  Build a complete ClientHello handshake message (header + body).  The
   --  client always offers x25519; if Offer_Hybrid, it also offers and sends a
   --  key_share for X25519MLKEM768.  A non-empty Cookie is echoed (post-HRR,
   --  §4.2.2).  Server_Name (if non-empty) is sent as SNI (RFC 6066).
   --  Offer_X25519 controls whether the x25519 group/key_share is included;
   --  Offer_Hybrid controls X25519MLKEM768.  At least one must be true.
   procedure Build_Client_Hello
     (Random        : Hello_Random;
      Legacy_Sid    : Byte_Buffer;       --  32 octets (middlebox compat)
      Offer_X25519  : Boolean;
      X25519_Share  : Byte_Buffer;       --  32 octets, used iff Offer_X25519
      Offer_Hybrid  : Boolean;
      Hybrid_Share  : Byte_Buffer;       --  used iff Offer_Hybrid
      Cookie        : Byte_Buffer;       --  empty = omit
      Server_Name   : String;            --  empty = omit
      Out_Buf       : out Byte_Buffer;
      Out_Len       : out Natural;
      Success       : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Legacy_Sid'Length = 32
                  and then (Offer_X25519 or else Offer_Hybrid)
                  and then X25519_Share'Length = X25519_Share_Len
                  and then Hybrid_Share'Length in 1 .. Max_Key_Share
                  and then Cookie'Length <= 255
                  and then Server_Name'Length <= 255
                  and then Out_Buf'First = 1
                  and then Out_Buf'Last in 1 .. Max_Handshake,
          Post => Out_Len <= Out_Buf'Last;

   ---------------------------------------------------------------------------
   --  ServerHello / HelloRetryRequest (§4.1.3, §4.1.4)
   ---------------------------------------------------------------------------

   type Server_Hello is record
      Status         : Error_Kind := Decode_Error;
      Is_HRR         : Boolean := False;   --  Random = SHA256("HelloRetryRequest")
      Downgrade      : Boolean := False;   --  TLS 1.2/1.1 downgrade sentinel (§4.1.3)
      Cipher_Suite   : U16 := 0;
      Has_TLS13      : Boolean := False;   --  supported_versions selected 0x0304
      Selected_Group : U16 := 0;           --  key_share group (or HRR group)
      Has_Key_Share  : Boolean := False;
      Key_Share      : Span;               --  server key_exchange (empty for HRR)
      Legacy_Sid     : Span;               --  echoed legacy_session_id
      Cookie         : Span;               --  HRR cookie (to echo)
      Has_Cookie     : Boolean := False;
   end record;

   procedure Parse_Server_Hello (Msg : Byte_Buffer; SH : out Server_Hello)
     with Global => null, Always_Terminates => True,
          Pre => Valid_HS_Buffer (Msg);

   --  Build a ServerHello (§4.1.3).  Selected_Group/Server_Share give the
   --  negotiated key_share; for an HRR use Build_Hello_Retry_Request instead.
   procedure Build_Server_Hello
     (Random         : Hello_Random;
      Legacy_Sid     : Byte_Buffer;        --  echo of client's (0..32)
      Selected_Group : U16;
      Server_Share   : Byte_Buffer;        --  32 (x25519) or 1120 (hybrid)
      Out_Buf        : out Byte_Buffer;
      Out_Len        : out Natural;
      Success        : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Legacy_Sid'Length <= 32
                  and then Server_Share'Length in 1 .. Max_Key_Share
                  and then Out_Buf'First = 1
                  and then Out_Buf'Last in 1 .. Max_Handshake,
          Post => Out_Len <= Out_Buf'Last;

   --  Build a HelloRetryRequest (a ServerHello with the special Random and a
   --  key_share extension carrying only the selected group; §4.1.4).
   procedure Build_Hello_Retry_Request
     (Legacy_Sid     : Byte_Buffer;
      Selected_Group : U16;
      Cookie         : Byte_Buffer;        --  empty = omit
      Out_Buf        : out Byte_Buffer;
      Out_Len        : out Natural;
      Success        : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Legacy_Sid'Length <= 32
                  and then Cookie'Length <= 255
                  and then Out_Buf'First = 1
                  and then Out_Buf'Last in 1 .. Max_Handshake,
          Post => Out_Len <= Out_Buf'Last;

   ---------------------------------------------------------------------------
   --  EncryptedExtensions (§4.3.1) — we send an empty list; on receipt we only
   --  check it is well formed (the contents are not needed in our scope).
   ---------------------------------------------------------------------------

   procedure Build_Encrypted_Extensions
     (Out_Buf : out Byte_Buffer; Out_Len : out Natural; Success : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Out_Buf'First = 1 and then Out_Buf'Last in 1 .. Max_Handshake,
          Post => Out_Len <= Out_Buf'Last;

   ---------------------------------------------------------------------------
   --  Certificate (§4.4.2) — one X.509 entry, empty certificate_request_context.
   ---------------------------------------------------------------------------

   --  Parse a Certificate body, returning the span of the first (leaf)
   --  certificate's DER.  Has_Cert = False if the list is empty.
   procedure Parse_Certificate
     (Msg      : Byte_Buffer;
      Leaf     : out Span;
      Has_Cert : out Boolean;
      Err      : out Error_Kind)
     with Global => null, Always_Terminates => True,
          Pre  => Valid_HS_Buffer (Msg),
          Post => (if Err = No_Error and then Has_Cert and then Leaf.Len > 0 then
                     Leaf.First in Msg'Range
                     and then Leaf.Len <= Msg'Last
                     and then Leaf.First + Leaf.Len - 1 <= Msg'Last);

   --  Parse every CertificateEntry from a Certificate message (leaf first).
   --  Count = 0 for an empty Certificate (declined auth).  Each returned span
   --  with Len > 0 lies fully inside Msg.
   Max_Cert_Entries : constant := 6;
   type Cert_Span_Array is array (1 .. Max_Cert_Entries) of Span;

   procedure Parse_Certificate_Chain
     (Msg   : Byte_Buffer;
      Certs : out Cert_Span_Array;
      Count : out Natural;
      Err   : out Error_Kind)
     with Global => null, Always_Terminates => True,
          Pre  => Valid_HS_Buffer (Msg),
          Post => Count <= Max_Cert_Entries
                  and then (for all K in 1 .. Count =>
                              (if Certs (K).Len > 0 then
                                 Certs (K).First in Msg'Range
                                 and then Certs (K).Len <= Msg'Last
                                 and then Certs (K).First + Certs (K).Len - 1
                                            <= Msg'Last));

   --  Build a Certificate message carrying a single DER cert (empty context).
   procedure Build_Certificate
     (Cert_DER : Byte_Buffer;
      Out_Buf  : out Byte_Buffer;
      Out_Len  : out Natural;
      Success  : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Cert_DER'Length in 1 .. Max_Handshake - 16
                  and then Out_Buf'First = 1
                  and then Out_Buf'Last in 1 .. Max_Handshake,
          Post => Out_Len <= Out_Buf'Last;

   --  Build an empty Certificate message (no certs) — used to decline client
   --  authentication when we have no certificate (§4.4.2).
   procedure Build_Empty_Certificate
     (Out_Buf : out Byte_Buffer; Out_Len : out Natural; Success : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Out_Buf'First = 1 and then Out_Buf'Last in 1 .. Max_Handshake,
          Post => Out_Len <= Out_Buf'Last;

   ---------------------------------------------------------------------------
   --  CertificateVerify (§4.4.3)
   ---------------------------------------------------------------------------

   procedure Parse_Certificate_Verify
     (Msg       : Byte_Buffer;
      Scheme    : out U16;
      Signature : out Span;
      Err       : out Error_Kind)
     with Global => null, Always_Terminates => True,
          Pre  => Valid_HS_Buffer (Msg),
          Post => (if Err = No_Error and then Signature.Len > 0 then
                     Signature.First in Msg'Range
                     and then Signature.Len <= Msg'Last
                     and then Signature.First + Signature.Len - 1 <= Msg'Last);

   --  Build a CertificateVerify with signature scheme ed25519 (§4.4.3).
   procedure Build_Certificate_Verify
     (Sig     : Byte_Buffer;            --  64-octet Ed25519 signature
      Out_Buf : out Byte_Buffer;
      Out_Len : out Natural;
      Success : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Sig'Length = 64
                  and then Out_Buf'First = 1
                  and then Out_Buf'Last in 1 .. Max_Handshake,
          Post => Out_Len <= Out_Buf'Last;

   ---------------------------------------------------------------------------
   --  Finished (§4.4.4) — body is exactly the verify_data (Hash_Len octets).
   ---------------------------------------------------------------------------

   procedure Parse_Finished
     (Msg         : Byte_Buffer;
      Verify_Data : out Hash_Output;
      Err         : out Error_Kind)
     with Global => null, Always_Terminates => True,
          Pre => Valid_HS_Buffer (Msg);

   procedure Build_Finished
     (Verify_Data : Hash_Output;
      Out_Buf     : out Byte_Buffer;
      Out_Len     : out Natural;
      Success     : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Out_Buf'First = 1 and then Out_Buf'Last in 1 .. Max_Handshake,
          Post => Out_Len <= Out_Buf'Last;

   ---------------------------------------------------------------------------
   --  CertificateRequest (§4.3.2) — we send a minimal one (empty context,
   --  signature_algorithms = ed25519); on receipt we only note its presence.
   ---------------------------------------------------------------------------

   procedure Build_Certificate_Request
     (Out_Buf : out Byte_Buffer; Out_Len : out Natural; Success : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Out_Buf'First = 1 and then Out_Buf'Last in 1 .. Max_Handshake,
          Post => Out_Len <= Out_Buf'Last;

   ---------------------------------------------------------------------------
   --  KeyUpdate (§4.6.3) — body is a single update_requested octet.
   ---------------------------------------------------------------------------

   procedure Parse_Key_Update
     (Msg       : Byte_Buffer;
      Requested : out Boolean;
      Err       : out Error_Kind)
     with Global => null, Always_Terminates => True,
          Pre => Valid_HS_Buffer (Msg);

   procedure Build_Key_Update
     (Requested : Boolean;
      Out_Buf   : out Byte_Buffer;
      Out_Len   : out Natural;
      Success   : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Out_Buf'First = 1 and then Out_Buf'Last in 1 .. Max_Handshake,
          Post => Out_Len <= Out_Buf'Last;

end SPARK.Network.TLS.Handshake;
