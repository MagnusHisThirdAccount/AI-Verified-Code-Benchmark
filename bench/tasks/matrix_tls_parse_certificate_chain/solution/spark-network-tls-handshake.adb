with SPARK.Network.TLS.Wire;

package body SPARK.Network.TLS.Handshake
  with SPARK_Mode => On
is
   package W renames SPARK.Network.TLS.Wire;

   subtype Cursor is W.Cursor;
   subtype U24    is W.U24;

   use type Octet;
   use type U16;
   use type U32;
   use type Byte_Buffer;

   ---------------------------------------------------------------------------
   --  Builder framing helpers
   ---------------------------------------------------------------------------

   --  Write a handshake header (type + placeholder uint24 length); the body
   --  follows.  End_Msg patches the length once the body is written.
   procedure Begin_Msg (Buf : in out Byte_Buffer; C : in out Cursor; Mt : Octet)
     with Pre => W.Valid_Wire_Buffer (Buf) is
   begin
      W.Put_U8 (Buf, C, Mt);
      W.Put_U24 (Buf, C, 0);
   end Begin_Msg;

   procedure End_Msg
     (Buf : in out Byte_Buffer; C : Cursor;
      Out_Len : out Natural; Success : out Boolean)
     with Pre  => W.Valid_Wire_Buffer (Buf),
          Post => Out_Len <= Buf'Last is
      Ok2 : Boolean := True;
   begin
      if C.Ok and then W.Consumed (C) in 4 .. Buf'Last then
         W.Poke_U24 (Buf, 2, U24 (W.Consumed (C) - 4), Ok2);
         Out_Len := W.Consumed (C);
         Success := Ok2;
      else
         Out_Len := 0;
         Success := False;
      end if;
   end End_Msg;

   --  Open a 2-octet (resp. 1-octet) length-prefixed vector: write a
   --  placeholder and return its position; Close patches it to the content
   --  length written since.
   procedure Open16 (Buf : in out Byte_Buffer; C : in out Cursor; Pos : out Natural)
     with Pre => W.Valid_Wire_Buffer (Buf) is
   begin
      Pos := W.Consumed (C) + 1;
      W.Put_U16 (Buf, C, 0);
   end Open16;

   procedure Close16 (Buf : in out Byte_Buffer; C : Cursor; Pos : Natural;
                      Ok : in out Boolean)
     with Pre => W.Valid_Wire_Buffer (Buf) is
   begin
      if C.Ok and then Pos >= 1 and then W.Consumed (C) > Pos then
         W.Poke_U16 (Buf, Pos, U16 (W.Consumed (C) - Pos - 1), Ok);
      else
         Ok := False;
      end if;
   end Close16;

   procedure Open8 (Buf : in out Byte_Buffer; C : in out Cursor; Pos : out Natural)
     with Pre => W.Valid_Wire_Buffer (Buf) is
   begin
      Pos := W.Consumed (C) + 1;
      W.Put_U8 (Buf, C, 0);
   end Open8;

   procedure Close8 (Buf : in out Byte_Buffer; C : Cursor; Pos : Natural;
                     Ok : in out Boolean)
     with Pre => W.Valid_Wire_Buffer (Buf) is
      Len : Natural;
   begin
      if C.Ok and then Pos >= 1 and then W.Consumed (C) >= Pos then
         Len := W.Consumed (C) - Pos;
         if Len <= 255 then
            W.Poke_U8 (Buf, Pos, Octet (Len), Ok);
         else
            Ok := False;
         end if;
      else
         Ok := False;
      end if;
   end Close8;

   procedure Put_String (Buf : in out Byte_Buffer; C : in out Cursor; S : String)
     with Pre => W.Valid_Wire_Buffer (Buf) is
   begin
      for I in S'Range loop
         W.Put_U8 (Buf, C, Octet (Character'Pos (S (I)) mod 256));
      end loop;
   end Put_String;

   ---------------------------------------------------------------------------
   --  Parsing helpers
   ---------------------------------------------------------------------------

   --  True if the U16 value Want appears in the list of big-endian U16s in
   --  Buf (First .. First + Len - 1).
   function Contains_U16
     (Buf : Byte_Buffer; First : W.Cursor_Pos; Len : Natural; Want : U16)
      return Boolean
     with Pre => W.Valid_Wire_Buffer (Buf)
                 and then (Len = 0
                           or else (First <= Buf'Last
                                    and then Len <= Buf'Last - First + 1))
   is
      C : Cursor := (Pos => First, Ok => True);
      End_Pos : constant Natural := First + Len;
      V : U16;
   begin
      while C.Ok and then End_Pos >= C.Pos and then End_Pos - C.Pos >= 2 loop
         pragma Loop_Variant (Increases => C.Pos);
         W.Get_U16 (Buf, C, V);
         if C.Ok and then V = Want then
            return True;
         end if;
      end loop;
      return False;
   end Contains_U16;

   --  Find the extension of type Want within the extensions block
   --  Buf (Block_First .. Block_First + Block_Len - 1); return its data span.
   procedure Find_Ext
     (Buf         : Byte_Buffer;
      Block_First : W.Cursor_Pos;
      Block_Len   : Natural;
      Want        : U16;
      Found       : out Boolean;
      Data        : out Span)
     with Pre => W.Valid_Wire_Buffer (Buf)
                 and then (Block_Len = 0
                           or else (Block_First <= Buf'Last
                                    and then Block_Len <= Buf'Last - Block_First + 1)),
          Post => (if Found and then Data.Len > 0 then
                     Data.First <= Buf'Last
                     and then Data.Len <= Buf'Last - Data.First + 1)
   is
      C : Cursor := (Pos => Block_First, Ok => True);
      End_Pos : constant Natural := Block_First + Block_Len;
      ET, EL : U16;
      DF : W.Cursor_Pos;
   begin
      Found := False;
      Data := (First => 1, Len => 0);
      while C.Ok and then End_Pos >= C.Pos and then End_Pos - C.Pos >= 4 loop
         pragma Loop_Variant (Increases => C.Pos);
         W.Get_U16 (Buf, C, ET);
         W.Get_U16 (Buf, C, EL);
         exit when not C.Ok;
         exit when End_Pos < C.Pos or else End_Pos - C.Pos < Natural (EL);
         W.Get_Span (Buf, C, Natural (EL), DF);
         exit when not C.Ok;
         if ET = Want then
            Found := True;
            Data := (First => DF, Len => Natural (EL));
            return;
         end if;
      end loop;
   end Find_Ext;

   ---------------------------------------------------------------------------
   --  Handshake header
   ---------------------------------------------------------------------------

   procedure Read_Header
     (Buf : Byte_Buffer; Msg_Type : out Octet; Body_Sp : out Span;
      Err : out Error_Kind)
   is
      C   : Cursor;
      L24 : W.U24;
      DF  : W.Cursor_Pos;
   begin
      Body_Sp := (First => 1, Len => 0);
      Err := No_Error;
      W.Get_U8 (Buf, C, Msg_Type);
      W.Get_U24 (Buf, C, L24);
      if not C.Ok then
         Err := Truncated;
         return;
      end if;
      W.Get_Span (Buf, C, Natural (L24), DF);
      if not C.Ok then
         Err := Decode_Error;
         return;
      end if;
      Body_Sp := (First => DF, Len => Natural (L24));
   end Read_Header;

   ---------------------------------------------------------------------------
   --  ClientHello
   ---------------------------------------------------------------------------

   procedure Parse_Client_Hello (Msg : Byte_Buffer; CH : out Client_Hello) is
      Mt   : Octet;
      Body_Sp : Span;
      Err  : Error_Kind;
      C    : Cursor;
      Found : Boolean;
      Ext  : Span;
   begin
      CH := (Status => Decode_Error, others => <>);
      Read_Header (Msg, Mt, Body_Sp, Err);
      if Err /= No_Error or else Mt /= HT_Client_Hello or else Body_Sp.Len < 38
      then
         return;
      end if;

      C := (Pos => Body_Sp.First, Ok => True);
      --  legacy_version (2), random (32).
      W.Skip (Msg, C, 2);
      W.Get_Bytes (Msg, C, CH.Random);
      --  legacy_session_id<0..32>.
      declare
         Sid_Len : Octet;
         SF : W.Cursor_Pos;
      begin
         W.Get_U8 (Msg, C, Sid_Len);
         W.Get_Span (Msg, C, Natural (Sid_Len), SF);
         if not C.Ok then return; end if;
         CH.Legacy_Sid := (First => SF, Len => Natural (Sid_Len));
      end;
      --  cipher_suites<2..2^16-2>.
      declare
         CS_Len : U16;
         CF : W.Cursor_Pos;
      begin
         W.Get_U16 (Msg, C, CS_Len);
         W.Get_Span (Msg, C, Natural (CS_Len), CF);
         if not C.Ok then return; end if;
         CH.Has_AES128GCM :=
           Contains_U16 (Msg, CF, Natural (CS_Len), TLS_AES_128_GCM_SHA256);
      end;
      --  legacy_compression_methods<1..2^8-1>.
      declare
         Comp_Len : Octet;
      begin
         W.Get_U8 (Msg, C, Comp_Len);
         W.Skip (Msg, C, Natural (Comp_Len));
      end;
      --  extensions<8..2^16-1>.
      declare
         Ext_Len : U16;
         EF : W.Cursor_Pos;
      begin
         W.Get_U16 (Msg, C, Ext_Len);
         W.Get_Span (Msg, C, Natural (Ext_Len), EF);
         if not C.Ok then return; end if;

         --  supported_versions: list of versions, inner 1-octet length.
         Find_Ext (Msg, EF, Natural (Ext_Len), EXT_Supported_Versions, Found, Ext);
         if Found and then Ext.Len >= 1 then
            CH.Has_TLS13 :=
              Contains_U16 (Msg, Ext.First + 1,
                            (if Ext.Len >= 1 then Ext.Len - 1 else 0),
                            TLS13_Version);
         end if;

         --  supported_groups: inner 2-octet length, then NamedGroups.
         Find_Ext (Msg, EF, Natural (Ext_Len), EXT_Supported_Groups, Found, Ext);
         if Found and then Ext.Len >= 2 then
            CH.Offer_X25519 :=
              Contains_U16 (Msg, Ext.First + 2, Ext.Len - 2, Group_X25519);
            CH.Offer_Hybrid :=
              Contains_U16 (Msg, Ext.First + 2, Ext.Len - 2, Group_X25519MLKEM768);
         end if;

         --  signature_algorithms: inner 2-octet length, then SignatureSchemes.
         Find_Ext (Msg, EF, Natural (Ext_Len), EXT_Signature_Algorithms, Found, Ext);
         if Found and then Ext.Len >= 2 then
            CH.Has_Ed25519 :=
              Contains_U16 (Msg, Ext.First + 2, Ext.Len - 2, Sig_Ed25519);
         end if;

         --  key_share: client_shares, inner 2-octet length, then entries.
         Find_Ext (Msg, EF, Natural (Ext_Len), EXT_Key_Share, Found, Ext);
         if Found and then Ext.Len >= 2 then
            declare
               KC : Cursor := (Pos => Ext.First, Ok => True);
               KEnd : constant Natural := Ext.First + Ext.Len;
               G, KL : U16;
               KF : W.Cursor_Pos;
            begin
               W.Skip (Msg, KC, 2);         --  client_shares length
               while KC.Ok and then KEnd >= KC.Pos and then KEnd - KC.Pos >= 4 loop
                  pragma Loop_Variant (Increases => KC.Pos);
                  W.Get_U16 (Msg, KC, G);
                  W.Get_U16 (Msg, KC, KL);
                  exit when not KC.Ok;
                  exit when KEnd < KC.Pos or else KEnd - KC.Pos < Natural (KL);
                  W.Get_Span (Msg, KC, Natural (KL), KF);
                  exit when not KC.Ok;
                  if G = Group_X25519 then
                     CH.X25519_Share := (First => KF, Len => Natural (KL));
                     CH.Has_X_Share := True;
                  elsif G = Group_X25519MLKEM768 then
                     CH.Hybrid_Share := (First => KF, Len => Natural (KL));
                     CH.Has_H_Share := True;
                  end if;
               end loop;
            end;
         end if;

         --  server_name (optional): list, name_type 0, then HostName.
         Find_Ext (Msg, EF, Natural (Ext_Len), EXT_Server_Name, Found, Ext);
         if Found and then Ext.Len >= 5 then
            CH.SNI := (First => Ext.First + 5, Len => Ext.Len - 5);
            CH.Has_SNI := Ext.Len > 5;
         end if;

         --  cookie (optional, post-HRR): inner 2-octet length.
         Find_Ext (Msg, EF, Natural (Ext_Len), EXT_Cookie, Found, Ext);
         if Found and then Ext.Len >= 2 then
            CH.Cookie := (First => Ext.First + 2, Len => Ext.Len - 2);
            CH.Has_Cookie := Ext.Len > 2;
         end if;
      end;

      CH.Status := No_Error;
   end Parse_Client_Hello;

   procedure Build_Client_Hello
     (Random        : Hello_Random;
      Legacy_Sid    : Byte_Buffer;
      Offer_X25519  : Boolean;
      X25519_Share  : Byte_Buffer;
      Offer_Hybrid  : Boolean;
      Hybrid_Share  : Byte_Buffer;
      Cookie        : Byte_Buffer;
      Server_Name   : String;
      Out_Buf       : out Byte_Buffer;
      Out_Len       : out Natural;
      Success       : out Boolean)
   is
      C : Cursor;
      Ext_Pos, P : Natural;
      Ok : Boolean := True;
   begin
      Out_Buf := (others => 0);
      Begin_Msg (Out_Buf, C, HT_Client_Hello);
      W.Put_U16 (Out_Buf, C, TLS12_Version);     --  legacy_version
      W.Put_Bytes (Out_Buf, C, Byte_Buffer (Random));
      --  legacy_session_id
      W.Put_U8 (Out_Buf, C, Octet (Legacy_Sid'Length));
      W.Put_Bytes (Out_Buf, C, Legacy_Sid);
      --  cipher_suites = { TLS_AES_128_GCM_SHA256 }
      W.Put_U16 (Out_Buf, C, 2);
      W.Put_U16 (Out_Buf, C, TLS_AES_128_GCM_SHA256);
      --  legacy_compression_methods = { 0 }
      W.Put_U8 (Out_Buf, C, 1);
      W.Put_U8 (Out_Buf, C, 0);

      --  extensions
      Open16 (Out_Buf, C, Ext_Pos);

      --  supported_versions = { 0x0304 }
      W.Put_U16 (Out_Buf, C, EXT_Supported_Versions);
      W.Put_U16 (Out_Buf, C, 3);
      W.Put_U8  (Out_Buf, C, 2);
      W.Put_U16 (Out_Buf, C, TLS13_Version);

      --  supported_groups
      W.Put_U16 (Out_Buf, C, EXT_Supported_Groups);
      Open16 (Out_Buf, C, P);
      declare
         GP : Natural;
      begin
         Open16 (Out_Buf, C, GP);
         if Offer_X25519 then
            W.Put_U16 (Out_Buf, C, Group_X25519);
         end if;
         if Offer_Hybrid then
            W.Put_U16 (Out_Buf, C, Group_X25519MLKEM768);
         end if;
         Close16 (Out_Buf, C, GP, Ok);
      end;
      Close16 (Out_Buf, C, P, Ok);

      --  signature_algorithms = { ed25519, ecdsa_secp256r1_sha256,
      --  rsa_pss_rsae_sha256 } so we accept Ed25519, ECDSA-P256 and RSA leaves.
      W.Put_U16 (Out_Buf, C, EXT_Signature_Algorithms);
      W.Put_U16 (Out_Buf, C, 8);
      W.Put_U16 (Out_Buf, C, 6);
      W.Put_U16 (Out_Buf, C, Sig_Ed25519);
      W.Put_U16 (Out_Buf, C, Sig_ECDSA_P256);
      W.Put_U16 (Out_Buf, C, Sig_RSA_PSS_SHA256);

      --  key_share
      W.Put_U16 (Out_Buf, C, EXT_Key_Share);
      Open16 (Out_Buf, C, P);
      declare
         KP : Natural;
      begin
         Open16 (Out_Buf, C, KP);
         --  x25519 entry
         if Offer_X25519 then
            W.Put_U16 (Out_Buf, C, Group_X25519);
            W.Put_U16 (Out_Buf, C, U16 (X25519_Share'Length));
            W.Put_Bytes (Out_Buf, C, X25519_Share);
         end if;
         --  hybrid entry
         if Offer_Hybrid then
            W.Put_U16 (Out_Buf, C, Group_X25519MLKEM768);
            W.Put_U16 (Out_Buf, C, U16 (Hybrid_Share'Length));
            W.Put_Bytes (Out_Buf, C, Hybrid_Share);
         end if;
         Close16 (Out_Buf, C, KP, Ok);
      end;
      Close16 (Out_Buf, C, P, Ok);

      --  server_name (optional)
      if Server_Name'Length > 0 then
         W.Put_U16 (Out_Buf, C, EXT_Server_Name);
         Open16 (Out_Buf, C, P);
         declare
            LP : Natural;
         begin
            Open16 (Out_Buf, C, LP);            --  ServerNameList length
            W.Put_U8 (Out_Buf, C, 0);           --  name_type = host_name
            declare
               HP : Natural;
            begin
               Open16 (Out_Buf, C, HP);
               Put_String (Out_Buf, C, Server_Name);
               Close16 (Out_Buf, C, HP, Ok);
            end;
            Close16 (Out_Buf, C, LP, Ok);
         end;
         Close16 (Out_Buf, C, P, Ok);
      end if;

      --  cookie (optional, post-HRR)
      if Cookie'Length > 0 then
         W.Put_U16 (Out_Buf, C, EXT_Cookie);
         Open16 (Out_Buf, C, P);
         declare
            CP : Natural;
         begin
            Open16 (Out_Buf, C, CP);
            W.Put_Bytes (Out_Buf, C, Cookie);
            Close16 (Out_Buf, C, CP, Ok);
         end;
         Close16 (Out_Buf, C, P, Ok);
      end if;

      Close16 (Out_Buf, C, Ext_Pos, Ok);
      End_Msg (Out_Buf, C, Out_Len, Success);
      Success := Success and then Ok;
   end Build_Client_Hello;

   ---------------------------------------------------------------------------
   --  ServerHello / HelloRetryRequest
   ---------------------------------------------------------------------------

   procedure Parse_Server_Hello (Msg : Byte_Buffer; SH : out Server_Hello) is
      Mt    : Octet;
      Body_Sp : Span;
      Err   : Error_Kind;
      C     : Cursor;
      Found : Boolean;
      Ext   : Span;
   begin
      SH := (Status => Decode_Error, others => <>);
      Read_Header (Msg, Mt, Body_Sp, Err);
      if Err /= No_Error or else Mt /= HT_Server_Hello or else Body_Sp.Len < 38
      then
         return;
      end if;

      C := (Pos => Body_Sp.First, Ok => True);
      W.Skip (Msg, C, 2);                       --  legacy_version
      declare
         R : Hello_Random;
      begin
         W.Get_Bytes (Msg, C, R);
         SH.Is_HRR := Byte_Buffer (R) = Byte_Buffer (HRR_Random);
         --  Downgrade sentinels live in the last 8 octets (§4.1.3), only
         --  meaningful for a real ServerHello (not HRR).
         if not SH.Is_HRR then
            SH.Downgrade :=
              R (25 .. 32) = Downgrade_TLS12
              or else R (25 .. 32) = Downgrade_TLS11;
         end if;
      end;
      --  legacy_session_id_echo<0..32>.
      declare
         Sid_Len : Octet;
         SF : W.Cursor_Pos;
      begin
         W.Get_U8 (Msg, C, Sid_Len);
         W.Get_Span (Msg, C, Natural (Sid_Len), SF);
         if not C.Ok then return; end if;
         SH.Legacy_Sid := (First => SF, Len => Natural (Sid_Len));
      end;
      W.Get_U16 (Msg, C, SH.Cipher_Suite);
      W.Skip (Msg, C, 1);                       --  legacy_compression_method = 0
      --  extensions
      declare
         Ext_Len : U16;
         EF : W.Cursor_Pos;
      begin
         W.Get_U16 (Msg, C, Ext_Len);
         W.Get_Span (Msg, C, Natural (Ext_Len), EF);
         if not C.Ok then return; end if;

         Find_Ext (Msg, EF, Natural (Ext_Len), EXT_Supported_Versions, Found, Ext);
         if Found and then Ext.Len = 2 then
            SH.Has_TLS13 := Contains_U16 (Msg, Ext.First, 2, TLS13_Version);
         end if;

         Find_Ext (Msg, EF, Natural (Ext_Len), EXT_Key_Share, Found, Ext);
         if Found and then Ext.Len >= 2 then
            declare
               KC : Cursor := (Pos => Ext.First, Ok => True);
               G, KL : U16;
               KF : W.Cursor_Pos;
            begin
               W.Get_U16 (Msg, KC, G);
               if KC.Ok then
                  SH.Selected_Group := G;
                  SH.Has_Key_Share := True;
                  if not SH.Is_HRR then
                     W.Get_U16 (Msg, KC, KL);
                     W.Get_Span (Msg, KC, Natural (KL), KF);
                     if KC.Ok then
                        SH.Key_Share := (First => KF, Len => Natural (KL));
                     else
                        SH.Has_Key_Share := False;
                     end if;
                  end if;
               end if;
            end;
         end if;

         Find_Ext (Msg, EF, Natural (Ext_Len), EXT_Cookie, Found, Ext);
         if Found and then Ext.Len >= 2 then
            SH.Cookie := (First => Ext.First + 2, Len => Ext.Len - 2);
            SH.Has_Cookie := Ext.Len > 2;
         end if;
      end;

      SH.Status := No_Error;
   end Parse_Server_Hello;

   --  Common ServerHello body writer (used by both ServerHello and HRR).
   procedure SH_Body
     (Out_Buf : in out Byte_Buffer; C : in out Cursor;
      Random : Hello_Random; Legacy_Sid : Byte_Buffer)
     with Pre => W.Valid_Wire_Buffer (Out_Buf) and then Legacy_Sid'Length <= 32 is
   begin
      W.Put_U16 (Out_Buf, C, TLS12_Version);
      W.Put_Bytes (Out_Buf, C, Byte_Buffer (Random));
      W.Put_U8 (Out_Buf, C, Octet (Legacy_Sid'Length));
      W.Put_Bytes (Out_Buf, C, Legacy_Sid);
      W.Put_U16 (Out_Buf, C, TLS_AES_128_GCM_SHA256);
      W.Put_U8 (Out_Buf, C, 0);                 --  legacy_compression_method
   end SH_Body;

   procedure Build_Server_Hello
     (Random         : Hello_Random;
      Legacy_Sid     : Byte_Buffer;
      Selected_Group : U16;
      Server_Share   : Byte_Buffer;
      Out_Buf        : out Byte_Buffer;
      Out_Len        : out Natural;
      Success        : out Boolean)
   is
      C : Cursor;
      Ext_Pos, P : Natural;
      Ok : Boolean := True;
   begin
      Out_Buf := (others => 0);
      Begin_Msg (Out_Buf, C, HT_Server_Hello);
      SH_Body (Out_Buf, C, Random, Legacy_Sid);
      Open16 (Out_Buf, C, Ext_Pos);
      --  supported_versions = 0x0304
      W.Put_U16 (Out_Buf, C, EXT_Supported_Versions);
      W.Put_U16 (Out_Buf, C, 2);
      W.Put_U16 (Out_Buf, C, TLS13_Version);
      --  key_share entry
      W.Put_U16 (Out_Buf, C, EXT_Key_Share);
      Open16 (Out_Buf, C, P);
      W.Put_U16 (Out_Buf, C, Selected_Group);
      W.Put_U16 (Out_Buf, C, U16 (Server_Share'Length));
      W.Put_Bytes (Out_Buf, C, Server_Share);
      Close16 (Out_Buf, C, P, Ok);
      Close16 (Out_Buf, C, Ext_Pos, Ok);
      End_Msg (Out_Buf, C, Out_Len, Success);
      Success := Success and then Ok;
   end Build_Server_Hello;

   procedure Build_Hello_Retry_Request
     (Legacy_Sid     : Byte_Buffer;
      Selected_Group : U16;
      Cookie         : Byte_Buffer;
      Out_Buf        : out Byte_Buffer;
      Out_Len        : out Natural;
      Success        : out Boolean)
   is
      C : Cursor;
      Ext_Pos, P : Natural;
      Ok : Boolean := True;
   begin
      Out_Buf := (others => 0);
      Begin_Msg (Out_Buf, C, HT_Server_Hello);
      SH_Body (Out_Buf, C, HRR_Random, Legacy_Sid);
      Open16 (Out_Buf, C, Ext_Pos);
      --  supported_versions = 0x0304
      W.Put_U16 (Out_Buf, C, EXT_Supported_Versions);
      W.Put_U16 (Out_Buf, C, 2);
      W.Put_U16 (Out_Buf, C, TLS13_Version);
      --  key_share = selected_group only (§4.1.4)
      W.Put_U16 (Out_Buf, C, EXT_Key_Share);
      W.Put_U16 (Out_Buf, C, 2);
      W.Put_U16 (Out_Buf, C, Selected_Group);
      --  cookie (optional)
      if Cookie'Length > 0 then
         W.Put_U16 (Out_Buf, C, EXT_Cookie);
         Open16 (Out_Buf, C, P);
         declare
            CP : Natural;
         begin
            Open16 (Out_Buf, C, CP);
            W.Put_Bytes (Out_Buf, C, Cookie);
            Close16 (Out_Buf, C, CP, Ok);
         end;
         Close16 (Out_Buf, C, P, Ok);
      end if;
      Close16 (Out_Buf, C, Ext_Pos, Ok);
      End_Msg (Out_Buf, C, Out_Len, Success);
      Success := Success and then Ok;
   end Build_Hello_Retry_Request;

   ---------------------------------------------------------------------------
   --  EncryptedExtensions (empty list)
   ---------------------------------------------------------------------------

   procedure Build_Encrypted_Extensions
     (Out_Buf : out Byte_Buffer; Out_Len : out Natural; Success : out Boolean)
   is
      C : Cursor;
   begin
      Out_Buf := (others => 0);
      Begin_Msg (Out_Buf, C, HT_Encrypted_Extensions);
      W.Put_U16 (Out_Buf, C, 0);                --  empty extensions
      End_Msg (Out_Buf, C, Out_Len, Success);
   end Build_Encrypted_Extensions;

   ---------------------------------------------------------------------------
   --  Certificate
   ---------------------------------------------------------------------------

   procedure Parse_Certificate
     (Msg : Byte_Buffer; Leaf : out Span; Has_Cert : out Boolean;
      Err : out Error_Kind)
   is
      Mt : Octet;
      Body_Sp : Span;
      C : Cursor;
      Ctx_Len : Octet;
      List_Len : W.U24;
      Cert_Len : W.U24;
      CF : W.Cursor_Pos;
   begin
      Leaf := (First => 1, Len => 0);
      Has_Cert := False;
      Read_Header (Msg, Mt, Body_Sp, Err);
      if Err /= No_Error then return; end if;
      if Mt /= HT_Certificate then
         Err := Decode_Error;
         return;
      end if;

      C := (Pos => Body_Sp.First, Ok => True);
      W.Get_U8 (Msg, C, Ctx_Len);               --  certificate_request_context
      W.Skip (Msg, C, Natural (Ctx_Len));
      W.Get_U24 (Msg, C, List_Len);             --  certificate_list length
      if not C.Ok then
         Err := Decode_Error;
         return;
      end if;
      if Natural (List_Len) = 0 then
         Has_Cert := False;                      --  empty list (declined auth)
         return;
      end if;
      --  First CertificateEntry: cert_data<1..2^24-1> then extensions.
      W.Get_U24 (Msg, C, Cert_Len);
      W.Get_Span (Msg, C, Natural (Cert_Len), CF);
      if not C.Ok then
         Err := Decode_Error;
         return;
      end if;
      Leaf := (First => CF, Len => Natural (Cert_Len));
      Has_Cert := Natural (Cert_Len) > 0;
   end Parse_Certificate;

   procedure Parse_Certificate_Chain
     (Msg   : Byte_Buffer;
      Certs : out Cert_Span_Array;
      Count : out Natural;
      Err   : out Error_Kind)
   is
      Mt       : Octet;
      Body_Sp  : Span;
      C        : Cursor;
      Ctx_Len  : Octet;
      List_Len : W.U24;
   begin
      Certs := (others => (First => 1, Len => 0));
      Count := 0;
      Read_Header (Msg, Mt, Body_Sp, Err);
      if Err /= No_Error then return; end if;
      if Mt /= HT_Certificate then
         Err := Decode_Error;
         return;
      end if;

      C := (Pos => Body_Sp.First, Ok => True);
      W.Get_U8 (Msg, C, Ctx_Len);                 --  certificate_request_context
      W.Skip (Msg, C, Natural (Ctx_Len));
      W.Get_U24 (Msg, C, List_Len);               --  certificate_list length
      if not C.Ok then
         Err := Decode_Error;
         return;
      end if;
      if Natural (List_Len) = 0 then
         return;                                   --  empty list (Count = 0)
      end if;

      --  Each CertificateEntry: cert_data<1..2^24-1> then extensions<0..2^16-1>.
      for Iter in 1 .. Max_Cert_Entries loop
         pragma Loop_Invariant (Count < Iter);
         pragma Loop_Invariant
           (for all K in 1 .. Count =>
              (if Certs (K).Len > 0 then
                 Certs (K).First in Msg'Range
                 and then Certs (K).Len <= Msg'Last
                 and then Certs (K).First + Certs (K).Len - 1 <= Msg'Last));
         declare
            Cert_Len : W.U24;
            Ext_Len  : U16;
            CF       : W.Cursor_Pos;
         begin
            W.Get_U24 (Msg, C, Cert_Len);
            W.Get_Span (Msg, C, Natural (Cert_Len), CF);
            W.Get_U16 (Msg, C, Ext_Len);
            W.Skip (Msg, C, Natural (Ext_Len));
            exit when not C.Ok;
            Count := Count + 1;
            Certs (Count) := (First => CF, Len => Natural (Cert_Len));
         end;
      end loop;
   end Parse_Certificate_Chain;

   procedure Build_Certificate
     (Cert_DER : Byte_Buffer; Out_Buf : out Byte_Buffer;
      Out_Len : out Natural; Success : out Boolean)
   is
      C : Cursor;
      Ok : Boolean := True;
      --  Handshake header is 4 octets, then a 1-octet empty context, so the
      --  uint24 certificate_list length sits at absolute position 6.
      List_Pos : constant := 6;
      CEP : Natural;
   begin
      Out_Buf := (others => 0);
      Begin_Msg (Out_Buf, C, HT_Certificate);
      W.Put_U8 (Out_Buf, C, 0);                 --  empty request context
      W.Put_U24 (Out_Buf, C, 0);                --  certificate_list length (patched)
      --  CertificateEntry: cert_data<1..2^24-1> then empty extensions.
      W.Put_U24 (Out_Buf, C, U24 (Cert_DER'Length));
      W.Put_Bytes (Out_Buf, C, Cert_DER);
      W.Put_U16 (Out_Buf, C, 0);
      CEP := W.Consumed (C);
      if C.Ok and then CEP >= List_Pos + 2 then
         W.Poke_U24 (Out_Buf, List_Pos, U24 (CEP - (List_Pos + 2)), Ok);
      else
         Ok := False;
      end if;
      End_Msg (Out_Buf, C, Out_Len, Success);
      Success := Success and then Ok;
   end Build_Certificate;

   procedure Build_Empty_Certificate
     (Out_Buf : out Byte_Buffer; Out_Len : out Natural; Success : out Boolean)
   is
      C : Cursor;
   begin
      Out_Buf := (others => 0);
      Begin_Msg (Out_Buf, C, HT_Certificate);
      W.Put_U8 (Out_Buf, C, 0);                 --  empty context
      W.Put_U24 (Out_Buf, C, 0);                --  empty certificate_list
      End_Msg (Out_Buf, C, Out_Len, Success);
   end Build_Empty_Certificate;

   ---------------------------------------------------------------------------
   --  CertificateVerify
   ---------------------------------------------------------------------------

   procedure Parse_Certificate_Verify
     (Msg : Byte_Buffer; Scheme : out U16; Signature : out Span;
      Err : out Error_Kind)
   is
      Mt : Octet;
      Body_Sp : Span;
      C : Cursor;
      Sig_Len : U16;
      SF : W.Cursor_Pos;
   begin
      Scheme := 0;
      Signature := (First => 1, Len => 0);
      Read_Header (Msg, Mt, Body_Sp, Err);
      if Err /= No_Error then return; end if;
      if Mt /= HT_Certificate_Verify then
         Err := Decode_Error;
         return;
      end if;
      C := (Pos => Body_Sp.First, Ok => True);
      W.Get_U16 (Msg, C, Scheme);
      W.Get_U16 (Msg, C, Sig_Len);
      W.Get_Span (Msg, C, Natural (Sig_Len), SF);
      if not C.Ok then
         Err := Decode_Error;
         return;
      end if;
      Signature := (First => SF, Len => Natural (Sig_Len));
   end Parse_Certificate_Verify;

   procedure Build_Certificate_Verify
     (Sig : Byte_Buffer; Out_Buf : out Byte_Buffer;
      Out_Len : out Natural; Success : out Boolean)
   is
      C : Cursor;
   begin
      Out_Buf := (others => 0);
      Begin_Msg (Out_Buf, C, HT_Certificate_Verify);
      W.Put_U16 (Out_Buf, C, Sig_Ed25519);
      W.Put_U16 (Out_Buf, C, U16 (Sig'Length));
      W.Put_Bytes (Out_Buf, C, Sig);
      End_Msg (Out_Buf, C, Out_Len, Success);
   end Build_Certificate_Verify;

   ---------------------------------------------------------------------------
   --  Finished
   ---------------------------------------------------------------------------

   procedure Parse_Finished
     (Msg : Byte_Buffer; Verify_Data : out Hash_Output; Err : out Error_Kind)
   is
      Mt : Octet;
      Body_Sp : Span;
      C : Cursor;
   begin
      Verify_Data := (others => 0);
      Read_Header (Msg, Mt, Body_Sp, Err);
      if Err /= No_Error then return; end if;
      if Mt /= HT_Finished or else Body_Sp.Len /= Hash_Len then
         Err := Decode_Error;
         return;
      end if;
      C := (Pos => Body_Sp.First, Ok => True);
      W.Get_Bytes (Msg, C, Verify_Data);
      if not C.Ok then
         Err := Decode_Error;
      end if;
   end Parse_Finished;

   procedure Build_Finished
     (Verify_Data : Hash_Output; Out_Buf : out Byte_Buffer;
      Out_Len : out Natural; Success : out Boolean)
   is
      C : Cursor;
   begin
      Out_Buf := (others => 0);
      Begin_Msg (Out_Buf, C, HT_Finished);
      W.Put_Bytes (Out_Buf, C, Byte_Buffer (Verify_Data));
      End_Msg (Out_Buf, C, Out_Len, Success);
   end Build_Finished;

   ---------------------------------------------------------------------------
   --  CertificateRequest (minimal: empty context, signature_algorithms)
   ---------------------------------------------------------------------------

   procedure Build_Certificate_Request
     (Out_Buf : out Byte_Buffer; Out_Len : out Natural; Success : out Boolean)
   is
      C : Cursor;
      EP : Natural;
      Ok : Boolean := True;
   begin
      Out_Buf := (others => 0);
      Begin_Msg (Out_Buf, C, HT_Certificate_Request);
      W.Put_U8 (Out_Buf, C, 0);                 --  empty request context
      Open16 (Out_Buf, C, EP);                  --  extensions
      W.Put_U16 (Out_Buf, C, EXT_Signature_Algorithms);
      W.Put_U16 (Out_Buf, C, 8);
      W.Put_U16 (Out_Buf, C, 6);
      W.Put_U16 (Out_Buf, C, Sig_Ed25519);
      W.Put_U16 (Out_Buf, C, Sig_ECDSA_P256);
      W.Put_U16 (Out_Buf, C, Sig_RSA_PSS_SHA256);
      Close16 (Out_Buf, C, EP, Ok);
      End_Msg (Out_Buf, C, Out_Len, Success);
      Success := Success and then Ok;
   end Build_Certificate_Request;

   ---------------------------------------------------------------------------
   --  KeyUpdate
   ---------------------------------------------------------------------------

   procedure Parse_Key_Update
     (Msg : Byte_Buffer; Requested : out Boolean; Err : out Error_Kind)
   is
      Mt : Octet;
      Body_Sp : Span;
      C : Cursor;
      V : Octet;
   begin
      Requested := False;
      Read_Header (Msg, Mt, Body_Sp, Err);
      if Err /= No_Error then return; end if;
      if Mt /= HT_Key_Update or else Body_Sp.Len /= 1 then
         Err := Decode_Error;
         return;
      end if;
      C := (Pos => Body_Sp.First, Ok => True);
      W.Get_U8 (Msg, C, V);
      if not C.Ok then
         Err := Decode_Error;
         return;
      end if;
      Requested := V = Key_Update_Requested;
   end Parse_Key_Update;

   procedure Build_Key_Update
     (Requested : Boolean; Out_Buf : out Byte_Buffer;
      Out_Len : out Natural; Success : out Boolean)
   is
      C : Cursor;
   begin
      Out_Buf := (others => 0);
      Begin_Msg (Out_Buf, C, HT_Key_Update);
      W.Put_U8 (Out_Buf, C,
                (if Requested then Key_Update_Requested
                 else Key_Update_Not_Requested));
      End_Msg (Out_Buf, C, Out_Len, Success);
   end Build_Key_Update;

end SPARK.Network.TLS.Handshake;
