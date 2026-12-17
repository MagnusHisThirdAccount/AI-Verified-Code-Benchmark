with SSH.Types;
with SSH.Crypto;
with SSH.Messages;

package body SSH.Transport.Message_Logic with SPARK_Mode => On is
   use SSH.Messages;
   use type Interfaces.Unsigned_32;
   use type Ada.Streams.Stream_Element;

   function Decide_Channel_Request (Payload : Ada.Streams.Stream_Element_Array)
                                    return Channel_Decision
   is
      use Ada.Streams;
      Channel      : Interfaces.Unsigned_32 := 0;
      Request_Type : String (1 .. 64) := (others => ' ');
      Request_Len  : Natural := 0;
      Want_Reply   : Boolean;
      Req_Off      : Stream_Element_Offset := Payload'First + 1;
   begin
      --  ---- parse : channel, request type, want-reply flag ----
      if Req_Off <= Payload'Last - 3 then
         SSH.Types.Decode_Uint32 (Channel, Payload, Req_Off);
      end if;
      if Req_Off <= Payload'Last - 3 then
         SSH.Types.Decode_String (Request_Type, Request_Len, Payload, Req_Off);
      end if;
      Want_Reply := Req_Off <= Payload'Last and then Payload (Req_Off) /= 0;
      if Req_Off <= Payload'Last then
         Req_Off := Req_Off + 1;   --  consume the want-reply byte
      end if;

      --  ---- decide : return the effect as DATA ----
      if Request_Len = 4 and then Request_Type (1 .. Request_Len) = "exec" then
         declare
            Command : String (1 .. Max_Command) := (others => ' ');
            Cmd_Len : Natural := 0;
         begin
            if Req_Off <= Payload'Last - 3 then
               SSH.Types.Decode_String (Command, Cmd_Len, Payload, Req_Off);
            end if;
            if Cmd_Len > Max_Command then
               Cmd_Len := 0;   --  reject an over-long command (keeps the result in range)
            end if;
            return (Action     => Run_Exec,
                    Channel    => Channel,
                    Want_Reply => Want_Reply,
                    Command    => Command,
                    Cmd_Len    => Cmd_Len);
         end;

      elsif Request_Len = 7 and then Request_Type (1 .. Request_Len) = "pty-req" then
         declare
            Term     : String (1 .. 64) := (others => ' ');
            Term_Len : Natural := 0;
            Cols     : Interfaces.Unsigned_32 := 80;
            Rows     : Interfaces.Unsigned_32 := 24;
         begin
            if Req_Off <= Payload'Last - 3 then
               SSH.Types.Decode_String (Term, Term_Len, Payload, Req_Off);
            end if;
            pragma Unreferenced (Term, Term_Len);   --  TERM is parsed to advance the offset, then ignored
            if Req_Off <= Payload'Last - 3 then
               SSH.Types.Decode_Uint32 (Cols, Payload, Req_Off);
            end if;
            if Req_Off <= Payload'Last - 3 then
               SSH.Types.Decode_Uint32 (Rows, Payload, Req_Off);
            end if;
            return (Action     => Set_Pty,
                    Channel    => Channel,
                    Want_Reply => Want_Reply,
                    Cols       => (if Cols in 1 .. 1000 then Natural (Cols) else 80),
                    Rows       => (if Rows in 1 .. 1000 then Natural (Rows) else 24));
         end;

      elsif Request_Len = 5 and then Request_Type (1 .. Request_Len) = "shell" then
         return (Action => Start_Shell, Channel => Channel, Want_Reply => Want_Reply);

      else
         return (Action => Ignore, Channel => Channel, Want_Reply => Want_Reply);
      end if;
   end Decide_Channel_Request;

   function Decide_Service_Request (Payload : Ada.Streams.Stream_Element_Array)
                                    return Service_Decision
   is
      use Ada.Streams;
      Name : String (1 .. 128) := (others => ' ');
      Len  : Natural := 0;
      Off  : Stream_Element_Offset := Payload'First + 1;
   begin
      if Off <= Payload'Last - 3 then
         SSH.Types.Decode_String (Name, Len, Payload, Off);
      end if;
      if Len > 128 then
         Len := 0;   --  reject a name that would not fit
      end if;
      return (Name => Name, Len => Len);
   end Decide_Service_Request;

   function Decide_Channel_Open (Payload : Ada.Streams.Stream_Element_Array)
                                 return Interfaces.Unsigned_32
   is
      use Ada.Streams;
      Channel_Type   : String (1 .. 64) := (others => ' ');
      Channel_Len    : Natural := 0;
      Sender_Channel : Interfaces.Unsigned_32 := 0;
      Off            : Stream_Element_Offset := Payload'First + 1;
   begin
      if Off <= Payload'Last - 3 then
         SSH.Types.Decode_String (Channel_Type, Channel_Len, Payload, Off);
      end if;
      if Off <= Payload'Last - 3 then
         SSH.Types.Decode_Uint32 (Sender_Channel, Payload, Off);
      end if;
      pragma Unreferenced (Channel_Type, Channel_Len);   --  type/window/max-packet are not needed
      return Sender_Channel;
   end Decide_Channel_Open;


   function Parse_Userauth (Payload : Ada.Streams.Stream_Element_Array) return Userauth_Request is
      use Ada.Streams;
      R : Userauth_Request :=
        (Kind        => Auth_Unsupported,
         User_Name   => (others => ' '), User_Len => 0,
         Service     => (others => ' '), Service_Len => 0,
         Algo_Name   => (others => ' '), Algo_Len => 0,
         Pubkey      => (others => 0),   Pubkey_Len => 0,
         Sig         => (others => 0),   Sig_Len => 0);
      Method     : String (1 .. 128) := (others => ' ');
      Method_Len : Natural := 0;
      Off        : Stream_Element_Offset := Payload'First + 1;
      Has_Sig    : Boolean;
   begin
      if Off <= Payload'Last - 3 then
         SSH.Types.Decode_String (R.User_Name, R.User_Len, Payload, Off);
      end if;
      if Off <= Payload'Last - 3 then
         SSH.Types.Decode_String (R.Service, R.Service_Len, Payload, Off);
      end if;
      if Off <= Payload'Last - 3 then
         SSH.Types.Decode_String (Method, Method_Len, Payload, Off);
      end if;

      --  only "publickey" is supported (the /= 9 guard keeps the slice in range)
      if Method_Len /= 9 or else Method (1 .. Method_Len) /= "publickey" then
         return R;   --  Auth_Unsupported
      end if;

      if Off not in Payload'Range then
         return R;
      end if;
      Has_Sig := Payload (Off) /= 0;
      Off := Off + 1;

      if Off <= Payload'Last - 3 then
         SSH.Types.Decode_String (R.Algo_Name, R.Algo_Len, Payload, Off);
      end if;
      if Off <= Payload'Last - 3 then
         declare
            PK_Buf : String (1 .. Max_Blob) := (others => ' ');
            PK_Len : Natural := 0;
         begin
            SSH.Types.Decode_String (PK_Buf, PK_Len, Payload, Off);
            if PK_Len <= Max_Blob then
               SSH.Types.Copy_String (R.Pubkey, R.Pubkey_Len, PK_Buf (1 .. PK_Len));
            end if;
         end;
      end if;

      if not Has_Sig then
         R.Kind := Auth_Probe;
         return R;
      end if;

      if Off <= Payload'Last - 3 then
         declare
            Sig_Buf : String (1 .. Max_Blob) := (others => ' ');
            Sig_L   : Natural := 0;
         begin
            SSH.Types.Decode_String (Sig_Buf, Sig_L, Payload, Off);
            if Sig_L <= Max_Blob then
               SSH.Types.Copy_String (R.Sig, R.Sig_Len, Sig_Buf (1 .. Sig_L));
            end if;
         end;
      end if;
      R.Kind := Auth_Signed;
      return R;
   end Parse_Userauth;

   ----------------------------------------------------------------- response builders

   function Build_Service_Accept (Name : String) return Reply_Packet is
      use Ada.Streams;
      Data : Stream_Element_Array (1 .. Max_Reply) := (others => 0);
      Off  : Stream_Element_Offset := 2;
   begin
      Data (1) := Msg_Service_Accept;
      SSH.Types.Encode_String (Name, Data, Off);
      return (Data => Data, Len => Off - 1);
   end Build_Service_Accept;

   function Build_Userauth_Failure return Reply_Packet is
      use Ada.Streams;
      Data : Stream_Element_Array (1 .. Max_Reply) := (others => 0);
      Off  : Stream_Element_Offset := 2;
   begin
      Data (1) := Msg_Userauth_Failure;
      SSH.Types.Encode_String ("publickey", Data, Off);
      Data (Off) := 0;           --  partial-success = false
      Off := Off + 1;
      return (Data => Data, Len => Off - 1);
   end Build_Userauth_Failure;

   function Build_Userauth_Success return Reply_Packet is
      use Ada.Streams;
      Data : Stream_Element_Array (1 .. Max_Reply) := (others => 0);
   begin
      Data (1) := Msg_Userauth_Success;
      return (Data => Data, Len => 1);
   end Build_Userauth_Success;

   function Build_Channel_Open_Confirm (Channel : Interfaces.Unsigned_32) return Reply_Packet is
      use Ada.Streams;
      Data : Stream_Element_Array (1 .. Max_Reply) := (others => 0);
      Off  : Stream_Element_Offset := 2;
   begin
      Data (1) := Msg_Channel_Open_Confirm;
      SSH.Types.Encode_Uint32 (Channel, Data, Off);
      SSH.Types.Encode_Uint32 (0, Data, Off);
      SSH.Types.Encode_Uint32 (1_048_576, Data, Off);   --  initial window
      SSH.Types.Encode_Uint32 (32_768, Data, Off);      --  max packet
      return (Data => Data, Len => Off - 1);
   end Build_Channel_Open_Confirm;

   function Build_Channel_Success (Channel : Interfaces.Unsigned_32) return Reply_Packet is
      use Ada.Streams;
      Data : Stream_Element_Array (1 .. Max_Reply) := (others => 0);
      Off  : Stream_Element_Offset := 2;
   begin
      Data (1) := Msg_Channel_Success;
      SSH.Types.Encode_Uint32 (Channel, Data, Off);
      return (Data => Data, Len => Off - 1);
   end Build_Channel_Success;

   function Build_Channel_Close return Reply_Packet is
      use Ada.Streams;
      Data : Stream_Element_Array (1 .. Max_Reply) := (others => 0);
      Off  : Stream_Element_Offset := 2;
   begin
      Data (1) := Msg_Channel_Close;
      SSH.Types.Encode_Uint32 (0, Data, Off);
      return (Data => Data, Len => Off - 1);
   end Build_Channel_Close;

   function Build_Exit_Status (Channel : Interfaces.Unsigned_32;
                               Code    : Interfaces.Unsigned_32) return Reply_Packet is
      use Ada.Streams;
      Data : Stream_Element_Array (1 .. Max_Reply) := (others => 0);
      Off  : Stream_Element_Offset := 2;
   begin
      --  byte MSG_CHANNEL_REQUEST | uint32 recipient | string "exit-status" | bool 0 | uint32 code
      Data (1) := Msg_Channel_Request;
      SSH.Types.Encode_Uint32 (Channel, Data, Off);
      SSH.Types.Encode_String ("exit-status", Data, Off);
      Data (Off) := 0;   --  want_reply = false
      Off := Off + 1;
      SSH.Types.Encode_Uint32 (Code, Data, Off);
      return (Data => Data, Len => Off - 1);
   end Build_Exit_Status;

   function Build_Pk_Ok (Algo : String; Algo_Len : Natural;
                         Pubkey : Ada.Streams.Stream_Element_Array;
                         Pubkey_Len : Ada.Streams.Stream_Element_Count) return Reply_Packet is
      use Ada.Streams;
      Data : Stream_Element_Array (1 .. Max_Reply) := (others => 0);
      Off  : Stream_Element_Offset := 2;
   begin
      Data (1) := Msg_Userauth_Pk_Ok;
      SSH.Types.Encode_String (Algo (1 .. Algo_Len), Data, Off);
      SSH.Types.Encode_Blob (Pubkey (1 .. Pubkey_Len), Data, Off);
      return (Data => Data, Len => Off - 1);
   end Build_Pk_Ok;

   ----------------------------------------------------------------- auth decisions

   function Pubkey_Probe_Ok (Algo : String; Algo_Len : Natural;
                             Pubkey_Blob : Ada.Streams.Stream_Element_Array;
                             Pubkey_Len : Ada.Streams.Stream_Element_Count;
                             Authorized : SSH.Crypto.Key_32) return Boolean
   is
      use Ada.Streams;
      Off         : Stream_Element_Offset := Pubkey_Blob'First;
      PK_Algo     : String (1 .. 64) := (others => ' ');
      PK_Algo_Len : Natural := 0;
      Raw_Key     : SSH.Crypto.Key_32 := (others => 0);
   begin
      if Algo_Len /= 11 or else Algo (1 .. Algo_Len) /= "ssh-ed25519" then
         return False;
      end if;
      if Off > Pubkey_Blob'Last - 3 then
         return False;
      end if;
      SSH.Types.Decode_String (PK_Algo, PK_Algo_Len, Pubkey_Blob, Off);
      if Off > Pubkey_Blob'Last - 35 then
         return False;
      end if;
      Off := Off + 4;   --  skip the raw key's 4-byte length prefix
      pragma Assert (Off <= Pubkey_Blob'Last - 31);
      for I in 1 .. 32 loop
         pragma Loop_Invariant (Off = Off'Loop_Entry + Stream_Element_Offset (I) - 1);
         pragma Loop_Invariant (Off >= Pubkey_Blob'First);
         pragma Loop_Invariant (Off <= Pubkey_Blob'Last);
         Raw_Key (Stream_Element_Offset (I)) := Pubkey_Blob (Off);
         Off := Off + 1;
      end loop;
      return Raw_Key = Authorized;
   end Pubkey_Probe_Ok;

   function Verify_Pubkey (Session_ID  : Ada.Streams.Stream_Element_Array;
                           User        : String; User_Len    : Natural;
                           Service     : String; Service_Len : Natural;
                           Algo        : String; Algo_Len    : Natural;
                           Pubkey_Blob : Ada.Streams.Stream_Element_Array;
                           Pubkey_Len  : Ada.Streams.Stream_Element_Count;
                           Sig_Blob    : Ada.Streams.Stream_Element_Array;
                           Authorized  : SSH.Crypto.Key_32) return Boolean
   is
      use Ada.Streams;
      To_Sign      : Stream_Element_Array (1 .. 2048) := (others => 0);
      To_Sign_Len  : Stream_Element_Offset := 1;
      Raw_Key      : SSH.Crypto.Key_32 := (others => 0);
      PK_Off       : Stream_Element_Offset := Pubkey_Blob'First;
      PK_Algo      : String (1 .. 64) := (others => ' ');
      PK_Algo_Len  : Natural := 0;
      PK_Raw_Buf   : String (1 .. 32) := (others => ' ');
      PK_Raw_NLen  : Natural := 0;
      PK_Raw_CLen  : Stream_Element_Count := 0;
      Sig_Off      : Stream_Element_Offset := Sig_Blob'First;
      Sig_Algo     : String (1 .. 64) := (others => ' ');
      Sig_Algo_Len : Natural := 0;
      Sig_Raw      : SSH.Crypto.Signature_64 := (others => 0);
      Sig_Raw_Buf  : String (1 .. 64) := (others => ' ');
      Sig_Raw_NLen : Natural := 0;
      Sig_Raw_CLen : Stream_Element_Count := 0;
   begin
      --  Reconstruct RFC 4252 s7: session_id || MSG_USERAUTH_REQUEST || user || service ||
      --  "publickey" || 1 || algorithm || public-key blob.
      if To_Sign_Len <= To_Sign'Last - 36 then
         SSH.Types.Encode_Blob (Session_ID, To_Sign, To_Sign_Len);
      end if;
      if To_Sign_Len <= To_Sign'Last then
         To_Sign (To_Sign_Len) := Msg_Userauth_Request;
         To_Sign_Len := To_Sign_Len + 1;
      end if;
      if To_Sign_Len <= To_Sign'Last - 4 - Stream_Element_Offset (User_Len) then
         SSH.Types.Encode_String (User (1 .. User_Len), To_Sign, To_Sign_Len);
      end if;
      if To_Sign_Len <= To_Sign'Last - 4 - Stream_Element_Offset (Service_Len) then
         SSH.Types.Encode_String (Service (1 .. Service_Len), To_Sign, To_Sign_Len);
      end if;
      if To_Sign_Len <= To_Sign'Last - 13 then
         SSH.Types.Encode_String ("publickey", To_Sign, To_Sign_Len);
      end if;
      if To_Sign_Len <= To_Sign'Last then
         To_Sign (To_Sign_Len) := 1;
         To_Sign_Len := To_Sign_Len + 1;
      end if;
      if To_Sign_Len <= To_Sign'Last - 4 - Stream_Element_Offset (Algo_Len) then
         SSH.Types.Encode_String (Algo (1 .. Algo_Len), To_Sign, To_Sign_Len);
      end if;
      if To_Sign_Len <= To_Sign'Last - 4 - Pubkey_Len then
         SSH.Types.Encode_Blob (Pubkey_Blob (1 .. Pubkey_Len), To_Sign, To_Sign_Len);
      end if;

      --  Extract the raw 32-byte key and the raw 64-byte signature.
      if PK_Off <= Pubkey_Blob'Last - 3 then
         SSH.Types.Decode_String (PK_Algo, PK_Algo_Len, Pubkey_Blob, PK_Off);
      end if;
      if PK_Off <= Pubkey_Blob'Last - 3 then
         SSH.Types.Decode_String (PK_Raw_Buf, PK_Raw_NLen, Pubkey_Blob, PK_Off);
         if PK_Raw_NLen = 32 then
            SSH.Types.Copy_String (Raw_Key, PK_Raw_CLen, PK_Raw_Buf (1 .. PK_Raw_NLen));
         end if;
      end if;
      if Sig_Off <= Sig_Blob'Last - 3 then
         SSH.Types.Decode_String (Sig_Algo, Sig_Algo_Len, Sig_Blob, Sig_Off);
      end if;
      if Sig_Off <= Sig_Blob'Last - 3 then
         SSH.Types.Decode_String (Sig_Raw_Buf, Sig_Raw_NLen, Sig_Blob, Sig_Off);
         if Sig_Raw_NLen = 64 then
            SSH.Types.Copy_String (Sig_Raw, Sig_Raw_CLen, Sig_Raw_Buf (1 .. Sig_Raw_NLen));
         end if;
      end if;

      pragma Unreferenced (PK_Algo, PK_Algo_Len, PK_Raw_CLen, Sig_Algo, Sig_Algo_Len, Sig_Raw_CLen);
      return Raw_Key = Authorized
             and then SSH.Crypto.Verify (Raw_Key, To_Sign (1 .. To_Sign_Len - 1), Sig_Raw);
   end Verify_Pubkey;

end SSH.Transport.Message_Logic;
