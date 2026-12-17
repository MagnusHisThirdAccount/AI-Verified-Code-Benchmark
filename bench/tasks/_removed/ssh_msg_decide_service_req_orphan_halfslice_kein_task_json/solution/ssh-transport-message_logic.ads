--  =====================================================================
--  SSH.Transport.Message_Logic -- SSH message parsing, response building, and auth decisions.
--
--  The connection handler receives a packet, calls a Decide_* function here to compute WHAT to do
--  -- returned as a value (a Channel_Decision, a Userauth_Request, a Reply_Packet) -- and then
--  performs it.  Parsing, protocol policy, reply byte-encoding, and the signature/key checks live
--  here; the network / PTY / exec I/O lives in the connection shell.
--  =====================================================================

with Ada.Streams;
with Interfaces;
with SSH.Crypto;

package SSH.Transport.Message_Logic with SPARK_Mode => On is
   use type Ada.Streams.Stream_Element_Offset;

   Max_Command : constant := 256;

   --  What the server should do in response to an SSH_MSG_CHANNEL_REQUEST, as a value.
   --  The shell pattern-matches on Action and performs the corresponding effect.
   type Channel_Action is (Ignore, Run_Exec, Set_Pty, Start_Shell);

   type Channel_Decision (Action : Channel_Action := Ignore) is record
      Channel    : Interfaces.Unsigned_32;   --  the recipient channel
      Want_Reply : Boolean;                  --  send CHANNEL_SUCCESS first?
      case Action is
         when Run_Exec =>
            Command : String (1 .. Max_Command);   --  the command to run ...
            Cmd_Len : Natural;                      --  ... its length (<= Max_Command)
         when Set_Pty =>
            Cols : Natural;                         --  clamped terminal dimensions
            Rows : Natural;
         when others =>
            null;
      end case;
   end record;

   --  parse an SSH_MSG_CHANNEL_REQUEST payload and decide the server's response.
   --  Guarantees on the result:
   --  a Run_Exec decision has a length in range, a Set_Pty decision has clamped dims.
   function Decide_Channel_Request (Payload : Ada.Streams.Stream_Element_Array)
                                    return Channel_Decision
   with
     Global => null,
     Pre  => Payload'First = 1 and then Payload'Length >= 8 and then Payload'Last <= 100_000,
     Post => (if Decide_Channel_Request'Result.Action = Run_Exec
                then Decide_Channel_Request'Result.Cmd_Len <= Max_Command)
             and then (if Decide_Channel_Request'Result.Action = Set_Pty
                         then Decide_Channel_Request'Result.Cols in 1 .. 1000
                              and then Decide_Channel_Request'Result.Rows in 1 .. 1000);

   --  An SSH_MSG_SERVICE_REQUEST decodes to the requested service name to accept.
   type Service_Decision is record
      Name : String (1 .. 128);
      Len  : Natural;            --  bytes of Name that are valid (<= 128; 0 = decode failed)
   end record;

   --  decode the service name from an SSH_MSG_SERVICE_REQUEST payload.
   function Decide_Service_Request (Payload : Ada.Streams.Stream_Element_Array)
                                    return Service_Decision
   with
     Global => null,
     Pre  => Payload'First = 1 and then Payload'Length >= 8 and then Payload'Last <= 100_000,
     Post => Decide_Service_Request'Result.Len <= 128;

   --  decode the peer's channel number from an SSH_MSG_CHANNEL_OPEN payload (the server
   --  always confirms), so the shell can send the confirmation for that channel.
   function Decide_Channel_Open (Payload : Ada.Streams.Stream_Element_Array)
                                 return Interfaces.Unsigned_32
   with
     Global => null,
     Pre => Payload'First = 1 and then Payload'Length >= 8 and then Payload'Last <= 100_000;

   --  An SSH_MSG_USERAUTH_REQUEST, parsed into its fields and classified: an unsupported method,
   --  a public-key probe (no signature), or a signed request.  The shell does the crypto + reply
   --  for the classified case (compare the key / verify the signature -- itself proven code).
   Max_Blob : constant := 512;
   type Auth_Kind is (Auth_Unsupported, Auth_Probe, Auth_Signed);
   type Userauth_Request is record
      Kind        : Auth_Kind;
      User_Name   : String (1 .. 128);
      User_Len    : Natural;
      Service     : String (1 .. 128);
      Service_Len : Natural;
      Algo_Name   : String (1 .. 64);
      Algo_Len    : Natural;
      Pubkey      : Ada.Streams.Stream_Element_Array (1 .. Max_Blob);
      Pubkey_Len  : Ada.Streams.Stream_Element_Count;
      Sig         : Ada.Streams.Stream_Element_Array (1 .. Max_Blob);
      Sig_Len     : Ada.Streams.Stream_Element_Count;
   end record;

   --  parse + classify an SSH_MSG_USERAUTH_REQUEST payload.
   function Parse_Userauth (Payload : Ada.Streams.Stream_Element_Array) return Userauth_Request
   with
     Global => null,
     Pre  => Payload'First = 1 and then Payload'Length >= 8 and then Payload'Last <= 100_000,
     Post => Parse_Userauth'Result.User_Len <= 128
             and then Parse_Userauth'Result.Service_Len <= 128
             and then Parse_Userauth'Result.Algo_Len <= 64
             and then Parse_Userauth'Result.Pubkey_Len <= Max_Blob
             and then Parse_Userauth'Result.Sig_Len <= Max_Blob;

   -----------------------------------------------------------------------------------------------
   --  Response builders.  Constructing an outgoing packet is byte-encoding, so it moves here;
   --  the shell only calls Send on Data (1 .. Len).  Each Post guarantees Len is in range so the
   --  shell's slice is always valid.
   -----------------------------------------------------------------------------------------------
   Max_Reply : constant := 1024;
   type Reply_Packet is record
      Data : Ada.Streams.Stream_Element_Array (1 .. Max_Reply);
      Len  : Ada.Streams.Stream_Element_Offset;   --  bytes to send (1 .. Max_Reply)
   end record;

   function Build_Service_Accept (Name : String) return Reply_Packet
   with Global => null, Pre => Name'First = 1 and then Name'Length <= 200,
        Post => Build_Service_Accept'Result.Len in 1 .. Max_Reply;

   function Build_Userauth_Failure return Reply_Packet
   with Global => null, Post => Build_Userauth_Failure'Result.Len in 1 .. Max_Reply;

   function Build_Userauth_Success return Reply_Packet
   with Global => null, Post => Build_Userauth_Success'Result.Len in 1 .. Max_Reply;

   function Build_Channel_Open_Confirm (Channel : Interfaces.Unsigned_32) return Reply_Packet
   with Global => null, Post => Build_Channel_Open_Confirm'Result.Len in 1 .. Max_Reply;

   function Build_Channel_Success (Channel : Interfaces.Unsigned_32) return Reply_Packet
   with Global => null, Post => Build_Channel_Success'Result.Len in 1 .. Max_Reply;

   function Build_Channel_Close return Reply_Packet
   with Global => null, Post => Build_Channel_Close'Result.Len in 1 .. Max_Reply;

   --  An "exit-status" CHANNEL_REQUEST (RFC 4254 s6.10) reporting a command's exit code.
   --  Shared by the exec-result path and the interactive-shell relay (previously built verbatim
   --  in both connection-core.Send_Exec_Result and pty.Send_Exit_Status).
   function Build_Exit_Status (Channel : Interfaces.Unsigned_32;
                               Code    : Interfaces.Unsigned_32) return Reply_Packet
   with Global => null, Post => Build_Exit_Status'Result.Len in 1 .. Max_Reply;

   function Build_Pk_Ok (Algo : String; Algo_Len : Natural;
                         Pubkey : Ada.Streams.Stream_Element_Array;
                         Pubkey_Len : Ada.Streams.Stream_Element_Count) return Reply_Packet
   with Global => null,
        Pre  => Algo'First = 1 and then Algo'Last = 64 and then Algo_Len <= 64
                and then Pubkey'First = 1 and then Pubkey'Last = Max_Blob and then Pubkey_Len <= Max_Blob,
        Post => Build_Pk_Ok'Result.Len in 1 .. Max_Reply;

   -----------------------------------------------------------------------------------------------
   --  Authentication decisions.  The cryptography they use -- constant-time key compare,
   --  Ed25519 signature verification -- is itself proven SPARK (SSH.Crypto, now On).
   -----------------------------------------------------------------------------------------------

   --  A public-key PROBE is accepted iff the offered ssh-ed25519 key equals the authorized key.
   function Pubkey_Probe_Ok (Algo : String; Algo_Len : Natural;
                             Pubkey_Blob : Ada.Streams.Stream_Element_Array;
                             Pubkey_Len : Ada.Streams.Stream_Element_Count;
                             Authorized : SSH.Crypto.Key_32) return Boolean
   with Global => null,
        Pre => Algo'First = 1 and then Algo'Last = 64 and then Algo_Len <= 64
               and then Pubkey_Blob'First = 1 and then Pubkey_Blob'Last = Max_Blob
               and then Pubkey_Len <= Max_Blob;

   --  A SIGNED request authenticates iff the offered key equals the authorized key AND the
   --  client's signature over the reconstructed RFC 4252 s7 blob verifies.
   function Verify_Pubkey (Session_ID  : Ada.Streams.Stream_Element_Array;
                           User        : String; User_Len    : Natural;
                           Service     : String; Service_Len : Natural;
                           Algo        : String; Algo_Len    : Natural;
                           Pubkey_Blob : Ada.Streams.Stream_Element_Array;
                           Pubkey_Len  : Ada.Streams.Stream_Element_Count;
                           Sig_Blob    : Ada.Streams.Stream_Element_Array;
                           Authorized  : SSH.Crypto.Key_32) return Boolean
   with Global => null,
        Pre => Session_ID'First = 1 and then Session_ID'Length = 32
               and then User'First = 1 and then User'Last = 128 and then User_Len <= 128
               and then Service'First = 1 and then Service'Last = 128 and then Service_Len <= 128
               and then Algo'First = 1 and then Algo'Last = 64 and then Algo_Len <= 64
               and then Pubkey_Blob'First = 1 and then Pubkey_Blob'Last = Max_Blob
               and then Pubkey_Len <= Max_Blob
               and then Sig_Blob'First = 1 and then Sig_Blob'Last = Max_Blob;

end SSH.Transport.Message_Logic;
