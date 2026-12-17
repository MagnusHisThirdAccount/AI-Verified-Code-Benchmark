with Ada.Streams;

--  SSH message numbers (RFC 4250 s4.1.2, assigned by RFC 4253/4252/4254).  The single
--  canonical home for the byte that tags every SSH packet, so the transport, the message
--  logic and the channel handlers all dispatch on the SAME named constants.  Previously
--  these were re-declared in three units (connection-core, session_logic, pty) in two
--  casings; Ada's case-insensitivity means every existing reference resolves here unchanged.
package SSH.Messages with SPARK_Mode is

   pragma Pure;

   subtype Message_Id is Ada.Streams.Stream_Element;

   --  Transport layer (RFC 4253)
   Msg_Disconnect           : constant Message_Id := 1;
   Msg_Service_Request      : constant Message_Id := 5;
   Msg_Service_Accept       : constant Message_Id := 6;
   Msg_Kexinit              : constant Message_Id := 20;
   Msg_Newkeys              : constant Message_Id := 21;
   Msg_Kex_Ecdh_Init        : constant Message_Id := 30;
   Msg_Kex_Ecdh_Reply       : constant Message_Id := 31;

   --  User authentication (RFC 4252)
   Msg_Userauth_Request     : constant Message_Id := 50;
   Msg_Userauth_Failure     : constant Message_Id := 51;
   Msg_Userauth_Success     : constant Message_Id := 52;
   Msg_Userauth_Pk_Ok       : constant Message_Id := 60;

   --  Connection protocol / channels (RFC 4254)
   Msg_Channel_Open         : constant Message_Id := 90;
   Msg_Channel_Open_Confirm : constant Message_Id := 91;
   Msg_Channel_Data         : constant Message_Id := 94;
   Msg_Channel_Eof          : constant Message_Id := 96;
   Msg_Channel_Close        : constant Message_Id := 97;
   Msg_Channel_Request      : constant Message_Id := 98;
   Msg_Channel_Success      : constant Message_Id := 99;

end SSH.Messages;
