--  SPARK.Network.Matrix — the Matrix client-server API request/response layer
--  (https://spec.matrix.org, client-server v3).  IO-free and SPARK_Mode => On:
--  it builds the JSON request bodies and parses the JSON responses for the
--  login -> find-room -> send-message flow, on top of SPARK.JSON.  The HTTP
--  framing is SPARK.Network.HTTPS.Client.Build_Request; the actual TLS/socket
--  transport is the (out-of-fragment) shell.  Nothing here raises.
--
--  Flow:
--    1. POST /_matrix/client/v3/login          (Build_Login_Body / Parse_Login)
--    2. GET  /_matrix/client/v3/joined_rooms    (Parse_Joined_Rooms)  or
--       GET  /_matrix/client/v3/directory/room/{alias}  (Parse_Room_Id)
--    3. PUT  /_matrix/client/v3/rooms/{id}/send/m.room.message/{txn}
--                                               (Build_Message_Body / Parse_Event_Id)

with SPARK.Network.TLS.Types;
with SPARK.JSON;

package SPARK.Network.Matrix
  with SPARK_Mode => On
is
   --  Octet buffers come from the TLS layer (exposed as a subtype to avoid the
   --  name clash with SPARK.JSON, which also defines Error_Kind/Max_Text/...).
   subtype Byte_Buffer is SPARK.Network.TLS.Types.Byte_Buffer;

   Max_Field    : constant := 1024;   --  longest token/id/body we accept or emit
   Max_Items    : constant := 32;     --  rooms / messages returned per call
   Max_Item_Len : constant := 1024;   --  per room-id / sender / message body

   --  A bounded string (room id, sender, message body, room name).
   type Str_Item is record
      Len  : Natural range 0 .. Max_Item_Len := 0;
      Data : String (1 .. Max_Item_Len) := (others => ' ');
   end record;

   type Item_Index is range 1 .. Max_Items;
   type Str_Array is array (Item_Index) of Str_Item;

   --  A list of strings (e.g. joined room ids).
   type Str_List is record
      Count : Natural range 0 .. Max_Items := 0;
      Item  : Str_Array;
   end record;

   --  A single m.room.message event (sender + text body).
   type Msg_Item is record
      Sender : Str_Item;
      Text   : Str_Item;
   end record;
   type Msg_Array is array (Item_Index) of Msg_Item;
   type Msg_List is record
      Count : Natural range 0 .. Max_Items := 0;
      Item  : Msg_Array;
   end record;

   --  Build the JSON body of an m.login.password request.  Is_Email selects an
   --  m.id.thirdparty (email) identifier; otherwise m.id.user.  The password is
   --  used only to fill the body and is never logged or retained elsewhere.
   procedure Build_Login_Body
     (Is_Email   : Boolean;
      Identifier : String;
      Password   : String;
      Out_Buf    : out Byte_Buffer;
      Out_Len    : out Natural;
      Success    : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Identifier'First = 1 and then Identifier'Length <= 512
                  and then Password'First = 1 and then Password'Length <= 512
                  and then Out_Buf'First = 1 and then Out_Buf'Last in 1 .. Max_Field,
          Post => Out_Len <= Out_Buf'Last;

   --  Build the JSON body of an m.room.message / m.text event.
   procedure Build_Message_Body
     (Text    : String;
      Out_Buf : out Byte_Buffer;
      Out_Len : out Natural;
      Success : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Text'First = 1 and then Text'Length <= 512
                  and then Out_Buf'First = 1 and then Out_Buf'Last in 1 .. Max_Field,
          Post => Out_Len <= Out_Buf'Last;

   --  Extract a top-level string field (e.g. "access_token", "user_id",
   --  "event_id", "room_id") from a JSON response body into Val (1 .. Len).
   procedure Get_String_Field
     (Body_Text : String;
      Field     : String;
      Val       : out String;
      Len       : out Natural;
      Found     : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Body_Text'First = 1 and then Body_Text'Last in 0 .. SPARK.JSON.Max_Text
                  and then Field'First = 1 and then Field'Length <= 64
                  and then Val'First = 1 and then Val'Last in 1 .. Max_Field,
          Post => Len <= Val'Last;

   --  Extract the first room id from a {"joined_rooms":["!a:b",...]} response.
   procedure First_Joined_Room
     (Body_Text : String;
      Room_Id   : out String;
      Len       : out Natural;
      Found     : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Body_Text'First = 1 and then Body_Text'Last in 0 .. SPARK.JSON.Max_Text
                  and then Room_Id'First = 1 and then Room_Id'Last in 1 .. Max_Field,
          Post => Len <= Room_Id'Last;

   --  List every room id from a {"joined_rooms":["!a:b",...]} response into
   --  Rooms (Rooms.Item (1 .. Rooms.Count)).  Ok is False only on malformed
   --  JSON; an empty array yields Ok=True, Count=0.  Ids past Max_Items or
   --  longer than Max_Item_Len are dropped (Ok stays True).
   procedure List_Joined_Rooms
     (Body_Text : String;
      Rooms     : out Str_List;
      Ok        : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Body_Text'First = 1 and then Body_Text'Last in 0 .. SPARK.JSON.Max_Text,
          Post => Rooms.Count <= Max_Items;

   --  Parse the "chunk" array of a /messages (or /sync timeline) response,
   --  extracting each m.room.message event's sender and m.text body into Msgs
   --  in array order.  Non-message events and non-text messages are skipped.
   procedure Parse_Messages
     (Body_Text : String;
      Msgs      : out Msg_List;
      Ok        : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Body_Text'First = 1 and then Body_Text'Last in 0 .. SPARK.JSON.Max_Text,
          Post => Msgs.Count <= Max_Items;

   --  Build "/_matrix/client/v3/rooms/<id>/messages?dir=b&limit=<n>" — the
   --  read-history endpoint (dir=b walks backwards from the most recent).
   procedure Build_Messages_Path
     (Room_Id  : String;
      Limit    : Positive;
      Out_Path : out String;
      Out_Len  : out Natural;
      Success  : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Room_Id'First = 1 and then Room_Id'Length <= 255
                  and then Limit <= 999
                  and then Out_Path'First = 1 and then Out_Path'Last in 1 .. 1024,
          Post => Out_Len <= Out_Path'Last;

   --  Build "/_matrix/client/v3/rooms/<id>/state/m.room.name/" — the response
   --  body's "name" field (via Get_String_Field) is the room's display name.
   procedure Build_State_Name_Path
     (Room_Id  : String;
      Out_Path : out String;
      Out_Len  : out Natural;
      Success  : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Room_Id'First = 1 and then Room_Id'Length <= 255
                  and then Out_Path'First = 1 and then Out_Path'Last in 1 .. 1024,
          Post => Out_Len <= Out_Path'Last;

   --  Build the path "/_matrix/client/v3/rooms/<id>/send/m.room.message/<txn>".
   procedure Build_Send_Path
     (Room_Id : String;
      Txn     : String;
      Out_Path : out String;
      Out_Len  : out Natural;
      Success  : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Room_Id'First = 1 and then Room_Id'Length <= 255
                  and then Txn'First = 1 and then Txn'Length <= 64
                  and then Out_Path'First = 1 and then Out_Path'Last in 1 .. 1024,
          Post => Out_Len <= Out_Path'Last;

end SPARK.Network.Matrix;
