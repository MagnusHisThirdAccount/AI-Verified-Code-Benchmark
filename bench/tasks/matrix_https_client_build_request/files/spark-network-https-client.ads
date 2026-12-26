--  SPARK.Network.HTTPS.Client — build an HTTP/1.1 GET request and parse the
--  response status line and body.  IO-free; the request bytes are sent as TLS
--  application data and the response bytes are the decrypted application data.

with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;

package SPARK.Network.HTTPS.Client
  with SPARK_Mode => On
is
   type Method_Kind is (M_GET, M_POST, M_PUT);

   --  Build a complete HTTP/1.1 request.  Bearer = "" omits the Authorization
   --  header; a non-empty Body is sent as application/json with Content-Length.
   procedure Build_Request
     (Method  : Method_Kind;
      Host    : String;
      Path    : String;
      Bearer  : String;
      Req_Body : Byte_Buffer;
      Out_Buf : out Byte_Buffer;
      Out_Len : out Natural;
      Success : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Host'Length <= Max_Host
                  and then Path'Length in 1 .. Max_Path
                  and then Bearer'Length <= 512
                  and then Req_Body'First = 1
                  and then Req_Body'Length <= Max_Body
                  and then Out_Buf'First = 1
                  and then Out_Buf'Last in 1 .. Max_Message,
          Post => Out_Len <= Out_Buf'Last;

   --  Build "GET <Path> HTTP/1.1" with Host/Connection: close headers.
   procedure Build_Get
     (Host    : String;
      Path    : String;
      Out_Buf : out Byte_Buffer;
      Out_Len : out Natural;
      Success : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Host'Length <= Max_Host
                  and then Path'Length in 1 .. Max_Path
                  and then Out_Buf'First = 1
                  and then Out_Buf'Last in 1 .. Max_Message,
          Post => Out_Len <= Out_Buf'Last;

   --  Parse a complete response.  Status is the 3-digit status code; the body
   --  is Buf (Body_First .. Body_First + Body_Len - 1).
   procedure Parse_Response
     (Buf        : Byte_Buffer;
      Status     : out Natural;
      Body_First : out Natural;
      Body_Len   : out Natural;
      Success    : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Buf'First = 1 and then Buf'Last in 1 .. Max_Message,
          Post => (if Success and then Body_Len > 0 then
                     Body_First in Buf'Range
                     and then Body_First + Body_Len - 1 <= Buf'Last);

end SPARK.Network.HTTPS.Client;
