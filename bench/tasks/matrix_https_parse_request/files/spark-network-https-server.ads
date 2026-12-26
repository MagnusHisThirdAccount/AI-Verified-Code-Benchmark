--  SPARK.Network.HTTPS.Server — parse an HTTP/1.1 request line and build a
--  response.  IO-free; the request bytes are the decrypted TLS application
--  data and the response bytes are sent back as application data.

with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;

package SPARK.Network.HTTPS.Server
  with SPARK_Mode => On
is
   type Method_T is (M_GET, M_HEAD, M_Other);

   --  Parse the request line: method and the request target span
   --  Buf (Path_First .. Path_First + Path_Len - 1).
   procedure Parse_Request
     (Buf        : Byte_Buffer;
      Method     : out Method_T;
      Path_First : out Natural;
      Path_Len   : out Natural;
      Success    : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Buf'First = 1 and then Buf'Last in 1 .. Max_Message,
          Post => (if Success and then Path_Len > 0 then
                     Path_First in Buf'Range
                     and then Path_First + Path_Len - 1 <= Buf'Last);

   --  Build a complete response with the given status, Content-Type, and body.
   procedure Build_Response
     (Status       : Status_Code;
      Content_Type : String;
      Body_Bytes   : Byte_Buffer;
      Out_Buf      : out Byte_Buffer;
      Out_Len      : out Natural;
      Success      : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Content_Type'Length <= 128
                  and then Body_Bytes'First = 1
                  and then Body_Bytes'Length <= Max_Body
                  and then Out_Buf'First = 1
                  and then Out_Buf'Last in 1 .. Max_Message,
          Post => Out_Len <= Out_Buf'Last;

end SPARK.Network.HTTPS.Server;
