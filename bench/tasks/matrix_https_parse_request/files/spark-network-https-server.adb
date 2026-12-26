package body SPARK.Network.HTTPS.Server
  with SPARK_Mode => On
is
   procedure Parse_Request
     (Buf        : Byte_Buffer;
      Method     : out Method_T;
      Path_First : out Natural;
      Path_Len   : out Natural;
      Success    : out Boolean)
   is

   begin
      null;
   end Parse_Request;

   procedure Build_Response
     (Status       : Status_Code;
      Content_Type : String;
      Body_Bytes   : Byte_Buffer;
      Out_Buf      : out Byte_Buffer;
      Out_Len      : out Natural;
      Success      : out Boolean)
   is
      P  : Natural := 0;
      Ok : Boolean := True;
   begin
      Out_Buf := (others => 0);
      Put_Str (Out_Buf, P, "HTTP/1.1 ", Ok);
      Put_Nat (Out_Buf, P, Status, Ok);
      Put_Str (Out_Buf, P, " ", Ok);
      case Status is
         when 400 => Put_Str (Out_Buf, P, "Bad Request", Ok);
         when 404 => Put_Str (Out_Buf, P, "Not Found", Ok);
         when 405 => Put_Str (Out_Buf, P, "Method Not Allowed", Ok);
         when 500 => Put_Str (Out_Buf, P, "Internal Server Error", Ok);
         when others => Put_Str (Out_Buf, P, "OK", Ok);
      end case;
      Put_Str (Out_Buf, P, CRLF, Ok);
      Put_Str (Out_Buf, P, "Content-Type: ", Ok);
      Put_Str (Out_Buf, P, Content_Type, Ok);
      Put_Str (Out_Buf, P, CRLF, Ok);
      Put_Str (Out_Buf, P, "Content-Length: ", Ok);
      Put_Nat (Out_Buf, P, Body_Bytes'Length, Ok);
      Put_Str (Out_Buf, P, CRLF, Ok);
      Put_Str (Out_Buf, P, "Connection: close" & CRLF, Ok);
      Put_Str (Out_Buf, P, CRLF, Ok);
      Put_Bytes (Out_Buf, P, Body_Bytes, Ok);
      Out_Len := (if P <= Out_Buf'Last then P else Out_Buf'Last);
      Success := Ok;
   end Build_Response;

end SPARK.Network.HTTPS.Server;
