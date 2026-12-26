--  Minimal HTTP/1.1 request parser + response builder -- the PROVEN, IO-free
--  core of the CRL/OCSP distribution server.  All untrusted bytes are handled
--  here, AoRTE-proven, so the classic simple-server vulnerabilities are
--  structurally excluded:
--
--    * buffer overflow      -> every buffer is bounded and proven in range;
--    * path traversal       -> the path is only ever EXACT-matched against a
--                              fixed route set (Path_Is); it is never used to
--                              build a filesystem path, and control / non-ASCII
--                              bytes are rejected;
--    * response splitting    -> Build_Response reflects NOTHING from the request;
--    * request smuggling     -> Transfer-Encoding: chunked is rejected; a single
--                              Content-Length; the shell always sends
--                              Connection: close (no keep-alive);
--    * Content-Length overflow -> bounded, saturating decimal parse;
--    * oversized input / header flood -> Max_Request / Max_Body / header caps.
--
--  The socket read/write loop lives in the SPARK_Mode=>Off shell
--  SPARK.Certificates.HTTP.Server; this unit performs NO IO.

with Interfaces; use type Interfaces.Unsigned_8;

package SPARK.Certificates.HTTP
  with SPARK_Mode => On
is
   Max_Path     : constant := 256;
   Max_Request  : constant := 16_384;   --  largest request we will parse
   Max_Body     : constant := 8_192;    --  cap on a POST body (OCSP requests are tiny)
   Max_Response : constant := 65_535;

   type Method_T is (M_GET, M_POST, M_Unsupported);

   --  Outcome of parsing a request: well-formed (PR_OK), malformed (PR_Bad ->
   --  400), too large (PR_Too_Large -> 413), or a method other than GET/POST
   --  (PR_Bad_Method -> 405).
   type Parse_Result is (PR_OK, PR_Bad, PR_Too_Large, PR_Bad_Method);

   type Request is record
      Result       : Parse_Result := PR_Bad;
      Method       : Method_T := M_Unsupported;
      Path_Len     : Natural range 0 .. Max_Path := 0;
      Path         : String (1 .. Max_Path) := (others => ' ');
      Content_Len  : Natural range 0 .. Max_Body := 0;
      Body_First   : Natural := 0;          --  1-based index of body start, 0 if none
      Target_First : Natural := 0;          --  1-based offset of the target in Buf
   end record;

   --  FUNCTIONAL postcondition (beyond AoRTE):
   --    * method soundness -- Method is GET/POST only if the request line really
   --      begins with "GET " / "POST ";
   --    * path soundness   -- on success, the Path field is exactly the request
   --      target bytes (so routing decisions are made on the real target).
   procedure Parse (Buf : Byte_Array; Req : out Request)
     with Global => null,
          Pre => Buf'First = 1 and then Buf'Last in 1 .. Max_Request,
          Post =>
            (if Req.Method = M_GET then
               Buf'Last >= 4
               and then Buf (1) = Byte (Character'Pos ('G'))
               and then Buf (2) = Byte (Character'Pos ('E'))
               and then Buf (3) = Byte (Character'Pos ('T'))
               and then Buf (4) = 32)
            and then
            (if Req.Method = M_POST then
               Buf'Last >= 5
               and then Buf (1) = Byte (Character'Pos ('P'))
               and then Buf (2) = Byte (Character'Pos ('O'))
               and then Buf (3) = Byte (Character'Pos ('S'))
               and then Buf (4) = Byte (Character'Pos ('T'))
               and then Buf (5) = 32)
            and then
            (if Req.Result = PR_OK then
               Req.Target_First >= 1
               and then Req.Path_Len >= 1
               and then Req.Target_First + Req.Path_Len - 1 <= Buf'Last
               and then (for all K in 1 .. Req.Path_Len =>
                           Character'Pos (Req.Path (K)) =
                             Natural (Buf (Req.Target_First + K - 1))));

   --  Exact (case-sensitive) match of the request target against a fixed route.
   --  The result is precisely element-wise equality -- the router never does
   --  prefix or wildcard matching, so a traversal target matches no fixed route.
   function Path_Is (Req : Request; S : String) return Boolean
     with Global => null, Pre => S'Length <= Max_Path,
          Post => Path_Is'Result =
            (Req.Path_Len = S'Length
             and then (for all K in 0 .. S'Length - 1 =>
                         Req.Path (K + 1) = S (S'First + K)));

   type Status_Code is
     (OK_200, Bad_400, Not_Found_404, Method_405, Too_Large_413,
      Unsupported_415, Server_Err_500);
   type Content_Kind is (CT_CRL, CT_OCSP, CT_PKCS7, CT_Text);

   --  Assemble a complete HTTP/1.1 response (status line + fixed headers +
   --  Payload) into Out_Buf.  Nothing from any request is included, so header
   --  injection / response splitting cannot occur.  Ok = False if Out_Buf is
   --  too small for status line + headers + Payload.
   procedure Build_Response
     (Code    : Status_Code;
      Kind    : Content_Kind;
      Payload : Byte_Array;
      Out_Buf : out Byte_Array;
      Last    : out Natural;
      Ok      : out Boolean)
     with Global => null,
          Pre  => Out_Buf'First = 1 and then Out_Buf'Last in 1 .. Max_Response
                  and then Payload'Length <= Max_Response,
          Post => Last <= Out_Buf'Last;

end SPARK.Certificates.HTTP;
