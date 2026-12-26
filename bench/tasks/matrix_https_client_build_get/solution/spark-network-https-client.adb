package body SPARK.Network.HTTPS.Client
  with SPARK_Mode => On
is
   procedure Build_Request
     (Method  : Method_Kind;
      Host    : String;
      Path    : String;
      Bearer  : String;
      Req_Body : Byte_Buffer;
      Out_Buf : out Byte_Buffer;
      Out_Len : out Natural;
      Success : out Boolean)
   is
      P  : Natural := 0;
      Ok : Boolean := True;
   begin
      Out_Buf := (others => 0);
      case Method is
         when M_GET  => Put_Str (Out_Buf, P, "GET ", Ok);
         when M_POST => Put_Str (Out_Buf, P, "POST ", Ok);
         when M_PUT  => Put_Str (Out_Buf, P, "PUT ", Ok);
      end case;
      Put_Str (Out_Buf, P, Path, Ok);
      Put_Str (Out_Buf, P, " HTTP/1.1" & CRLF, Ok);
      Put_Str (Out_Buf, P, "Host: ", Ok);
      Put_Str (Out_Buf, P, Host, Ok);
      Put_Str (Out_Buf, P, CRLF, Ok);
      Put_Str (Out_Buf, P, "Connection: close" & CRLF, Ok);
      Put_Str (Out_Buf, P, "Accept: application/json" & CRLF, Ok);
      if Bearer'Length > 0 then
         Put_Str (Out_Buf, P, "Authorization: Bearer ", Ok);
         Put_Str (Out_Buf, P, Bearer, Ok);
         Put_Str (Out_Buf, P, CRLF, Ok);
      end if;
      if Req_Body'Length > 0 then
         Put_Str (Out_Buf, P, "Content-Type: application/json" & CRLF, Ok);
         Put_Str (Out_Buf, P, "Content-Length: ", Ok);
         Put_Nat (Out_Buf, P, Req_Body'Length, Ok);
         Put_Str (Out_Buf, P, CRLF, Ok);
      end if;
      Put_Str (Out_Buf, P, CRLF, Ok);
      if Req_Body'Length > 0 then
         Put_Bytes (Out_Buf, P, Req_Body, Ok);
      end if;
      Out_Len := (if P <= Out_Buf'Last then P else Out_Buf'Last);
      Success := Ok;
   end Build_Request;

   procedure Build_Get
     (Host    : String;
      Path    : String;
      Out_Buf : out Byte_Buffer;
      Out_Len : out Natural;
      Success : out Boolean)
   is
      P  : Natural := 0;
      Ok : Boolean := True;
   begin
      Out_Buf := (others => 0);
      Put_Str (Out_Buf, P, "GET ", Ok);
      Put_Str (Out_Buf, P, Path, Ok);
      Put_Str (Out_Buf, P, " HTTP/1.1" & CRLF, Ok);
      Put_Str (Out_Buf, P, "Host: ", Ok);
      Put_Str (Out_Buf, P, Host, Ok);
      Put_Str (Out_Buf, P, CRLF, Ok);
      Put_Str (Out_Buf, P, "Connection: close" & CRLF, Ok);
      Put_Str (Out_Buf, P, "Accept: */*" & CRLF, Ok);
      Put_Str (Out_Buf, P, CRLF, Ok);
      Out_Len := (if P <= Out_Buf'Last then P else Out_Buf'Last);
      Success := Ok;
   end Build_Get;

   procedure Parse_Response
     (Buf        : Byte_Buffer;
      Status     : out Natural;
      Body_First : out Natural;
      Body_Len   : out Natural;
      Success    : out Boolean)
   is
      Len : constant Natural := Buf'Last;
      SP  : Natural := 0;
      HE  : Natural;

      function Is_Digit (B : Octet) return Boolean is (B in 48 .. 57);
      function Val (B : Octet) return Natural is (Natural (B) - 48)
        with Pre => B in 48 .. 57;
   begin
      Status := 0;
      Body_First := 0;
      Body_Len := 0;
      Success := False;

      --  Status line must begin "HTTP/" and carry a space then a 3-digit code.
      if Len < 12 or else Buf (1) /= 72 then   --  'H'
         return;
      end if;
      for I in 1 .. Len loop
         if Buf (I) = 32 then   --  first space
            SP := I;
            exit;
         end if;
      end loop;
      if SP = 0 or else SP > Len - 3 then
         return;
      end if;
      if not (Is_Digit (Buf (SP + 1)) and then Is_Digit (Buf (SP + 2))
              and then Is_Digit (Buf (SP + 3)))
      then
         return;
      end if;
      Status := Val (Buf (SP + 1)) * 100 + Val (Buf (SP + 2)) * 10
              + Val (Buf (SP + 3));

      HE := Header_End (Buf, Len);
      if HE = 0 then
         return;   --  headers not terminated
      end if;
      Body_First := HE;
      Body_Len := (if HE <= Len then Len - HE + 1 else 0);
      Success := True;
   end Parse_Response;

end SPARK.Network.HTTPS.Client;
