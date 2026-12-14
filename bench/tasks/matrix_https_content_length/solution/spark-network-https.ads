--  SPARK.Network.HTTPS — a small HTTP/1.1 client and server that run over the
--  formally-verified SPARK.Network.TLS transport.  This root holds the shared
--  bounds and helpers; the request/response codec is in the Client and Server
--  children.  Like the TLS core, the codec is IO-free and SPARK_Mode => On: it
--  turns bytes into fields and assembles message bytes; the bytes are carried
--  as TLS application data by a SPARK.Network.TLS.Session.  HTTP/1.1 with
--  "Connection: close" only (no keep-alive, no chunked transfer).

with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;

package SPARK.Network.HTTPS
  with SPARK_Mode => On
is
   use type Octet;

   Max_Host    : constant := 255;
   Max_Path    : constant := 1_024;
   Max_Body    : constant := 8_192;
   Max_Message : constant := Max_Fragment;   --  one TLS record's worth (16384)

   subtype Status_Code is Natural range 100 .. 599;

   CRLF : constant String := (1 => Character'Val (13), 2 => Character'Val (10));

   --  Append the bytes of S to Buf after P octets (1-based), advancing P.
   --  Sticky Ok: on overflow Ok is cleared and the append is a no-op.
   procedure Put_Str
     (Buf : in out Byte_Buffer; P : in out Natural; S : String;
      Ok : in out Boolean)
     with Global => null,
          Pre  => Buf'First = 1 and then Buf'Last <= Max_Message
                  and then P <= Max_Message,
          Post => P <= Max_Message;

   --  Append the bytes of B to Buf after P octets, advancing P.
   procedure Put_Bytes
     (Buf : in out Byte_Buffer; P : in out Natural; B : Byte_Buffer;
      Ok : in out Boolean)
     with Global => null,
          Pre  => Buf'First = 1 and then Buf'Last <= Max_Message
                  and then B'First = 1 and then P <= Max_Message,
          Post => P <= Max_Message;

   --  Append the decimal representation of N (e.g. a status code or
   --  Content-Length) to Buf.
   procedure Put_Nat
     (Buf : in out Byte_Buffer; P : in out Natural; N : Natural;
      Ok : in out Boolean)
     with Global => null,
          Pre  => Buf'First = 1 and then Buf'Last <= Max_Message
                  and then P <= Max_Message and then N <= Max_Message,
          Post => P <= Max_Message;

   --  Index (1-based) of the first octet after the "CRLF CRLF" header
   --  terminator in Buf (1 .. Len), or 0 if the headers are not terminated.
   function Header_End (Buf : Byte_Buffer; Len : Natural) return Natural
     with Global => null,
          Pre  => Buf'First = 1 and then Len <= Buf'Last
                  and then Buf'Last <= Max_Message,
          Post => Header_End'Result <= Len + 1;

   --  Value of the Content-Length header (case-insensitive, must start a header
   --  line) in Buf (1 .. Len), or -1 if absent / malformed / too large.
   function Content_Length (Buf : Byte_Buffer; Len : Natural) return Integer
     with Global => null,
          Pre  => Buf'First = 1 and then Len <= Buf'Last
                  and then Buf'Last <= Max_Message,
          Post => Content_Length'Result in -1 .. Max_Message;

   --  True iff a "Transfer-Encoding: chunked" header line is present.
   function Is_Chunked (Buf : Byte_Buffer; Len : Natural) return Boolean
     with Global => null,
          Pre  => Buf'First = 1 and then Len <= Buf'Last
                  and then Buf'Last <= Max_Message;

   --  Decode a chunked message body In_Buf (1 .. In_Len) into Out_Buf,
   --  stripping the chunk-size framing (RFC 7230 §4.1).  Ok = False if the
   --  body is malformed or the final 0-size chunk has not yet arrived.
   procedure Dechunk
     (In_Buf  : Byte_Buffer;
      In_Len  : Natural;
      Out_Buf : out Byte_Buffer;
      Out_Len : out Natural;
      Ok      : out Boolean)
     with Global => null,
          Pre  => In_Buf'First = 1 and then In_Len <= In_Buf'Last
                  and then In_Buf'Last <= Max_Message
                  and then Out_Buf'First = 1
                  and then Out_Buf'Last in 1 .. Max_Message,
          Post => Out_Len <= Out_Buf'Last;

end SPARK.Network.HTTPS;
