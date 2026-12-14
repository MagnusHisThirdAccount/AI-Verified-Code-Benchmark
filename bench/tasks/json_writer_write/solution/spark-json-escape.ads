--  SPARK.JSON.Escape — JSON string escaping (RFC 8259 §7).
--    * Escape   : decoded octets  -> escaped string content (no surrounding ").
--    * Unescape : escaped content -> decoded octets, decoding \-escapes and
--                 \uXXXX (with surrogate pairs) into UTF-8.
--  Proved free of run-time errors; round-trip (Unescape o Escape = identity at
--  the octet level) is exercised by the test suite.

package SPARK.JSON.Escape
  with SPARK_Mode => On
is
   --  Escape Raw into Buf (1 .. Last) as JSON string content.  Ok = False if
   --  Buf is too small (worst case is 6 output octets per input octet).
   procedure Escape
     (Raw : String; Buf : out String; Last : out Natural; Ok : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Raw'First >= 1 and then Raw'Last <= Max_Text
                  and then Buf'First = 1 and then Buf'Last in 1 .. Max_Pool,
          Post => Last <= Buf'Last;

   --  Unescape JSON string content Raw into Buf (1 .. Last).  Ok = False on a
   --  malformed escape / unpaired surrogate, or if Buf is too small.
   procedure Unescape
     (Raw : String; Buf : out String; Last : out Natural; Ok : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Raw'First >= 1 and then Raw'Last <= Max_Text
                  and then Buf'First = 1 and then Buf'Last in 1 .. Max_Pool,
          Post => Last <= Buf'Last;

end SPARK.JSON.Escape;
