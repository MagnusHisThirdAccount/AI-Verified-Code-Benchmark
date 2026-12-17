--  SPARK.Network.TLS.Transcript — the running handshake transcript hash
--  (RFC 8446 §4.4.1).  Handshake messages are accumulated, in order, into a
--  bounded buffer; Transcript-Hash(messages) is SHA-256 over that buffer.
--
--  crypto-lib exposes SHA-256 only as a one-shot over a contiguous buffer, so
--  the messages are buffered and the prefix Buf (1 .. Len) is hashed on demand.
--  This is the bounded-record idiom: a fixed-capacity buffer plus a Len in
--  range, which keeps the flow/AoRTE proof trivial.
--
--  The HelloRetryRequest case (§4.4.1) replaces the initial ClientHello in the
--  transcript with the synthetic "message_hash" message; see Replace_With_HRR.

with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;

package SPARK.Network.TLS.Transcript
  with SPARK_Mode => On
is
   type Transcript is record
      Len : Natural range 0 .. Max_Transcript := 0;
      Buf : Byte_Buffer (1 .. Max_Transcript) := (others => 0);
   end record;

   --  Empty the transcript.
   procedure Reset (T : out Transcript)
     with Global => null, Post => T.Len = 0;

   --  Append one serialized handshake message.  Ok = False (and T unchanged) if
   --  the message would overflow the bounded buffer — never a silent drop.
   procedure Append (T : in out Transcript; Msg : Byte_Buffer; Ok : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Msg'Length <= Max_Handshake,
          Post => (if Ok then T.Len = T.Len'Old + Msg'Length
                         else T = T'Old);

   --  Transcript-Hash = SHA-256 of the accumulated messages (§4.4.1).
   procedure Hash (T : Transcript; Digest : out Hash_Output)
     with Global => null, Always_Terminates => True;

   --  HelloRetryRequest rewrite (§4.4.1): when an HRR is processed, the
   --  transcript so far (which holds exactly ClientHello1) is replaced by
   --      message_hash(254) || 0x00 0x00 0x20 || Hash(ClientHello1)
   --  after which the HRR and later messages are appended normally.
   procedure Replace_With_HRR (T : in out Transcript)
     with Global => null, Always_Terminates => True,
          Post => T.Len = 4 + Hash_Len;

end SPARK.Network.TLS.Transcript;
