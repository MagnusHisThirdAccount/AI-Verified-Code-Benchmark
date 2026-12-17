with SPARK.Crypto.SHA2;

package body SPARK.Network.TLS.Transcript
  with SPARK_Mode => On
is
   procedure Reset (T : out Transcript) is
   begin
      T := (Len => 0, Buf => (others => 0));
   end Reset;

   procedure Append (T : in out Transcript; Msg : Byte_Buffer; Ok : out Boolean)
   is
   begin
      if Msg'Length <= Max_Transcript - T.Len then
         if Msg'Length > 0 then
            T.Buf (T.Len + 1 .. T.Len + Msg'Length) := Msg;
         end if;
         T.Len := T.Len + Msg'Length;
         Ok := True;
      else
         Ok := False;
      end if;
   end Append;

   procedure Hash (T : Transcript; Digest : out Hash_Output) is
   begin
      SPARK.Crypto.SHA2.SHA256 (T.Buf (1 .. T.Len), Digest);
   end Hash;

   procedure Replace_With_HRR (T : in out Transcript) is
      H : Hash_Output;
   begin
      --  Hash(ClientHello1), currently the whole transcript.
      SPARK.Crypto.SHA2.SHA256 (T.Buf (1 .. T.Len), H);
      --  message_hash header: type=254, 3-octet length = Hash_Len.
      T.Buf (1) := HT_Message_Hash;
      T.Buf (2) := 0;
      T.Buf (3) := 0;
      T.Buf (4) := Octet (Hash_Len);
      T.Buf (5 .. 4 + Hash_Len) := H;
      T.Len := 4 + Hash_Len;
   end Replace_With_HRR;

end SPARK.Network.TLS.Transcript;
