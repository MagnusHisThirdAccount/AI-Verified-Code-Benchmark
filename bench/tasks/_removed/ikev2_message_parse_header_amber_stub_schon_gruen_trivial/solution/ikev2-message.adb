with Interfaces; use Interfaces;

package body IKEv2.Message
  with SPARK_Mode => On
is
   use type Octet;

   ----------------------------------------------------------------------------
   --  Parsing
   ----------------------------------------------------------------------------

   procedure Parse_Header (Buf : Byte_Buffer; H : out Header;
                           Err : out Error_Kind)
   is
      C   : Cursor;
      Ver : Octet;
   begin
      Err := No_Error;
      Get_Bytes (Buf, C, H.SPIi);
      Get_Bytes (Buf, C, H.SPIr);
      Get_U8  (Buf, C, H.Next_Payload);
      Get_U8  (Buf, C, Ver);
      Get_U8  (Buf, C, H.Exchange);
      Get_U8  (Buf, C, H.Flags);
      Get_U32 (Buf, C, H.Message_ID);
      Get_U32 (Buf, C, H.Length);

      if not C.Ok then
         Err := Truncated;
         return;
      end if;
      if Shift_Right (Ver, 4) /= IKE_Major_Version then
         Err := Bad_Version;
         return;
      end if;
      if H.Length < U32 (Header_Size)
        or else H.Length > U32 (Buf'Length)
      then
         Err := Bad_Length;
      end if;
   end Parse_Header;

   procedure Parse_Payloads
     (Buf : Byte_Buffer; First_Type : Octet; Start : Cursor_Pos;
      List : out Payload_Array; Count : out Payload_Count;
      Err : out Error_Kind)
   is
      C       : Cursor := (Pos => Start, Ok => True);
      Cur     : Octet  := First_Type;
      Next_T  : Octet;
      PLen    : U16;
      BF      : Cursor_Pos;
      BodyLen : Message_Length;
   begin
      List  := (others => (PType => PL_None, Body_First => 1, Body_Len => 0));
      Count := 0;
      Err   := No_Error;

      for I in 1 .. Max_Payloads loop
         exit when Cur = PL_None;

         Get_U8  (Buf, C, Next_T);
         Skip    (Buf, C, 1);  --  Critical bit + RESERVED, ignored (RFC 7296 §3.2)
         Get_U16 (Buf, C, PLen);
         if not C.Ok then
            Err := Truncated;
            return;
         end if;
         if PLen < U16 (Gen_Payload_Hdr) then
            Err := Bad_Length;
            return;
         end if;

         BodyLen := Message_Length (PLen) - Gen_Payload_Hdr;
         Get_Span (Buf, C, BodyLen, BF);
         if not C.Ok then
            Err := Truncated;
            return;
         end if;

         Count := Count + 1;
         List (Count) :=
           (PType => Cur, Body_First => BF, Body_Len => BodyLen);
         Cur := Next_T;

         pragma Loop_Invariant (Count <= I);
         pragma Loop_Invariant (C.Pos <= Buf'Last + 1);
         pragma Loop_Invariant
           (for all J in 1 .. Count => Body_In_Buf (List (J), Buf));
      end loop;

      if Cur /= PL_None then
         Err := Unexpected_Payload;  --  more than Max_Payloads payloads
      end if;
   end Parse_Payloads;

   function Find (List : Payload_Array; Count : Payload_Count; PType : Octet)
     return Payload_Count
   is
   begin
      for I in 1 .. Count loop
         if List (I).PType = PType then
            return I;
         end if;
      end loop;
      return 0;
   end Find;

   ----------------------------------------------------------------------------
   --  Building
   ----------------------------------------------------------------------------

   procedure Start_Message
     (Buf : in out Byte_Buffer; B : out Builder;
      Initiator_SPI, Responder_SPI : SPI;
      Exchange, Flags : Octet; Message_ID : U32)
   is
      C : Cursor;
   begin
      Put_Bytes (Buf, C, Initiator_SPI);
      Put_Bytes (Buf, C, Responder_SPI);
      Put_U8  (Buf, C, PL_None);                             --  NP placeholder
      Put_U8  (Buf, C, Shift_Left (IKE_Major_Version, 4));   --  MjVer 2, MnVer 0
      Put_U8  (Buf, C, Exchange);
      Put_U8  (Buf, C, Flags);
      Put_U32 (Buf, C, Message_ID);
      Put_U32 (Buf, C, 0);                                   --  length placeholder
      B := (C => C, Link => 17, Ok => C.Ok);
   end Start_Message;

   procedure Add_Payload
     (Buf : in out Byte_Buffer; B : in out Builder;
      PType : Octet; Payload_Body : Byte_Buffer)
   is
      P    : Cursor_Pos;
      PLen : Natural;
   begin
      if not B.Ok then
         return;
      end if;
      if Payload_Body'Length > Max_Message - Gen_Payload_Hdr then
         B.Ok := False;
         return;
      end if;

      Wire.Poke_U8 (Buf, B.Link, PType, B.Ok);  --  link previous NP field
      P    := B.C.Pos;
      PLen := Gen_Payload_Hdr + Payload_Body'Length;

      Put_U8  (Buf, B.C, PL_None);              --  this payload's NP placeholder
      Put_U8  (Buf, B.C, 0);                    --  Critical + RESERVED
      Put_U16 (Buf, B.C, U16 (PLen));
      Put_Bytes (Buf, B.C, Payload_Body);

      B.Link := P;
      B.Ok   := B.Ok and then B.C.Ok;
   end Add_Payload;

   procedure Finish_Message
     (Buf : in out Byte_Buffer; B : in out Builder;
      Total : out Message_Length; Ok : out Boolean)
   is
   begin
      if B.Ok and then B.C.Ok then
         Total := Consumed (B.C);
         Wire.Poke_U32 (Buf, 25, U32 (Total), B.Ok);
         Ok := B.Ok;
      else
         Total := 0;
         Ok    := False;
      end if;
   end Finish_Message;

   ----------------------------------------------------------------------------
   --  Payload-chain builder
   ----------------------------------------------------------------------------

   procedure Chain_Init (Ch : out Chain) is
   begin
      Ch := (C => (Pos => 1, Ok => True), Link => 0,
             First_Type => PL_None, Ok => True);
   end Chain_Init;

   procedure Chain_Add
     (Buf : in out Byte_Buffer; Ch : in out Chain;
      PType : Octet; Payload_Body : Byte_Buffer)
   is
      P    : Cursor_Pos;
      PLen : Natural;
   begin
      if not Ch.Ok then
         return;
      end if;
      if Payload_Body'Length > Max_Message - Gen_Payload_Hdr then
         Ch.Ok := False;
         return;
      end if;

      if Ch.Link = 0 then
         Ch.First_Type := PType;          --  recorded for the SK Next-Payload
      else
         Wire.Poke_U8 (Buf, Ch.Link, PType, Ch.Ok);
      end if;

      P    := Ch.C.Pos;
      PLen := Gen_Payload_Hdr + Payload_Body'Length;
      Put_U8  (Buf, Ch.C, PL_None);       --  this payload's NP placeholder
      Put_U8  (Buf, Ch.C, 0);
      Put_U16 (Buf, Ch.C, U16 (PLen));
      Put_Bytes (Buf, Ch.C, Payload_Body);

      Ch.Link := P;
      Ch.Ok   := Ch.Ok and then Ch.C.Ok;
   end Chain_Add;

   procedure Chain_Done
     (Ch : Chain; First_Type : out Octet; Total : out Message_Length;
      Ok : out Boolean)
   is
   begin
      First_Type := Ch.First_Type;
      Total      := Consumed (Ch.C);
      Ok         := Ch.Ok;
   end Chain_Done;

end IKEv2.Message;
