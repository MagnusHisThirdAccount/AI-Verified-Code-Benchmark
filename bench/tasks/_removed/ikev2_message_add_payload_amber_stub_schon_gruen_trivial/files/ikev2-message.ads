--  IKEv2.Message — the IKE header (RFC 7296 §3.1), the generic payload-chain
--  walk (§3.2), and a back-patching builder for assembling a message.
--
--  Parsing never trusts the input: the header's version and length are checked,
--  and each payload's declared length is validated against the bytes actually
--  available before its body span is recorded.  Building writes a placeholder
--  Next-Payload link and length, then patches them once known (Wire.Poke_*).
--
--  A parsed message is represented as the source buffer plus a bounded array of
--  descriptors {type, body span}; the per-payload field codecs live in
--  IKEv2.Payloads and operate on a body span.

with IKEv2.Types; use IKEv2.Types;
with IKEv2.Wire;  use IKEv2.Wire;

package IKEv2.Message
  with SPARK_Mode => On
is
   Max_Payloads : constant := 32;
   subtype Payload_Index is Positive range 1 .. Max_Payloads;
   subtype Payload_Count is Natural  range 0 .. Max_Payloads;

   --  A payload's type and the span of its body (i.e. everything after the
   --  4-octet generic header) within the message buffer.
   type Payload_Desc is record
      PType      : Octet          := PL_None;
      Body_First : Cursor_Pos     := 1;
      Body_Len   : Message_Length := 0;
   end record;

   type Payload_Array is array (Payload_Index) of Payload_Desc;

   type Header is record
      SPIi         : SPI   := (others => 0);
      SPIr         : SPI   := (others => 0);
      Next_Payload : Octet := PL_None;
      Exchange     : Octet := 0;
      Flags        : Octet := 0;
      Message_ID   : U32   := 0;
      Length       : U32   := 0;
   end record;

   --  True iff the span (First .. First+Len-1) lies inside Buf.  Extractors
   --  return spans satisfying this so callers can slice them for crypto.
   function Span_In_Buf
     (First : Cursor_Pos; Len : Message_Length; Buf : Byte_Buffer)
     return Boolean
   is (First - 1 <= Buf'Last
       and then (Len = 0 or else Len <= Buf'Last - First + 1))
     with Ghost;

   --  True iff D's body span lies inside Buf (used to consume a body safely).
   --  Body_First is bounded even for an empty body so that a one-past-the-end
   --  span position is well defined for parsers that scan the body.
   function Body_In_Buf (D : Payload_Desc; Buf : Byte_Buffer) return Boolean is
     (D.Body_First - 1 <= Buf'Last
      and then (D.Body_Len = 0
                or else D.Body_Len <= Buf'Last - D.Body_First + 1))
     with Ghost;

   ----------------------------------------------------------------------------
   --  Parsing
   ----------------------------------------------------------------------------

   --  Parse the fixed 28-octet header.  Err is Bad_Version if MjVer /= 2,
   --  Bad_Length if the declared Length is < the header size or exceeds the
   --  buffer, else No_Error.
   procedure Parse_Header (Buf : Byte_Buffer; H : out Header;
                           Err : out Error_Kind)
     with Pre => Valid_Message_Buffer (Buf);

   --  Walk the payload chain beginning at byte Start with type First_Type
   --  (taken from the header's Next Payload), recording each payload until a
   --  Next-Payload field of zero.  On return with Err = No_Error every
   --  descriptor in List (1 .. Count) has a body span inside Buf.
   procedure Parse_Payloads
     (Buf : Byte_Buffer; First_Type : Octet; Start : Cursor_Pos;
      List : out Payload_Array; Count : out Payload_Count;
      Err : out Error_Kind)
     with Pre  => Valid_Message_Buffer (Buf) and then Start <= Buf'Last + 1,
          Post => (if Err = No_Error then
                     (for all I in 1 .. Count =>
                        Body_In_Buf (List (I), Buf)));

   --  Index of the first payload of type PType, or 0 if absent.
   function Find (List : Payload_Array; Count : Payload_Count; PType : Octet)
     return Payload_Count
     with Post => Find'Result <= Count;

   ----------------------------------------------------------------------------
   --  Building
   ----------------------------------------------------------------------------

   type Builder is record
      C    : Cursor;            --  output write cursor
      Link : Cursor_Pos := 1;   --  position of the Next-Payload byte to patch
      Ok   : Boolean := True;
   end record;

   --  Begin a message: write the 28-octet header with placeholder Next-Payload
   --  and Length fields (patched by Add_Payload / Finish_Message).
   procedure Start_Message
     (Buf : in out Byte_Buffer; B : out Builder;
      Initiator_SPI, Responder_SPI : SPI;
      Exchange, Flags : Octet; Message_ID : U32)
     with Pre => Valid_Message_Buffer (Buf);

   --  Append one payload: link the previous Next-Payload field to PType, write
   --  this payload's generic header and body.
   procedure Add_Payload
     (Buf : in out Byte_Buffer; B : in out Builder;
      PType : Octet; Payload_Body : Byte_Buffer)
     with Pre => Valid_Message_Buffer (Buf);

   --  Close the message: patch the header Length field and report the total
   --  octet count.  Ok is False if any write overflowed the buffer.
   procedure Finish_Message
     (Buf : in out Byte_Buffer; B : in out Builder;
      Total : out Message_Length; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (Buf);

   ----------------------------------------------------------------------------
   --  Payload-chain builder (a bare sequence of payloads with no IKE header —
   --  used for the plaintext inside an Encrypted/SK payload, RFC 7296 §3.14).
   ----------------------------------------------------------------------------

   type Chain is record
      C          : Cursor;
      Link       : Natural := 0;        --  0 = no previous payload yet
      First_Type : Octet   := PL_None;  --  type of the first payload added
      Ok         : Boolean := True;
   end record;

   procedure Chain_Init (Ch : out Chain);

   procedure Chain_Add
     (Buf : in out Byte_Buffer; Ch : in out Chain;
      PType : Octet; Payload_Body : Byte_Buffer)
     with Pre => Valid_Message_Buffer (Buf);

   --  First_Type goes in the SK payload's Next-Payload field; Total is the
   --  length of the assembled chain (before padding / pad-length).
   procedure Chain_Done
     (Ch : Chain; First_Type : out Octet; Total : out Message_Length;
      Ok : out Boolean);

end IKEv2.Message;
