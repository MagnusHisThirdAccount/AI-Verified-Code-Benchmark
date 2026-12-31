with Interfaces; use Interfaces;

package body SPARK.Network.TLS.Wire
  with SPARK_Mode => On
is
   ----------------------------------------------------------------------------
   --  Reading
   ----------------------------------------------------------------------------

   procedure Get_U8 (Buf : Byte_Buffer; C : in out Cursor; V : out Octet) is

   begin
      null;
   end Get_U8;

   procedure Get_U16 (Buf : Byte_Buffer; C : in out Cursor; V : out U16) is

   begin
      null;
   end Get_U16;

   procedure Get_U24 (Buf : Byte_Buffer; C : in out Cursor; V : out U24) is

   begin
      null;
   end Get_U24;

   procedure Get_U32 (Buf : Byte_Buffer; C : in out Cursor; V : out U32) is

   begin
      null;
   end Get_U32;

   procedure Get_Bytes (Buf : Byte_Buffer; C : in out Cursor;
                        Out_Bytes : out Byte_Buffer)
   is

   begin
      null;
   end Get_Bytes;

   procedure Get_Span (Buf : Byte_Buffer; C : in out Cursor; Len : Natural;
                       First : out Cursor_Pos)
   is

   begin
      null;
   end Get_Span;

   procedure Skip (Buf : Byte_Buffer; C : in out Cursor; Len : Natural) is

   begin
      null;
   end Skip;

   ----------------------------------------------------------------------------
   --  Writing
   ----------------------------------------------------------------------------

   procedure Put_U8 (Buf : in out Byte_Buffer; C : in out Cursor; V : Octet) is

   begin
      null;
   end Put_U8;

   procedure Put_U16 (Buf : in out Byte_Buffer; C : in out Cursor; V : U16) is

   begin
      null;
   end Put_U16;

   procedure Put_U24 (Buf : in out Byte_Buffer; C : in out Cursor; V : U24) is

   begin
      null;
   end Put_U24;

   procedure Put_U32 (Buf : in out Byte_Buffer; C : in out Cursor; V : U32) is

   begin
      null;
   end Put_U32;

   procedure Put_Bytes (Buf : in out Byte_Buffer; C : in out Cursor;
                        In_Bytes : Byte_Buffer)
   is

   begin
      null;
   end Put_Bytes;

   procedure Poke_U8 (Buf : in out Byte_Buffer; Pos : Positive; V : Octet;
                      Ok : in out Boolean) is

   begin
      null;
   end Poke_U8;

   procedure Poke_U16 (Buf : in out Byte_Buffer; Pos : Positive; V : U16;
                       Ok : in out Boolean) is

   begin
      null;
   end Poke_U16;

   procedure Poke_U24 (Buf : in out Byte_Buffer; Pos : Positive; V : U24;
                       Ok : in out Boolean) is

   begin
      null;
   end Poke_U24;

end SPARK.Network.TLS.Wire;