--  SPARK.Network.TLS.Wire — cursor-based, bounds-checked reading and writing
--  of the big-endian (network byte order) scalar fields and byte runs that make
--  up TLS records and handshake messages (RFC 8446 §3 uses network order).
--
--  A Cursor carries a position and a sticky Ok flag.  Every operation first
--  checks that the requested bytes are in range; on failure it clears Ok and
--  becomes a no-op, so a chain of reads/writes can be issued without per-call
--  error handling and the result inspected once at the end (fail-fast,
--  early-stop discipline).  No operation ever raises.
--
--  Proof note: the Ok flag plus the Remaining function make every index into
--  the buffer provably in-bounds, which is what drives AoRTE to zero here.
--  This is a direct port of IKEv2.Wire, extended with the 24-bit fields TLS
--  uses for handshake-message and certificate lengths (RFC 8446 §4, §4.4.2).

with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;

package SPARK.Network.TLS.Wire
  with SPARK_Mode => On
is
   --  The wire codec serves both record buffers (<= Max_Record) and handshake
   --  buffers (<= Max_Handshake); Max_Handshake is the larger, so it bounds
   --  every cursor position.
   function Valid_Wire_Buffer (B : Byte_Buffer) return Boolean is
     (B'First = 1 and then B'Last in 1 .. Max_Handshake);

   --  A position may sit one past the last byte (cursor exhausted).
   subtype Cursor_Pos is Positive range 1 .. Max_Handshake + 1;

   --  24-bit value carried in TLS 3-octet length fields (§4).
   subtype U24 is U32 range 0 .. 16#FF_FFFF#;

   type Cursor is record
      Pos : Cursor_Pos := 1;
      Ok  : Boolean    := True;
   end record;

   --  Bytes still readable/writable from the cursor within Buf.
   function Remaining (Buf : Byte_Buffer; C : Cursor) return Natural is
     (if C.Pos > Buf'Last then 0 else Buf'Last - C.Pos + 1)
     with Pre => Valid_Wire_Buffer (Buf);

   --  Start of the cursor as a 0-based count of bytes already consumed: used to
   --  record spans and back-patch length fields.
   function Consumed (C : Cursor) return Natural is (C.Pos - 1);

   ----------------------------------------------------------------------------
   --  Reading
   ----------------------------------------------------------------------------

   procedure Get_U8 (Buf : Byte_Buffer; C : in out Cursor; V : out Octet)
     with Pre  => Valid_Wire_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= 1)
                  and then (if C.Ok then C.Pos = C.Pos'Old + 1)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   procedure Get_U16 (Buf : Byte_Buffer; C : in out Cursor; V : out U16)
     with Pre  => Valid_Wire_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= 2)
                  and then (if C.Ok then C.Pos = C.Pos'Old + 2)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   procedure Get_U24 (Buf : Byte_Buffer; C : in out Cursor; V : out U24)
     with Pre  => Valid_Wire_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= 3)
                  and then (if C.Ok then C.Pos = C.Pos'Old + 3)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   procedure Get_U32 (Buf : Byte_Buffer; C : in out Cursor; V : out U32)
     with Pre  => Valid_Wire_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= 4)
                  and then (if C.Ok then C.Pos = C.Pos'Old + 4)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   --  Copy the next Out_Bytes'Length octets into Out_Bytes.  On failure
   --  Out_Bytes is fully zero-filled (definite, no uninitialised output).
   procedure Get_Bytes (Buf : Byte_Buffer; C : in out Cursor;
                         Out_Bytes : out Byte_Buffer)
     with Pre  => Valid_Wire_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old
                          and then Remaining (Buf, C'Old) >= Out_Bytes'Length)
                  and then (if C.Ok then C.Pos = C.Pos'Old + Out_Bytes'Length)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   --  Validate that Len octets are available and report their span
   --  (First .. First+Len-1) inside Buf, advancing the cursor past them, with
   --  no copy.  Used for variable-length bodies kept in place.
   procedure Get_Span (Buf : Byte_Buffer; C : in out Cursor; Len : Natural;
                       First : out Cursor_Pos)
     with Pre  => Valid_Wire_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= Len)
                  and then (if C.Ok then First = C.Pos'Old
                                         and then C.Pos = C.Pos'Old + Len)
                  and then (if C.Ok and then Len > 0 then
                              First <= Buf'Last
                              and then Len <= Buf'Last - First + 1);

   --  Advance over Len octets without reading them.
   procedure Skip (Buf : Byte_Buffer; C : in out Cursor; Len : Natural)
     with Pre  => Valid_Wire_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= Len)
                  and then (if C.Ok then C.Pos = C.Pos'Old + Len)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   ----------------------------------------------------------------------------
   --  Writing (into a fixed-size scratch buffer; final length = Consumed)
   ----------------------------------------------------------------------------

   procedure Put_U8 (Buf : in out Byte_Buffer; C : in out Cursor; V : Octet)
     with Pre  => Valid_Wire_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= 1)
                  and then (if C.Ok then C.Pos = C.Pos'Old + 1)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   procedure Put_U16 (Buf : in out Byte_Buffer; C : in out Cursor; V : U16)
     with Pre  => Valid_Wire_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= 2)
                  and then (if C.Ok then C.Pos = C.Pos'Old + 2)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   procedure Put_U24 (Buf : in out Byte_Buffer; C : in out Cursor; V : U24)
     with Pre  => Valid_Wire_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= 3)
                  and then (if C.Ok then C.Pos = C.Pos'Old + 3)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   procedure Put_U32 (Buf : in out Byte_Buffer; C : in out Cursor; V : U32)
     with Pre  => Valid_Wire_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= 4)
                  and then (if C.Ok then C.Pos = C.Pos'Old + 4)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   procedure Put_Bytes (Buf : in out Byte_Buffer; C : in out Cursor;
                        In_Bytes : Byte_Buffer)
     with Pre  => Valid_Wire_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old
                          and then Remaining (Buf, C'Old) >= In_Bytes'Length)
                  and then (if C.Ok then C.Pos = C.Pos'Old + In_Bytes'Length)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   --  Overwrite already-written octets at an absolute position (back-patching
   --  length fields once their values are known).  A no-op that clears Ok if
   --  the position is out of range.
   procedure Poke_U8 (Buf : in out Byte_Buffer; Pos : Positive; V : Octet;
                      Ok : in out Boolean)
     with Pre  => Valid_Wire_Buffer (Buf),
          Post => Ok = (Ok'Old and then Pos <= Buf'Last);

   procedure Poke_U16 (Buf : in out Byte_Buffer; Pos : Positive; V : U16;
                       Ok : in out Boolean)
     with Pre  => Valid_Wire_Buffer (Buf),
          Post => Ok = (Ok'Old and then Pos <= Buf'Last - 1);

   procedure Poke_U24 (Buf : in out Byte_Buffer; Pos : Positive; V : U24;
                       Ok : in out Boolean)
     with Pre  => Valid_Wire_Buffer (Buf),
          Post => Ok = (Ok'Old and then Pos <= Buf'Last - 2);

end SPARK.Network.TLS.Wire;
