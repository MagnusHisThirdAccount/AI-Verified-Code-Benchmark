--  IKEv2.Wire — cursor-based, bounds-checked reading and writing of the
--  big-endian (network byte order) scalar fields and byte runs that make up an
--  IKEv2 message (RFC 7296 §3 uses network order throughout).
--
--  A Cursor carries a position and a sticky Ok flag.  Every operation first
--  checks that the requested bytes are in range; on failure it clears Ok and
--  becomes a no-op, so a chain of reads/writes can be issued without per-call
--  error handling and the result inspected once at the end (fail-fast,
--  early-stop discipline).  No operation ever raises.
--
--  Proof note: the Ok flag plus the Remaining function make every index into
--  the buffer provably in-bounds, which is what drives AoRTE to zero here.

with IKEv2.Types; use IKEv2.Types;

package IKEv2.Wire
  with SPARK_Mode => On
is
   --  A position may sit one past the last byte (cursor exhausted).
   subtype Cursor_Pos is Positive range 1 .. Max_Message + 1;

   type Cursor is record
      Pos : Cursor_Pos := 1;
      Ok  : Boolean    := True;
   end record;

   --  Bytes still readable/writable from the cursor within Buf.
   function Remaining (Buf : Byte_Buffer; C : Cursor) return Natural is
     (if C.Pos > Buf'Last then 0 else Buf'Last - C.Pos + 1)
     with Pre => Valid_Message_Buffer (Buf);

   --  Position of the start of the cursor as an offset into Buf (0-based count
   --  of bytes already consumed): used to record spans and message lengths.
   function Consumed (C : Cursor) return Natural is (C.Pos - 1);

   ----------------------------------------------------------------------------
   --  Reading
   ----------------------------------------------------------------------------

   procedure Get_U8 (Buf : Byte_Buffer; C : in out Cursor; V : out Octet)
     with Pre  => Valid_Message_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= 1)
                  and then (if C.Ok then C.Pos = C.Pos'Old + 1)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   procedure Get_U16 (Buf : Byte_Buffer; C : in out Cursor; V : out U16)
     with Pre  => Valid_Message_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= 2)
                  and then (if C.Ok then C.Pos = C.Pos'Old + 2)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   procedure Get_U32 (Buf : Byte_Buffer; C : in out Cursor; V : out U32)
     with Pre  => Valid_Message_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= 4)
                  and then (if C.Ok then C.Pos = C.Pos'Old + 4)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   --  Copy the next Out_Bytes'Length octets into Out_Bytes.  On failure
   --  Out_Bytes is fully zero-filled (definite, no uninitialised output).
   procedure Get_Bytes (Buf : Byte_Buffer; C : in out Cursor;
                         Out_Bytes : out Byte_Buffer)
     with Pre  => Valid_Message_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old
                          and then Remaining (Buf, C'Old) >= Out_Bytes'Length)
                  and then (if C.Ok then C.Pos = C.Pos'Old + Out_Bytes'Length)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   --  Validate that Len octets are available and report their span
   --  (First .. First+Len-1) inside Buf, advancing the cursor past them, with
   --  no copy.  Used for variable-length payload bodies kept in place.
   procedure Get_Span (Buf : Byte_Buffer; C : in out Cursor; Len : Natural;
                       First : out Cursor_Pos)
     with Pre  => Valid_Message_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= Len)
                  and then (if C.Ok then First = C.Pos'Old
                                         and then C.Pos = C.Pos'Old + Len)
                  and then (if C.Ok and then Len > 0 then
                              First <= Buf'Last
                              and then Len <= Buf'Last - First + 1);

   --  Advance over Len octets without reading them.
   procedure Skip (Buf : Byte_Buffer; C : in out Cursor; Len : Natural)
     with Pre  => Valid_Message_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= Len)
                  and then (if C.Ok then C.Pos = C.Pos'Old + Len)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   ----------------------------------------------------------------------------
   --  Writing (into a fixed-size scratch buffer; final length = Consumed)
   ----------------------------------------------------------------------------

   procedure Put_U8 (Buf : in out Byte_Buffer; C : in out Cursor; V : Octet)
     with Pre  => Valid_Message_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= 1)
                  and then (if C.Ok then C.Pos = C.Pos'Old + 1)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   procedure Put_U16 (Buf : in out Byte_Buffer; C : in out Cursor; V : U16)
     with Pre  => Valid_Message_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= 2)
                  and then (if C.Ok then C.Pos = C.Pos'Old + 2)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   procedure Put_U32 (Buf : in out Byte_Buffer; C : in out Cursor; V : U32)
     with Pre  => Valid_Message_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old and then Remaining (Buf, C'Old) >= 4)
                  and then (if C.Ok then C.Pos = C.Pos'Old + 4)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   procedure Put_Bytes (Buf : in out Byte_Buffer; C : in out Cursor;
                        In_Bytes : Byte_Buffer)
     with Pre  => Valid_Message_Buffer (Buf),
          Post => C.Ok = (C.Ok'Old
                          and then Remaining (Buf, C'Old) >= In_Bytes'Length)
                  and then (if C.Ok then C.Pos = C.Pos'Old + In_Bytes'Length)
                  and then (if not C.Ok then C.Pos = C.Pos'Old);

   --  Overwrite already-written octets at an absolute position (back-patching
   --  chained Next-Payload links and length fields once their values are
   --  known).  A no-op that clears Ok if the position is out of range.
   procedure Poke_U8 (Buf : in out Byte_Buffer; Pos : Positive; V : Octet;
                      Ok : in out Boolean)
     with Pre  => Valid_Message_Buffer (Buf),
          Post => Ok = (Ok'Old and then Pos <= Buf'Last);

   procedure Poke_U16 (Buf : in out Byte_Buffer; Pos : Positive; V : U16;
                       Ok : in out Boolean)
     with Pre  => Valid_Message_Buffer (Buf),
          Post => Ok = (Ok'Old and then Pos <= Buf'Last - 1);

   procedure Poke_U32 (Buf : in out Byte_Buffer; Pos : Positive; V : U32;
                       Ok : in out Boolean)
     with Pre  => Valid_Message_Buffer (Buf),
          Post => Ok = (Ok'Old and then Pos <= Buf'Last - 3);

end IKEv2.Wire;
