--  Minimal, bounded, total DER reader (ITU-T X.690 definite-length TLV).
--
--  Each call parses exactly ONE tag-length-value header at a caller-supplied
--  offset.  Nesting is handled by the X.509 layer calling Read again at the
--  content offset, so this unit is non-recursive and needs no internal stack.
--  Read is TOTAL: it never raises and returns Status /= Parse_OK on any
--  malformed, truncated, or oversized input.  On success its postcondition
--  guarantees Content lies fully inside Buf, so callers index with no further
--  run-time checks.

with Interfaces; use type Interfaces.Unsigned_8;

package SPARK.Certificates.DER
  with SPARK_Mode => On
is
   subtype Buf_Index is Positive range 1 .. SPARK.Certificates.Max_Object;
   --  Positions may point one past the last byte (an element ending exactly at
   --  the buffer end, or empty content at the end).
   subtype Buf_Pos   is Positive range 1 .. SPARK.Certificates.Max_Object + 1;
   subtype Length_T  is Natural  range 0 .. SPARK.Certificates.Max_Object;

   --  Universal-class tags used by X.509 (single-byte; high-tag-number form,
   --  low 5 bits = 2#11111#, is rejected as Bad_Tag — never occurs in certs).
   Tag_Boolean          : constant Byte := 16#01#;
   Tag_Integer          : constant Byte := 16#02#;
   Tag_Bit_String       : constant Byte := 16#03#;
   Tag_Octet_String     : constant Byte := 16#04#;
   Tag_Null             : constant Byte := 16#05#;
   Tag_OID              : constant Byte := 16#06#;
   Tag_UTF8_String      : constant Byte := 16#0C#;
   Tag_Printable_String : constant Byte := 16#13#;
   Tag_IA5_String       : constant Byte := 16#16#;
   Tag_UTCTime          : constant Byte := 16#17#;
   Tag_Generalized_Time : constant Byte := 16#18#;
   Tag_Sequence         : constant Byte := 16#30#;  --  constructed
   Tag_Set              : constant Byte := 16#31#;  --  constructed
   --  Context-specific constructed [0], [1], [3] (explicit tagging in certs).
   Tag_Ctx0             : constant Byte := 16#A0#;
   Tag_Ctx1             : constant Byte := 16#A1#;
   Tag_Ctx3             : constant Byte := 16#A3#;

   type Element is record
      Status        : Parse_Status := Unexpected;
      Tag           : Byte         := 0;
      --  Content occupies Buf (Content_First .. Content_First + Length - 1).
      Content_First : Buf_Pos      := 1;
      Length        : Length_T     := 0;
      --  First byte after this element = Content_First + Length.
      Next          : Buf_Pos      := 1;
   end record;

   function Is_OK (E : Element) return Boolean is (E.Status = Parse_OK);

   --  GHOST: E is a well-formed element whose content lies fully inside Buf and
   --  whose Next is self-consistent.  Shared by every X.509 sub-parser (it was
   --  copy-pasted identically into each); used in their cursor-helper contracts.
   function In_Bounds (Buf : Byte_Array; E : Element) return Boolean is
     (Is_OK (E)
      and then E.Length <= Buf'Last
      and then E.Content_First + E.Length - 1 <= Buf'Last
      and then E.Next = E.Content_First + E.Length)
     with Ghost;

   --  Parse the TLV header at Buf (Off).  Total; never raises.
   --
   --  The postcondition is FUNCTIONAL, not merely AoRTE-supporting:
   --    * the decoded tag is always exactly Buf (Off);
   --    * on success the content span lies inside Buf and is self-consistent;
   --    * a short-form definite-length TLV (non high-tag, length octet < 128)
   --      whose content fits is decoded to the EXACT length and content offset
   --      -- i.e. Read decodes such a TLV correctly, it does not merely "not
   --      crash".  (Long-form lengths remain AoRTE-proven; see TLV_Short below
   --      for the proven encoder/decoder round-trip.)
   function Read (Buf : Byte_Array; Off : Buf_Index) return Element
     with Global => null,
          Pre  => Valid_Buffer (Buf)
                  and then Off <= Buf'Last,
          Post =>
            Read'Result.Tag = Buf (Off)
            and then Read'Result.Next >= Off
            and then
            (if Read'Result.Status = Parse_OK then
               Read'Result.Length <= Buf'Last
               and then Read'Result.Content_First >= Off + 2   --  tag + >= 1 length octet
               and then Read'Result.Content_First <= Buf'Last - Read'Result.Length + 1
               and then Read'Result.Next = Read'Result.Content_First + Read'Result.Length
               and then Read'Result.Next <= Buf'Last + 1)
            and then
            (if (Buf (Off) and 16#1F#) /= 16#1F#
                and then Off < Buf'Last
                and then Buf (Off + 1) < 16#80#
                and then Natural (Buf (Off + 1)) <= Buf'Last - Off - 1
             then Read'Result.Status = Parse_OK
                  and then Read'Result.Length = Natural (Buf (Off + 1))
                  and then Read'Result.Content_First = Off + 2)
            and then
            --  One-octet long form (lengths 128 .. 255): 0x81 then one length
            --  octet; content begins three octets in.
            (if (Buf (Off) and 16#1F#) /= 16#1F#
                and then Off + 2 <= Buf'Last
                and then Buf (Off + 1) = 16#81#
                and then Natural (Buf (Off + 2)) <= Buf'Last - Off - 2
             then Read'Result.Status = Parse_OK
                  and then Read'Result.Length = Natural (Buf (Off + 2))
                  and then Read'Result.Content_First = Off + 3)
            and then
            --  Two-octet long form (used by real certs whose TBS / signature
            --  exceed 255 bytes): the length is the big-endian value of the two
            --  octets, content begins four octets in.
            (if (Buf (Off) and 16#1F#) /= 16#1F#
                and then Off + 3 <= Buf'Last
                and then Buf (Off + 1) = 16#82#
                and then Natural (Buf (Off + 2)) * 256 + Natural (Buf (Off + 3))
                         <= Buf'Last - Off - 3
             then Read'Result.Status = Parse_OK
                  and then Read'Result.Length =
                    Natural (Buf (Off + 2)) * 256 + Natural (Buf (Off + 3))
                  and then Read'Result.Content_First = Off + 4);

   --  ----- Functional correctness: a proven encoder/decoder round-trip -----

   --  Short-form definite-length TLV encoder (content < 126 bytes): the canonical
   --  X.690 encoding  Tag || len || Content.  Ghost; used only to state the
   --  round-trip theorem below.
   function TLV_Short (Tag : Byte; Content : Byte_Array) return Byte_Array
     with Ghost, Global => null,
          Pre  => Content'First = 1 and then Content'Length <= 125,
          Post => TLV_Short'Result'First = 1
                  and then TLV_Short'Result'Length = Content'Length + 2
                  and then TLV_Short'Result (1) = Tag
                  and then TLV_Short'Result (2) = Byte (Content'Length)
                  and then (for all K in 1 .. Content'Length =>
                              TLV_Short'Result (2 + K) = Content (K));

   --  THEOREM: Read inverts TLV_Short -- it recovers the tag, the exact length,
   --  the content offset, and therefore the content bytes verbatim.
   procedure Read_Inverts_TLV_Short (Tag : Byte; Content : Byte_Array)
     with Ghost, Global => null,
          Pre  => Content'First = 1 and then Content'Length in 1 .. 125
                  and then (Tag and 16#1F#) /= 16#1F#,
          Post =>
            (declare
                B : constant Byte_Array := TLV_Short (Tag, Content);
                R : constant Element    := Read (B, 1);
             begin
                R.Status = Parse_OK
                and then R.Tag = Tag
                and then R.Length = Content'Length
                and then R.Content_First = 3
                and then R.Next = 3 + Content'Length
                and then (for all K in 1 .. Content'Length => B (2 + K) = Content (K)));

   --  Two-octet long-form encoder (content 256 .. 65531 bytes) and the matching
   --  round-trip theorem -- the same inverse property for the long form.
   function TLV_Long2 (Tag : Byte; Content : Byte_Array) return Byte_Array
     with Ghost, Global => null,
          Pre  => Content'First = 1
                  and then Content'Length in 256 .. SPARK.Certificates.Max_Object - 4,
          Post => TLV_Long2'Result'First = 1
                  and then TLV_Long2'Result'Length = Content'Length + 4
                  and then TLV_Long2'Result (1) = Tag
                  and then TLV_Long2'Result (2) = 16#82#
                  and then TLV_Long2'Result (3) = Byte (Content'Length / 256)
                  and then TLV_Long2'Result (4) = Byte (Content'Length mod 256)
                  and then (for all K in 1 .. Content'Length =>
                              TLV_Long2'Result (4 + K) = Content (K));

   procedure Read_Inverts_TLV_Long2 (Tag : Byte; Content : Byte_Array)
     with Ghost, Global => null,
          Pre  => Content'First = 1
                  and then Content'Length in 256 .. SPARK.Certificates.Max_Object - 4
                  and then (Tag and 16#1F#) /= 16#1F#,
          Post =>
            (declare
                B : constant Byte_Array := TLV_Long2 (Tag, Content);
                R : constant Element    := Read (B, 1);
             begin
                R.Status = Parse_OK
                and then R.Tag = Tag
                and then R.Length = Content'Length
                and then R.Content_First = 5
                and then R.Next = 5 + Content'Length
                and then (for all K in 1 .. Content'Length => B (4 + K) = Content (K)));

end SPARK.Certificates.DER;
