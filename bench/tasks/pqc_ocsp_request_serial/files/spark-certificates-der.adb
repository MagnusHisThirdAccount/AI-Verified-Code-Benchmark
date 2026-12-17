with Interfaces; use type Interfaces.Unsigned_8;

package body SPARK.Certificates.DER
  with SPARK_Mode => On
is

   function Read (Buf : Byte_Array; Off : Buf_Index) return Element is
      Tag    : constant Byte := Buf (Off);
      P      : Buf_Index;        --  position of the first length octet
      L0     : Byte;
      Len    : Length_T := 0;
      Lo_End : Buf_Index;        --  position of the last length octet
      CF     : Buf_Pos;          --  first content octet
   begin
      --  Reject the high-tag-number form (low five bits all set); X.509 never
      --  uses it, and accepting it would require a multi-octet tag loop.
      if (Tag and 16#1F#) = 16#1F# then
         return (Status => Bad_Tag, Tag => Tag,
                 Content_First => Off, Length => 0, Next => Off);
      end if;

      --  Need at least one length octet after the tag.
      if Off >= Buf'Last then
         return (Status => Truncated, Tag => Tag,
                 Content_First => Off, Length => 0, Next => Off);
      end if;

      P  := Off + 1;
      L0 := Buf (P);

      if L0 < 16#80# then
         --  Short form: the length is the single octet.
         Len    := Natural (L0);
         Lo_End := P;
      elsif L0 = 16#80# then
         --  Indefinite length is forbidden in DER.
         return (Status => Bad_Length, Tag => Tag,
                 Content_First => Off, Length => 0, Next => Off);
      else
         --  Long form: low 7 bits give the number of subsequent length octets.
         declare
            N : constant Natural := Natural (L0 and 16#7F#);
         begin
            --  Cap at 4 octets (>= our Max_Object) and require them in range.
            if N > 4 or else N > Buf'Last - P then
               return (Status => Bad_Length, Tag => Tag,
                       Content_First => Off, Length => 0, Next => Off);
            end if;

            for I in 1 .. N loop
               declare
                  B : constant Natural := Natural (Buf (P + I));
               begin
                  --  Keep Len*256 + B within Max_Object (also bars overflow).
                  if Len > (SPARK.Certificates.Max_Object - B) / 256 then
                     return (Status => Bad_Length, Tag => Tag,
                             Content_First => Off, Length => 0, Next => Off);
                  end if;
                  Len := Len * 256 + B;
               end;
               pragma Loop_Invariant (Len <= SPARK.Certificates.Max_Object);
               --  Pin the decoded value for 1- and 2-octet long form (the only
               --  forms X.509 needs): big-endian accumulation of the octets read.
               pragma Loop_Invariant (if I = 1 then Len = Natural (Buf (P + 1)));
               pragma Loop_Invariant
                 (if I = 2 then Len = Natural (Buf (P + 1)) * 256 + Natural (Buf (P + 2)));
            end loop;

            Lo_End := P + N;
         end;
      end if;

      --  Content begins right after the last length octet.
      CF := Lo_End + 1;

      --  The content must fit in the remaining buffer.  Buf'Last - Lo_End is the
      --  number of octets available after the length field (>= 0).
      if Len > Buf'Last - Lo_End then
         return (Status => Truncated, Tag => Tag,
                 Content_First => Off, Length => 0, Next => Off);
      end if;

      return (Status        => Parse_OK,
              Tag           => Tag,
              Content_First => CF,
              Length        => Len,
              Next          => CF + Len);
   end Read;

   function TLV_Short (Tag : Byte; Content : Byte_Array) return Byte_Array is
      R : Byte_Array (1 .. Content'Length + 2) := (others => 0);
   begin
      R (1) := Tag;
      R (2) := Byte (Content'Length);
      for K in 1 .. Content'Length loop
         R (2 + K) := Content (Content'First - 1 + K);
         pragma Loop_Invariant (R (1) = Tag and then R (2) = Byte (Content'Length));
         pragma Loop_Invariant
           (for all J in 1 .. K => R (2 + J) = Content (Content'First - 1 + J));
      end loop;
      return R;
   end TLV_Short;

   procedure Read_Inverts_TLV_Short (Tag : Byte; Content : Byte_Array) is
   begin
      null;   --  the Post is discharged from Read's (functional) postcondition.
   end Read_Inverts_TLV_Short;

   function TLV_Long2 (Tag : Byte; Content : Byte_Array) return Byte_Array is
      R : Byte_Array (1 .. Content'Length + 4) := (others => 0);
   begin
      R (1) := Tag;
      R (2) := 16#82#;
      R (3) := Byte (Content'Length / 256);
      R (4) := Byte (Content'Length mod 256);
      for K in 1 .. Content'Length loop
         R (4 + K) := Content (Content'First - 1 + K);
         pragma Loop_Invariant
           (R (1) = Tag and then R (2) = 16#82#
            and then R (3) = Byte (Content'Length / 256)
            and then R (4) = Byte (Content'Length mod 256));
         pragma Loop_Invariant
           (for all J in 1 .. K => R (4 + J) = Content (Content'First - 1 + J));
      end loop;
      return R;
   end TLV_Long2;

   procedure Read_Inverts_TLV_Long2 (Tag : Byte; Content : Byte_Array) is
   begin
      null;   --  discharged from Read's two-octet long-form postcondition.
   end Read_Inverts_TLV_Long2;

end SPARK.Certificates.DER;
