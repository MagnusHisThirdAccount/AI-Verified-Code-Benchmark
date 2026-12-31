package body SPARK.Certificates.Writer
  with SPARK_Mode => On
is

   --  Append raw bytes, saturating on overflow.  Functional frame: when it does
   --  not overflow, the prefix is preserved and Item is appended verbatim.
   procedure Append (B : in out Builder; Item : Byte_Array)
     with Post => B.Len >= B.Len'Old
                  and then B.Overflow =
                    (B.Overflow'Old or else Item'Length > Max_Len - B.Len'Old)
                  and then (if not B.Overflow then
                              not B.Overflow'Old
                              and then B.Len = B.Len'Old + Item'Length
                              and then (for all K in 1 .. B.Len'Old =>
                                          B.Data (K) = B.Data'Old (K))
                              and then (for all K in 1 .. Item'Length =>
                                          B.Data (B.Len'Old + K) = Item (Item'First - 1 + K)))
   is
   begin
      if B.Overflow or else Item'Length > Max_Len - B.Len then
         B.Overflow := True;
      else
         if Item'Length > 0 then
            B.Data (B.Len + 1 .. B.Len + Item'Length) := Item;
            B.Len := B.Len + Item'Length;
         end if;
      end if;
   end Append;

   function Empty return Builder is
   begin
      return (Len => 0, Overflow => False, Data => (others => 0));
   end Empty;

   function Raw (Item : Byte_Array) return Builder is
      B : Builder := Empty;
   begin
      Append (B, Item);
      return B;
   end Raw;

   function Raw_String (S : String) return Builder is
      B : Builder := Empty;
   begin
      for K in S'Range loop
         pragma Loop_Invariant (not B.Overflow);
         pragma Loop_Invariant (B.Len = K - S'First);
         Append (B, (1 => Byte (Character'Pos (S (K)))));
      end loop;
      return B;
   end Raw_String;

   function "&" (Left, Right : Builder) return Builder is
      B : Builder := Left;
   begin
      if Right.Overflow then
         B.Overflow := True;
      else
         Append (B, Right.Data (1 .. Right.Len));
      end if;
      return B;
   end "&";

   --  Append the DER definite-length octets for N (N <= Max_Len < 2**16).
   --  Small fixed-size aggregates as actuals stay on the primary stack, so this
   --  needs no secondary stack (unlike a function returning the octets).
   procedure Append_Length (B : in out Builder; N : Count)
     with Post => (if N < 16#80# then          --  short form: a single octet
                     B.Overflow =
                       (B.Overflow'Old or else 1 > Max_Len - B.Len'Old)
                     and then (if not B.Overflow then
                                 B.Len = B.Len'Old + 1
                                 and then B.Data (B.Len'Old + 1) = Byte (N)
                                 and then (for all K in 1 .. B.Len'Old =>
                                             B.Data (K) = B.Data'Old (K))))
   is
   begin
      if N < 16#80# then
         Append (B, (1 => Byte (N)));
      elsif N < 16#100# then
         Append (B, (16#81#, Byte (N)));
      else
         Append (B, (16#82#, Byte (N / 256), Byte (N mod 256)));
      end if;
   end Append_Length;

   function Wrap (Tag : Byte; Content : Builder) return Builder is
      B : Builder := Empty;
   begin
      if Content.Overflow then
         B.Overflow := True;
         return B;
      end if;
      Append (B, (1 => Tag));
      Append_Length (B, Content.Len);
      Append (B, Content.Data (1 .. Content.Len));
      return B;
   end Wrap;

   function Int_V (V : Byte_Array) return Builder is (Wrap (16#02#, Raw (V)));
   function OID_V (V : Byte_Array) return Builder is (Wrap (16#06#, Raw (V)));
   function Oct   (Content : Builder) return Builder is (Wrap (16#04#, Content));
   function Seq     (Content : Builder) return Builder is (Wrap (16#30#, Content));
   function Set_TLV (Content : Builder) return Builder is (Wrap (16#31#, Content));
   function Explicit (Tag : Byte; Content : Builder) return Builder is
     (Wrap (Tag, Content));

   function Bits (Payload : Byte_Array) return Builder is
      B : Builder := Empty;
   begin
      Append (B, (1 => 0));        --  0 unused bits
      Append (B, Payload);
      return Wrap (16#03#, B);
   end Bits;

   function Bool (V : Boolean) return Builder is
     (Wrap (16#01#, Raw ((1 => (if V then 16#FF# else 16#00#)))));

   function UTCTime (S : String) return Builder is
      V : Byte_Array (1 .. S'Length) := (others => 0);
   begin
      for K in 0 .. S'Length - 1 loop
         V (1 + K) := Byte (Character'Pos (S (S'First + K)));
      end loop;
      return Wrap (16#17#, Raw (V));
   end UTCTime;

   procedure To_Bytes (B : Builder; Buf : out Byte_Array; Len : out Count) is
   begin
      Buf := (others => 0);
      Len := B.Len;
      if B.Len > 0 then
         Buf (1 .. B.Len) := B.Data (1 .. B.Len);
      end if;
   end To_Bytes;

end SPARK.Certificates.Writer;
