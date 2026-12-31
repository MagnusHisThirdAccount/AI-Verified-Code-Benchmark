--  Proven DER encoder.  A Builder is a bounded byte buffer that *saturates*
--  (sets an Overflow flag rather than writing past the end), so every operation
--  is total and free of run-time errors.  TLVs are built bottom-up: encode the
--  content, then Wrap it with tag + definite length.  Callers check Ok before
--  To_Bytes.  Round-tripped through the SPARK.Certificates.DER / X509 reader in tests.

with Interfaces; use type Interfaces.Unsigned_8;

package SPARK.Certificates.Writer
  with SPARK_Mode => On
is
   use type SPARK.Certificates.Byte_Array;
   Max_Len : constant := 24_576;          --  comfortably above a composite cert
   subtype Count is Natural range 0 .. Max_Len;

   type Builder is private;

   function Ok     (B : Builder) return Boolean;
   function Length (B : Builder) return Count;

   --  Functional model: the encoded byte string a Builder holds (1-based).
   function Bytes (B : Builder) return Byte_Array
     with Ghost, Global => null,
          Post => Bytes'Result'First = 1 and then Bytes'Result'Length = Length (B);

   function Empty return Builder
     with Post => Ok (Empty'Result) and then Length (Empty'Result) = 0;

   --  Concatenate two builders (overflow is sticky).
   function "&" (Left, Right : Builder) return Builder;

   --  A builder holding literal bytes (its model is exactly Item when it fits).
   function Raw (Item : Byte_Array) return Builder
     with Post => (if Item'Length <= Max_Len then
                     Ok (Raw'Result)
                     and then Length (Raw'Result) = Item'Length
                     and then Bytes (Raw'Result) = Item);

   --  A builder holding the octets of a String (each Character'Pos).  Avoids the
   --  intermediate unconstrained Byte_Array a `Raw (Str (S))` idiom needs, so it
   --  is secondary-stack-free.
   function Raw_String (S : String) return Builder
     with Pre  => S'Length <= Max_Len,
          Post => Ok (Raw_String'Result)
                  and then Length (Raw_String'Result) = S'Length;

   --  Tag || DER-length(Content) || Content.  For short content the model is
   --  exactly the canonical short-form TLV (the basis of the round-trip proof).
   function Wrap (Tag : Byte; Content : Builder) return Builder
     with Post => (if Ok (Content) and then Length (Content) <= 125 then
                     Ok (Wrap'Result)
                     and then Length (Wrap'Result) = Length (Content) + 2
                     and then Bytes (Wrap'Result) (1) = Tag
                     and then Bytes (Wrap'Result) (2) = Byte (Length (Content))
                     and then (for all K in 1 .. Length (Content) =>
                                 Bytes (Wrap'Result) (2 + K) = Bytes (Content) (K)));

   --  GHOST: Result is exactly Tag || short-form length(Content) || Content --
   --  i.e. a well-formed short-form TLV wrapping Content under Tag.  The typed
   --  constructors below carry this as their functional byte-model, so a caller
   --  can reason about the exact encoded structure (not just AoRTE).
   function Is_Wrap (Result : Builder; Content : Builder; Tag : Byte) return Boolean is
     (Ok (Result)
      and then Length (Result) = Length (Content) + 2
      and then Bytes (Result) (1) = Tag
      and then Bytes (Result) (2) = Byte (Length (Content))
      and then (for all K in 1 .. Length (Content) =>
                  Bytes (Result) (2 + K) = Bytes (Content) (K)))
     with Ghost, Pre => Ok (Content) and then Length (Content) <= 125;

   --  As Is_Wrap, but wrapping literal value octets V (for the leaf constructors
   --  whose content is raw bytes rather than another Builder).
   function Is_Wrap_Raw (Result : Builder; Tag : Byte; V : Byte_Array) return Boolean is
     (Ok (Result)
      and then Length (Result) = V'Length + 2
      and then Bytes (Result) (1) = Tag
      and then Bytes (Result) (2) = Byte (V'Length)
      and then (for all K in 1 .. V'Length =>
                  Bytes (Result) (2 + K) = V (V'First - 1 + K)))
     with Ghost, Pre => V'Length <= 125;

   --  Typed constructors.  Each carries a functional model for short content.
   function Int_V (V : Byte_Array) return Builder        --  INTEGER value octets
     with Post => (if V'Length <= 125 then Is_Wrap_Raw (Int_V'Result, 16#02#, V));
   function OID_V (V : Byte_Array) return Builder        --  OBJECT IDENTIFIER value
     with Post => (if V'Length <= 125 then Is_Wrap_Raw (OID_V'Result, 16#06#, V));
   function Bits  (Payload : Byte_Array) return Builder; --  BIT STRING (00 || payload)
   function Oct   (Content : Builder) return Builder     --  OCTET STRING wrapping DER
     with Post => (if Ok (Content) and then Length (Content) <= 125 then
                     Is_Wrap (Oct'Result, Content, 16#04#));
   function Bool  (V : Boolean) return Builder;
   function UTCTime (S : String) return Builder with Pre => S'Length <= 32;
   function Seq     (Content : Builder) return Builder   --  SEQUENCE
     with Post => (if Ok (Content) and then Length (Content) <= 125 then
                     Is_Wrap (Seq'Result, Content, 16#30#));
   function Set_TLV (Content : Builder) return Builder   --  SET
     with Post => (if Ok (Content) and then Length (Content) <= 125 then
                     Is_Wrap (Set_TLV'Result, Content, 16#31#));
   function Explicit (Tag : Byte; Content : Builder) return Builder
     with Post => (if Ok (Content) and then Length (Content) <= 125 then
                     Is_Wrap (Explicit'Result, Content, Tag));

   --  Materialize the encoded bytes (1-based) -- exactly the model Bytes (B).
   --  Materialize the encoded bytes into Buf (1 .. Len); Len = Length (B).  An
   --  out-parameter (not an unconstrained result) keeps it secondary-stack-free.
   procedure To_Bytes (B : Builder; Buf : out Byte_Array; Len : out Count)
     with Pre  => Ok (B) and then Buf'First = 1 and then Buf'Last >= Length (B),
          Post => Len = Length (B)
                  and then (for all K in 1 .. Len => Buf (K) = Bytes (B) (K));

private

   type Builder is record
      Len      : Count   := 0;
      Overflow : Boolean := False;
      Data     : Byte_Array (1 .. Max_Len) := (others => 0);
   end record;

   function Ok     (B : Builder) return Boolean is (not B.Overflow);
   function Length (B : Builder) return Count   is (B.Len);
   function Bytes  (B : Builder) return Byte_Array is (B.Data (1 .. B.Len));

end SPARK.Certificates.Writer;
