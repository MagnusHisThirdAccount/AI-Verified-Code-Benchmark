with Interfaces; use Interfaces;
with SPARK.Crypto.AES_GCM;

package body SPARK.Network.TLS.Records
  with SPARK_Mode => On
is
   use type Octet;

   procedure Build_Nonce (IV : AEAD_IV; Seq : U64; Nonce : out AEAD_IV) is
   begin
      Nonce := IV;
      --  XOR the 64-bit seq (big-endian) into the low 8 octets (§5.3).
      for I in 0 .. 7 loop
         Nonce (Nonce'First + 4 + I) :=
           Nonce (Nonce'First + 4 + I)
             xor Octet (Shift_Right (Seq, 8 * (7 - I)) and 16#FF#);
      end loop;
   end Build_Nonce;

   procedure Seal
     (Key          : AEAD_Key;
      IV           : AEAD_IV;
      Seq          : U64;
      Content      : Byte_Buffer;
      Content_Type : Octet;
      Out_Record   : out Byte_Buffer;
      Out_Len      : out Record_Length;
      Success      : out Boolean)
   is
      PT_Len : constant Positive := Content'Length + 1;        --  inner plaintext
      CR_Len : constant Positive := PT_Len + Tag_Len;          --  encrypted_record
      Total  : constant Positive := Record_Header + CR_Len;    --  full record
      Nonce  : AEAD_IV;
      PT     : Byte_Buffer (1 .. PT_Len) := (others => 0);
      CT     : Byte_Buffer (1 .. PT_Len);
      Tag    : Byte_Buffer (1 .. Tag_Len);
      AAD    : Byte_Buffer (1 .. Record_Header) := (others => 0);
   begin
      Out_Record := (others => 0);
      Out_Len := 0;
      Success := False;

      if Total > Out_Record'Length then
         return;  --  Buffer_Overflow (reported via Success = False)
      end if;

      --  Inner TLSPlaintext = content || content_type  (no padding, §5.4).
      if Content'Length > 0 then
         PT (1 .. Content'Length) := Content;
      end if;
      PT (PT_Len) := Content_Type;

      --  additional_data = record header (§5.2): type || 0x0303 || length.
      AAD (1) := CT_Application_Data;
      AAD (2) := Octet (Shift_Right (TLS12_Version, 8));
      AAD (3) := Octet (TLS12_Version and 16#FF#);
      AAD (4) := Octet (Shift_Right (U16 (CR_Len), 8));
      AAD (5) := Octet (U16 (CR_Len) and 16#FF#);

      Build_Nonce (IV, Seq, Nonce);
      SPARK.Crypto.AES_GCM.Encrypt (Key, Nonce, AAD, PT, CT, Tag);

      Out_Record (1 .. Record_Header) := AAD;
      Out_Record (Record_Header + 1 .. Record_Header + PT_Len) := CT;
      Out_Record (Record_Header + PT_Len + 1 .. Total) := Tag;
      Out_Len := Total;
      Success := True;
   end Seal;

   procedure Open
     (Key          : AEAD_Key;
      IV           : AEAD_IV;
      Seq          : U64;
      In_Record    : Byte_Buffer;
      Content      : out Byte_Buffer;
      Content_Len  : out Natural;
      Content_Type : out Octet;
      Err          : out Error_Kind)
   is
      CR_Len   : Natural;
      Declared : Natural;
   begin
      Content := (others => 0);
      Content_Len := 0;
      Content_Type := CT_Invalid;
      Err := No_Error;

      --  Need at least the 5-octet header plus a tag and one inner octet.
      if In_Record'Length < Record_Header then
         Err := Decode_Error;
         return;
      end if;

      CR_Len := In_Record'Length - Record_Header;
      Declared := Natural (In_Record (In_Record'First + 3)) * 256
                + Natural (In_Record (In_Record'First + 4));

      if In_Record (In_Record'First) /= CT_Application_Data then
         Err := Unexpected_Message;       --  outer type must be 23 (§5.2)
         return;
      end if;
      if Declared /= CR_Len then
         Err := Decode_Error;             --  framing inconsistent
         return;
      end if;
      if CR_Len < Tag_Len + 1 then
         Err := Decode_Error;             --  no room for tag + content type
         return;
      end if;

      declare
         PT_Len : constant Positive := CR_Len - Tag_Len;
         AF     : constant Positive := In_Record'First;
         Nonce  : AEAD_IV;
         Plain  : Byte_Buffer (1 .. PT_Len);
         Valid  : Boolean;
         P      : Natural;
      begin
         Build_Nonce (IV, Seq, Nonce);
         SPARK.Crypto.AES_GCM.Decrypt
           (Key        => Key,
            IV         => Nonce,
            AAD        => In_Record (AF .. AF + Record_Header - 1),
            Ciphertext => In_Record (AF + Record_Header
                                     .. AF + Record_Header + PT_Len - 1),
            Tag        => In_Record (AF + Record_Header + PT_Len
                                     .. AF + Record_Header + PT_Len + Tag_Len - 1),
            Plaintext  => Plain,
            Valid      => Valid);

         if not Valid then
            Err := Bad_Record_MAC;
            return;
         end if;

         --  Strip trailing zero padding; the last non-zero octet is the inner
         --  content type (§5.4).
         P := PT_Len;
         while P >= 1 and then Plain (P) = 0 loop
            pragma Loop_Invariant (P in 0 .. PT_Len);
            pragma Loop_Variant (Decreases => P);
            P := P - 1;
         end loop;

         if P = 0 then
            Err := Decode_Error;          --  all-zero: no content type
            return;
         end if;

         Content_Type := Plain (P);
         if P - 1 > Content'Length then
            Err := Buffer_Overflow;
            return;
         end if;
         if P - 1 > 0 then
            Content (Content'First .. Content'First + (P - 1) - 1) :=
              Plain (1 .. P - 1);
         end if;
         Content_Len := P - 1;
      end;
   end Open;

   ---------------------------------------------------------------------------

   procedure Set_Keys (Ctx : out Rec_Context; Key : AEAD_Key; IV : AEAD_IV) is
   begin
      Ctx := (Key => Key, IV => IV, Seq => 0);
   end Set_Keys;

   procedure Protect
     (Ctx          : in out Rec_Context;
      Content      : Byte_Buffer;
      Content_Type : Octet;
      Out_Record   : out Byte_Buffer;
      Out_Len      : out Record_Length;
      Success      : out Boolean)
   is
   begin
      if Ctx.Seq = U64'Last then
         Out_Record := (others => 0);
         Out_Len := 0;
         Success := False;            --  Seq_Exhausted: never wrap (§5.3)
         return;
      end if;
      Seal (Ctx.Key, Ctx.IV, Ctx.Seq, Content, Content_Type,
            Out_Record, Out_Len, Success);
      if Success then
         Ctx.Seq := Ctx.Seq + 1;
      end if;
   end Protect;

   procedure Unprotect
     (Ctx          : in out Rec_Context;
      In_Record    : Byte_Buffer;
      Content      : out Byte_Buffer;
      Content_Len  : out Natural;
      Content_Type : out Octet;
      Err          : out Error_Kind)
   is
   begin
      if Ctx.Seq = U64'Last then
         Content := (others => 0);
         Content_Len := 0;
         Content_Type := CT_Invalid;
         Err := Seq_Exhausted;          --  never wrap (§5.3)
         return;
      end if;
      Open (Ctx.Key, Ctx.IV, Ctx.Seq, In_Record,
            Content, Content_Len, Content_Type, Err);
      if Err = No_Error then
         Ctx.Seq := Ctx.Seq + 1;
      end if;
   end Unprotect;

end SPARK.Network.TLS.Records;
