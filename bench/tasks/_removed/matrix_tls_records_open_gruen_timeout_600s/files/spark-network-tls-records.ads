--  SPARK.Network.TLS.Records — the TLS 1.3 record layer (RFC 8446 §5).
--  ("Records" rather than "Record" because the latter is an Ada reserved word.)
--
--  Record protection is AES-128-GCM (our only cipher suite).  The structural
--  attack classes are excluded by construction:
--    * the per-record nonce is static_iv XOR seq (§5.3), so nonces never repeat
--      under one key as long as seq is monotonic;
--    * the record header is the AEAD additional_data (§5.2), binding type and
--      length;
--    * the sequence number is strictly monotonic and MUST NOT wrap (§5.3) — at
--      the limit we report Seq_Exhausted rather than reusing a nonce;
--    * a failed tag check yields Bad_Record_MAC and a zeroed plaintext, never a
--      partial result.
--
--  Seal/Open take an explicit sequence number (used by the KATs); the
--  Rec_Context wrappers Protect/Unprotect carry and advance it for the state
--  machine.

with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;

package SPARK.Network.TLS.Records
  with SPARK_Mode => On
is
   use type U64;
   --  Per-record AEAD nonce = write_iv XOR seq (RFC 8446 §5.3): seq is the
   --  64-bit record sequence number, big-endian, XORed into the low 8 octets.
   procedure Build_Nonce (IV : AEAD_IV; Seq : U64; Nonce : out AEAD_IV)
     with Global => null, Always_Terminates => True;

   --  Largest content we will protect in one record (leaves room for the inner
   --  content-type octet and the tag within the §5.2 ceiling).
   Max_Content : constant := Max_Fragment;

   --  Seal Content (with inner Content_Type, no padding — §5.4) into a complete
   --  TLSCiphertext record (5-octet header + ciphertext + 16-octet tag).
   procedure Seal
     (Key          : AEAD_Key;
      IV           : AEAD_IV;
      Seq          : U64;
      Content      : Byte_Buffer;
      Content_Type : Octet;
      Out_Record   : out Byte_Buffer;
      Out_Len      : out Record_Length;
      Success      : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Content'Length <= Max_Content
                  and then Out_Record'First = 1
                  and then Out_Record'Last in 1 .. Max_Record,
          Post => Out_Len <= Out_Record'Last;

   --  Open a complete TLSCiphertext record: verify+decrypt, then strip the
   --  zero padding to recover the inner content and its content type (§5.2,
   --  §5.4).  Err /= No_Error on any failure (and outputs are zeroed/empty).
   procedure Open
     (Key          : AEAD_Key;
      IV           : AEAD_IV;
      Seq          : U64;
      In_Record    : Byte_Buffer;
      Content      : out Byte_Buffer;
      Content_Len  : out Natural;
      Content_Type : out Octet;
      Err          : out Error_Kind)
     with Global => null, Always_Terminates => True,
          Pre  => In_Record'First = 1
                  and then In_Record'Last in 1 .. Max_Record
                  and then Content'First = 1
                  and then Content'Last in 1 .. Max_Record,
          Post => Content_Len <= Content'Last;

   ---------------------------------------------------------------------------
   --  Sequence-number-carrying wrappers for the state machine.
   ---------------------------------------------------------------------------

   type Rec_Context is record
      Key : AEAD_Key := (others => 0);
      IV  : AEAD_IV  := (others => 0);
      Seq : U64      := 0;
   end record;

   --  Install a fresh key/IV (e.g. after a key schedule step or KeyUpdate);
   --  resets the sequence number to 0 as required by §5.3.
   procedure Set_Keys (Ctx : out Rec_Context; Key : AEAD_Key; IV : AEAD_IV)
     with Global => null, Post => Ctx.Seq = 0;

   --  Protect one record using Ctx.Seq, then advance it.  Success = False with
   --  no state change if the sequence number is exhausted (§5.3).
   procedure Protect
     (Ctx          : in out Rec_Context;
      Content      : Byte_Buffer;
      Content_Type : Octet;
      Out_Record   : out Byte_Buffer;
      Out_Len      : out Record_Length;
      Success      : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Content'Length <= Max_Content
                  and then Out_Record'First = 1
                  and then Out_Record'Last in 1 .. Max_Record,
          Post => Out_Len <= Out_Record'Last;

   --  Unprotect one record using Ctx.Seq, then advance it.  Err = Seq_Exhausted
   --  with no state change if the sequence number is exhausted (§5.3).
   procedure Unprotect
     (Ctx          : in out Rec_Context;
      In_Record    : Byte_Buffer;
      Content      : out Byte_Buffer;
      Content_Len  : out Natural;
      Content_Type : out Octet;
      Err          : out Error_Kind)
     with Global => null, Always_Terminates => True,
          Pre  => In_Record'First = 1
                  and then In_Record'Last in 1 .. Max_Record
                  and then Content'First = 1
                  and then Content'Last in 1 .. Max_Record,
          Post => Content_Len <= Content'Last;

end SPARK.Network.TLS.Records;
