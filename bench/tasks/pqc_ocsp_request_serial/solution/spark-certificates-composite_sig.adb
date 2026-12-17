with SPARK.Crypto.ML_DSA;
with SPARK.Crypto.ML_DSA.MLDSA_65;
with SPARK.Crypto.Ed25519;
with SPARK.Crypto.SHA2;

package body SPARK.Certificates.Composite_Sig
  with SPARK_Mode => On
is
   package MD  renames SPARK.Crypto.ML_DSA;
   package M65 renames SPARK.Crypto.ML_DSA.MLDSA_65;
   package ED  renames SPARK.Crypto.Ed25519;
   package SH  renames SPARK.Crypto.SHA2;

   Prefix_Len : constant := 32;
   Label_Len  : constant := 30;
   PH_Len     : constant := 64;
   Max_MPrime : constant := Prefix_Len + Label_Len + 1 + 255 + PH_Len;  --  382

   --  "CompositeAlgorithmSignatures2025"
   Prefix : constant Byte_Array (1 .. Prefix_Len) :=
     (16#43#, 16#6F#, 16#6D#, 16#70#, 16#6F#, 16#73#, 16#69#, 16#74#,
      16#65#, 16#41#, 16#6C#, 16#67#, 16#6F#, 16#72#, 16#69#, 16#74#,
      16#68#, 16#6D#, 16#53#, 16#69#, 16#67#, 16#6E#, 16#61#, 16#74#,
      16#75#, 16#72#, 16#65#, 16#73#, 16#32#, 16#30#, 16#32#, 16#35#);

   --  "COMPSIG-MLDSA65-Ed25519-SHA512"
   Label : constant Byte_Array (1 .. Label_Len) :=
     (16#43#, 16#4F#, 16#4D#, 16#50#, 16#53#, 16#49#, 16#47#, 16#2D#,
      16#4D#, 16#4C#, 16#44#, 16#53#, 16#41#, 16#36#, 16#35#, 16#2D#,
      16#45#, 16#64#, 16#32#, 16#35#, 16#35#, 16#31#, 16#39#, 16#2D#,
      16#53#, 16#48#, 16#41#, 16#35#, 16#31#, 16#32#);

   --  M' = Prefix || Label || len(ctx) || ctx || SHA512(Message), into a fixed
   --  Max_MPrime buffer; the significant length is returned in ML.
   procedure Build_M_Prime
     (Message : Byte_Array; Ctx : Byte_Array;
      M_Prime : out Byte_Array; ML : out Positive)
     with Global => null,
          Pre  => Message'Length <= Max_Message and then Ctx'Length <= 255
                  and then M_Prime'First = 1 and then M_Prime'Length = Max_MPrime,
          Post => ML = Prefix_Len + Label_Len + 1 + Ctx'Length + PH_Len
                  and then ML <= Max_MPrime
   is
      PH      : Byte_Array (1 .. PH_Len);
      Ctx_End : constant Natural := Prefix_Len + Label_Len + 1 + Ctx'Length;
   begin
      ML      := Prefix_Len + Label_Len + 1 + Ctx'Length + PH_Len;
      M_Prime := (others => 0);
      SH.SHA512 (Message, PH);
      M_Prime (1 .. Prefix_Len) := Prefix;
      M_Prime (Prefix_Len + 1 .. Prefix_Len + Label_Len) := Label;
      M_Prime (Prefix_Len + Label_Len + 1) := Byte (Ctx'Length);
      if Ctx'Length > 0 then
         M_Prime (Prefix_Len + Label_Len + 2 .. Ctx_End) := Ctx;
      end if;
      M_Prime (Ctx_End + 1 .. ML) := PH;
   end Build_M_Prime;

   function Verify
     (PK      : Byte_Array;
      Message : Byte_Array;
      Sig     : Byte_Array;
      Ctx     : Byte_Array) return Boolean
   is
      ML      : Positive;
      M_Prime : Byte_Array (1 .. Max_MPrime);
      MLDSA_OK, ED_OK : Boolean;
   begin
      if PK'Length /= Composite_PK_Len or else Sig'Length /= Composite_Sig_Len then
         return False;
      end if;

      Build_M_Prime (Message, Ctx, M_Prime, ML);

      declare
         PKn   : constant Byte_Array (1 .. Composite_PK_Len)  := PK;
         Sgn   : constant Byte_Array (1 .. Composite_Sig_Len) := Sig;
         MP    : constant MD.Byte_Array := MD.Byte_Array (M_Prime (1 .. ML));
         M_PK  : constant MD.Byte_Array := MD.Byte_Array (PKn (1 .. MLDSA_PK_Len));
         M_Sig : constant MD.Byte_Array := MD.Byte_Array (Sgn (1 .. MLDSA_Sig_Len));
         L_Ctx : constant MD.Byte_Array := MD.Byte_Array (Label);
      begin
         MLDSA_OK := M65.Verify (M_PK, MP, M_Sig, L_Ctx);
         ED_OK := ED.Verify
           (Public_Key => PKn (MLDSA_PK_Len + 1 .. Composite_PK_Len),
            Message    => M_Prime (1 .. ML),
            Signature  => Sgn (MLDSA_Sig_Len + 1 .. Composite_Sig_Len));
      end;

      return MLDSA_OK and then ED_OK;
   end Verify;

   procedure Sign
     (MLDSA_SK : Byte_Array;
      Ed_Seed  : Byte_Array;
      Message  : Byte_Array;
      Ctx      : Byte_Array;
      Rnd      : Byte_Array;
      Sig      : out Byte_Array;
      Ok       : out Boolean)
   is
      ML      : Positive;
      M_Prime : Byte_Array (1 .. Max_MPrime);
      ML_Sig  : MD.Byte_Array (1 .. MLDSA_Sig_Len);
      Ed_Sig  : Byte_Array (1 .. Ed_Sig_Len);
   begin
      Sig := (others => 0);
      Ok  := False;

      Build_M_Prime (Message, Ctx, M_Prime, ML);

      declare
         SKn  : constant Byte_Array (1 .. MLDSA_SK_Len) := MLDSA_SK;
         Rndn : constant Byte_Array (1 .. 32)           := Rnd;
         MP   : constant MD.Byte_Array := MD.Byte_Array (M_Prime (1 .. ML));
         Sgn_Ok : Boolean;
      begin
         --  ML-DSA-65 component: pure ML-DSA with ctx = Label (draft §3.3).
         M65.Sign (MD.Byte_Array (SKn), MP, MD.Byte_Array (Label),
                   MD.Byte_Array (Rndn), ML_Sig, Sgn_Ok);
         --  Ed25519 component over M'.
         ED.Sign (Ed_Seed, M_Prime (1 .. ML), Ed_Sig);

         Sig (1 .. MLDSA_Sig_Len) := Byte_Array (ML_Sig);
         Sig (MLDSA_Sig_Len + 1 .. Composite_Sig_Len) := Ed_Sig;
         Ok := Sgn_Ok;
      end;
   end Sign;

end SPARK.Certificates.Composite_Sig;
