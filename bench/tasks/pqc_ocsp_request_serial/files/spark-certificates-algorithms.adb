with SPARK.Certificates.OID;
with SPARK.Certificates.DER;
with SPARK.Crypto.ML_DSA;
with SPARK.Crypto.ML_DSA.MLDSA_44;
with SPARK.Crypto.ML_DSA.MLDSA_65;
with SPARK.Crypto.ML_DSA.MLDSA_87;
with SPARK.Crypto.RSA;
with SPARK.Crypto.ECDSA_P256;
with Interfaces; use type Interfaces.Unsigned_8;

package body SPARK.Certificates.Algorithms
  with SPARK_Mode => On
is
   package MD  renames SPARK.Crypto.ML_DSA;
   package M44 renames SPARK.Crypto.ML_DSA.MLDSA_44;
   package M65 renames SPARK.Crypto.ML_DSA.MLDSA_65;
   package M87 renames SPARK.Crypto.ML_DSA.MLDSA_87;
   package D   renames SPARK.Certificates.DER;

   procedure Identify (OID_Value : Byte_Array; Found : out Boolean; A : out Algorithm) is
   begin
      Found := True;
      if OID.Equals (OID_Value, OID.Composite_MLDSA65_Ed25519) then
         A := Composite_65;
      elsif OID.Equals (OID_Value, OID.Pure_MLDSA_44) then
         A := ML_DSA_44;
      elsif OID.Equals (OID_Value, OID.Pure_MLDSA_65) then
         A := ML_DSA_65;
      elsif OID.Equals (OID_Value, OID.Pure_MLDSA_87) then
         A := ML_DSA_87;
      --  Classical families: the signature OID (in a child's signatureAlgorithm)
      --  and the key OID (in the issuer's SPKI) both map to one Algorithm so the
      --  chain's "child sig alg = issuer key alg" check passes.
      elsif OID.Equals (OID_Value, OID.RSA_SHA256)
        or else OID.Equals (OID_Value, OID.RSA_Encryption)
      then
         A := RSA_PKCS1_SHA256;
      elsif OID.Equals (OID_Value, OID.ECDSA_SHA256)
        or else OID.Equals (OID_Value, OID.EC_Public_Key)
      then
         A := ECDSA_P256_SHA256;
      else
         Found := False;
         A := Composite_65;
      end if;
   end Identify;

   --  Verify an RSASSA-PKCS#1 v1.5 / SHA-256 certificate signature.  PK is the
   --  issuer SubjectPublicKeyInfo BIT STRING payload, i.e. an RSAPublicKey
   --  SEQUENCE { modulus INTEGER, publicExponent INTEGER } (possibly preceded by
   --  the BIT STRING's 0x00 "unused bits" octet).  Message is the child TBS and
   --  Sig the child signatureValue payload.
   function RSA_Verify (PK, Message, Sig : Byte_Array) return Boolean
     with Pre => Message'Length <= Max_Object
   is
   begin
      if PK'Length < 8 or else PK'Length > Max_Object then
         return False;
      end if;
      declare
         B   : constant Byte_Array (1 .. PK'Length) := PK;
         St  : D.Buf_Index := 1;
      begin
         if B (1) = 0 then                       --  skip BIT STRING pad octet
            if B'Last < 2 then
               return False;
            end if;
            St := 2;
         end if;
         declare
            Seq : constant D.Element := D.Read (B, St);
         begin
            if Seq.Status /= Parse_OK or else Seq.Tag /= D.Tag_Sequence
              or else Seq.Content_First > B'Last
            then
               return False;
            end if;
            declare
               IN_E : constant D.Element := D.Read (B, Seq.Content_First);
            begin
               if IN_E.Status /= Parse_OK or else IN_E.Tag /= D.Tag_Integer
                 or else IN_E.Length = 0 or else IN_E.Next > B'Last
               then
                  return False;
               end if;
               declare
                  IE_E : constant D.Element := D.Read (B, IN_E.Next);
               begin
                  if IE_E.Status /= Parse_OK or else IE_E.Tag /= D.Tag_Integer
                    or else IE_E.Length = 0
                  then
                     return False;
                  end if;
                  declare
                     NF : Natural := IN_E.Content_First;
                     NL : constant Natural := IN_E.Content_First + IN_E.Length - 1;
                     EF : Natural := IE_E.Content_First;
                     EL : constant Natural := IE_E.Content_First + IE_E.Length - 1;
                     N_Len : Natural;
                  begin
                     while NF < NL and then B (NF) = 0 loop   --  strip 0x00 pad
                        pragma Loop_Invariant (NF in IN_E.Content_First .. NL);
                        pragma Loop_Variant (Decreases => NL - NF);
                        NF := NF + 1;
                     end loop;
                     while EF < EL and then B (EF) = 0 loop
                        pragma Loop_Invariant (EF in IE_E.Content_First .. EL);
                        pragma Loop_Variant (Decreases => EL - EF);
                        EF := EF + 1;
                     end loop;
                     N_Len := NL - NF + 1;
                     if N_Len not in 1 .. SPARK.Crypto.RSA.Max_Modulus_Bytes
                       or else EL - EF + 1 not in 1 .. SPARK.Crypto.RSA.Max_Exponent_Bytes
                       or else Sig'Length < N_Len
                     then
                        return False;
                     end if;
                     return SPARK.Crypto.RSA.Verify_PKCS1_SHA256
                       (N       => B (NF .. NL),
                        E       => B (EF .. EL),
                        Sig     => Sig (Sig'Last - N_Len + 1 .. Sig'Last),
                        Message => Message);
                  end;
               end;
            end;
         end;
      end;
   end RSA_Verify;

   --  Verify an ECDSA-with-SHA-256 (P-256) certificate signature.  PK is the
   --  SPKI BIT STRING payload (uncompressed point 0x04 || X || Y, possibly with
   --  a leading pad octet); Sig is the child signatureValue payload (a DER
   --  ECDSA-Sig-Value, possibly with a leading pad octet).
   function ECDSA_Verify (PK, Message, Sig : Byte_Array) return Boolean
     with Pre => Message'Length <= Max_Object
   is
      Pt : Byte_Array (1 .. 65);
   begin
      if PK'Length < 65 or else Sig'Length not in 1 .. 151 then
         return False;
      end if;
      Pt := PK (PK'Last - 64 .. PK'Last);          --  trailing 65 octets
      if Pt (1) /= 16#04# then
         return False;
      end if;
      declare
         SS : constant Byte_Array (1 .. Sig'Length) := Sig;
         SF : Natural := 1;
      begin
         if SS (1) = 0 and then SS'Last >= 2 and then SS (2) = D.Tag_Sequence then
            SF := 2;                               --  skip BIT STRING pad octet
         end if;
         if SS'Last - SF + 1 not in 1 .. 150 then
            return False;
         end if;
         return SPARK.Crypto.ECDSA_P256.Verify_DER_SHA256
           (Pub => Pt, Sig => SS (SF .. SS'Last), Message => Message);
      end;
   end ECDSA_Verify;

   function Verify
     (A       : Algorithm;
      PK      : Byte_Array;
      Message : Byte_Array;
      Sig     : Byte_Array;
      Ctx     : Byte_Array) return Boolean
   is
   begin
      if A = Composite_65 then
         return Composite_Sig.Verify (PK, Message, Sig, Ctx);
      end if;

      --  Classical, variable-length families: handled directly (the fixed
      --  Pub_Key_Length/Sig_Length guard below is for the ML-DSA families only).
      if A = RSA_PKCS1_SHA256 then
         return RSA_Verify (PK, Message, Sig);
      end if;
      if A = ECDSA_P256_SHA256 then
         return ECDSA_Verify (PK, Message, Sig);
      end if;

      if PK'Length /= Pub_Key_Length (A) or else Sig'Length /= Sig_Length (A) then
         return False;
      end if;

      declare
         Msg    : Byte_Array (1 .. Max_Object) := (others => 0);
         Cn     : Byte_Array (1 .. 255)        := (others => 0);
         ML     : constant Natural := Message'Length;
         CL     : constant Natural := Ctx'Length;
         Result : Boolean := False;
      begin
         if ML > 0 then
            Msg (1 .. ML) := Message;
         end if;
         if CL > 0 then
            Cn (1 .. CL) := Ctx;
         end if;
         case A is
            when ML_DSA_44 =>
               declare
                  PKn : constant Byte_Array (1 .. 1312) := PK;
                  Sgn : constant Byte_Array (1 .. 2420) := Sig;
               begin
                  Result := M44.Verify
                    (MD.Byte_Array (PKn), MD.Byte_Array (Msg (1 .. ML)),
                     MD.Byte_Array (Sgn), MD.Byte_Array (Cn (1 .. CL)));
               end;
            when ML_DSA_65 =>
               declare
                  PKn : constant Byte_Array (1 .. 1952) := PK;
                  Sgn : constant Byte_Array (1 .. 3309) := Sig;
               begin
                  Result := M65.Verify
                    (MD.Byte_Array (PKn), MD.Byte_Array (Msg (1 .. ML)),
                     MD.Byte_Array (Sgn), MD.Byte_Array (Cn (1 .. CL)));
               end;
            when ML_DSA_87 =>
               declare
                  PKn : constant Byte_Array (1 .. 2592) := PK;
                  Sgn : constant Byte_Array (1 .. 4627) := Sig;
               begin
                  Result := M87.Verify
                    (MD.Byte_Array (PKn), MD.Byte_Array (Msg (1 .. ML)),
                     MD.Byte_Array (Sgn), MD.Byte_Array (Cn (1 .. CL)));
               end;
            when Composite_65 | RSA_PKCS1_SHA256 | ECDSA_P256_SHA256 =>
               Result := False;  --  handled above; unreachable
         end case;
         return Result;
      end;
   end Verify;

end SPARK.Certificates.Algorithms;
