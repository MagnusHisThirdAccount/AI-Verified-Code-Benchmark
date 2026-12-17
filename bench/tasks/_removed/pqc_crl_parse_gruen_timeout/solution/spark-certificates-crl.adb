with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.Algorithms;

package body SPARK.Certificates.CRL
  with SPARK_Mode => On
is
   package D  renames SPARK.Certificates.DER;
   package AL renames SPARK.Certificates.Algorithms;
   use type AL.Algorithm;
   use type X.Time_Kind;

   Empty : constant Byte_Array (1 .. 0) := (others => 0);

   --  Element fully inside Buf (mirrors the DER reader's success postcondition).
   procedure Step
     (Buf : Byte_Array; Cur : D.Buf_Pos; Limit : D.Buf_Pos;
      E : out D.Element; Ok : out Boolean)
     with Pre  => Valid_Buffer (Buf),
          Post => (if Ok then D.In_Bounds (Buf, E)
                              and then E.Content_First > Cur
                              and then E.Next <= Limit)
   is
   begin
      if Cur >= Limit or else Cur > Buf'Last then
         E := (others => <>); Ok := False; return;
      end if;
      E := D.Read (Buf, Cur);
      Ok := D.Is_OK (E) and then E.Next <= Limit;
      if not Ok then
         E := (others => <>);
      end if;
   end Step;

   function Full_Span (Start : D.Buf_Pos; E : D.Element) return X.Span is
     (First => Start, Length => (if E.Next >= Start then E.Next - Start else 0));

   --  Materialize a span as a (possibly empty) slice of Buf.
   function Equal (A, B : Byte_Array) return Boolean is
     (A'Length = B'Length
      and then (for all I in 0 .. A'Length - 1 =>
                  A (A'First + I) = B (B'First + I)));

   function Cert_Time (Buf : Byte_Array; S : X.Span) return Time_String
     with Pre => Valid_Buffer (Buf)
                 and then S.Length = 13 and then X.In_Buf (S, Buf)
   is
      R : Time_String := (others => ' ');
   begin
      for K in 0 .. 12 loop
         R (K + 1) := Character'Val (Natural (Buf (S.First + K)));
      end loop;
      return R;
   end Cert_Time;

   ---------------------------------------------------------------------------

   procedure Parse (Buf : Byte_Array; Info : out CRL_Info) is
      CL, Tbs, E : D.Element;
      Ok         : Boolean;
      Cur, Limit, Start, P : D.Buf_Pos;
   begin
      Info := (Status => Unexpected, others => <>);

      --  CertificateList ::= SEQUENCE { tbsCertList, signatureAlgorithm, signatureValue }
      CL := D.Read (Buf, 1);
      if not D.Is_OK (CL) or else CL.Tag /= D.Tag_Sequence
        or else CL.Content_First > Buf'Last
      then
         return;
      end if;

      Tbs := D.Read (Buf, CL.Content_First);
      if not D.Is_OK (Tbs) or else Tbs.Tag /= D.Tag_Sequence then
         return;
      end if;
      Info.TBS := (First => CL.Content_First, Length => Tbs.Next - CL.Content_First);

      Cur   := Tbs.Content_First;
      Limit := Tbs.Next;

      --  version (optional INTEGER).
      Step (Buf, Cur, Limit, E, Ok);
      if not Ok then return; end if;
      if E.Tag = D.Tag_Integer then
         Cur := E.Next;
         Step (Buf, Cur, Limit, E, Ok);
         if not Ok then return; end if;
      end if;

      --  signature AlgorithmIdentifier (SEQUENCE; redundant copy, skip).
      if E.Tag /= D.Tag_Sequence then return; end if;
      Cur := E.Next;

      --  issuer Name (store full DER for linkage).
      Start := Cur;
      Step (Buf, Cur, Limit, E, Ok);
      if not Ok or else E.Tag /= D.Tag_Sequence then return; end if;
      Info.Issuer := Full_Span (Start, E);
      Cur := E.Next;

      --  thisUpdate Time.
      Step (Buf, Cur, Limit, E, Ok);
      if not Ok then return; end if;
      if E.Tag = D.Tag_UTCTime then
         Info.TU_Kind := X.UTC;
      elsif E.Tag = D.Tag_Generalized_Time then
         Info.TU_Kind := X.Generalized;
      else
         return;
      end if;
      Info.This_Update := X.Content_Span (E);
      Cur := E.Next;

      --  Optional tail: nextUpdate (Time), revokedCertificates (SEQUENCE),
      --  crlExtensions ([0]).  Classify each remaining element by tag.
      if Cur < Limit then
         P := Cur;
         Step (Buf, Cur, Limit, E, Ok);
         if Ok and then
           (E.Tag = D.Tag_UTCTime or else E.Tag = D.Tag_Generalized_Time)
         then
            if E.Tag = D.Tag_UTCTime then
               Info.NU_Kind := X.UTC;
            else
               Info.NU_Kind := X.Generalized;
            end if;
            Info.Next_Update := X.Content_Span (E);
            Cur := E.Next;
            if Cur < Limit then
               P := Cur;
               Step (Buf, Cur, Limit, E, Ok);
            else
               Ok := False;
            end if;
         end if;
         if Ok and then E.Tag = D.Tag_Sequence then
            Info.Revoked := Full_Span (P, E);
         end if;
      end if;

      --  signatureAlgorithm + signatureValue (siblings of tbsCertList).
      Cur   := Tbs.Next;
      Limit := CL.Next;

      Step (Buf, Cur, Limit, E, Ok);
      if not Ok or else E.Tag /= D.Tag_Sequence then return; end if;
      declare
         O : D.Element;
         Ok2 : Boolean;
      begin
         if E.Length = 0 then return; end if;
         Step (Buf, E.Content_First, E.Next, O, Ok2);
         if not Ok2 or else O.Tag /= D.Tag_OID then return; end if;
         Info.Sig_Alg := X.Content_Span (O);
      end;
      Cur := E.Next;

      Step (Buf, Cur, Limit, E, Ok);
      if not Ok or else E.Tag /= D.Tag_Bit_String or else E.Length = 0 then
         return;
      end if;
      Info.Sig_Value := (First => E.Content_First + 1, Length => E.Length - 1);

      Info.Status := Parse_OK;
   end Parse;

   function Is_Revoked
     (Buf : Byte_Array; Info : CRL_Info; Serial : Byte_Array) return Boolean
   is
   begin
      if Info.Revoked.Length = 0 then
         return False;
      end if;
      declare
         RSeq : constant D.Element := D.Read (Buf, Info.Revoked.First);
      begin
         if not D.Is_OK (RSeq) or else RSeq.Tag /= D.Tag_Sequence then
            return False;
         end if;
         declare
            Cur  : D.Buf_Pos := RSeq.Content_First;
            Ent  : D.Element;
            SerE : D.Element;
            Ok   : Boolean;
            Ok2  : Boolean;
         begin
            while Cur < RSeq.Next loop
               pragma Loop_Invariant (Cur <= RSeq.Next);
               pragma Loop_Variant (Decreases => RSeq.Next - Cur);
               Step (Buf, Cur, RSeq.Next, Ent, Ok);
               exit when not Ok;
               if Ent.Tag = D.Tag_Sequence and then Ent.Length > 0 then
                  Step (Buf, Ent.Content_First, Ent.Next, SerE, Ok2);
                  if Ok2 and then SerE.Tag = D.Tag_Integer and then SerE.Length > 0
                  then
                     if Equal
                          (Buf (SerE.Content_First
                                .. SerE.Content_First + SerE.Length - 1),
                           Serial)
                     then
                        return True;
                     end if;
                  end if;
               end if;
               Cur := Ent.Next;
            end loop;
         end;
      end;
      return False;
   end Is_Revoked;

   function Check
     (CRL_Buf    : Byte_Array;
      Issuer_Buf : Byte_Array;
      Serial     : Byte_Array;
      Now        : Time_String) return Verify_Status
   is
      CI : CRL_Info;
      IC : X.Cert_Info;
      Fc, Fi   : Boolean;
      Ac, Ai   : AL.Algorithm;
   begin
      Parse (CRL_Buf, CI);
      if CI.Status /= Parse_OK then
         return Bad_Encoding;
      end if;
      X.Parse (Issuer_Buf, IC);
      if IC.Status /= Parse_OK then
         return Bad_Encoding;
      end if;

      if CI.Sig_Alg.Length = 0 or else IC.SPKI_Alg.Length = 0 then
         return Unknown_Algorithm;
      end if;
      AL.Identify (CRL_Buf (CI.Sig_Alg.First .. CI.Sig_Alg.First + CI.Sig_Alg.Length - 1), Fc, Ac);
      AL.Identify (Issuer_Buf (IC.SPKI_Alg.First .. IC.SPKI_Alg.First + IC.SPKI_Alg.Length - 1), Fi, Ai);
      if not Fc or else not Fi or else Ac /= Ai then
         return Unknown_Algorithm;
      end if;

      if not Equal (CRL_Buf (CI.Issuer.First .. CI.Issuer.First + CI.Issuer.Length - 1), Issuer_Buf (IC.Subject.First .. IC.Subject.First + IC.Subject.Length - 1)) then
         return Broken_Chain;
      end if;

      if CI.TU_Kind /= X.UTC or else CI.This_Update.Length /= 13 then
         return Bad_Encoding;
      end if;
      if Now < Cert_Time (CRL_Buf, CI.This_Update) then
         return Not_Yet_Valid;
      end if;
      if CI.NU_Kind = X.UTC and then CI.Next_Update.Length = 13 then
         if Cert_Time (CRL_Buf, CI.Next_Update) < Now then
            return Expired;
         end if;
      end if;

      if not AL.Verify (Ac,
                        PK      => Issuer_Buf (IC.Pub_Key.First .. IC.Pub_Key.First + IC.Pub_Key.Length - 1),
                        Message => CRL_Buf (CI.TBS.First .. CI.TBS.First + CI.TBS.Length - 1),
                        Sig     => CRL_Buf (CI.Sig_Value.First .. CI.Sig_Value.First + CI.Sig_Value.Length - 1),
                        Ctx     => Empty)
      then
         return Bad_Signature;
      end if;

      if Is_Revoked (CRL_Buf, CI, Serial) then
         return Revoked;
      end if;
      return Valid;
   end Check;

end SPARK.Certificates.CRL;
