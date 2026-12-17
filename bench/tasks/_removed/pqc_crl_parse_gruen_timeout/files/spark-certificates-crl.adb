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

   begin
      null;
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
