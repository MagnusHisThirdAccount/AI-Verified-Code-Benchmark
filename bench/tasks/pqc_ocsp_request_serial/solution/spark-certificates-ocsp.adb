with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.Algorithms;
with SPARK.Certificates.OID;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Writer;

package body SPARK.Certificates.OCSP
  with SPARK_Mode => On
is
   package D  renames SPARK.Certificates.DER;
   package AL renames SPARK.Certificates.Algorithms;
   package CS renames SPARK.Certificates.Composite_Sig;
   use type AL.Algorithm;
   use SPARK.Certificates.Writer;

   Empty : constant Byte_Array (1 .. 0) := (others => 0);

   Tag_Enum  : constant Byte := 16#0A#;  --  ENUMERATED (responseStatus)
   Tag_Ctx0  : constant Byte := 16#A0#;  --  [0]
   Tag_Ctx1  : constant Byte := 16#A1#;  --  [1]
   Tag_Ctx2  : constant Byte := 16#A2#;  --  [2]
   Tag_Good  : constant Byte := 16#80#;  --  certStatus good   [0] IMPLICIT NULL
   Tag_Revd  : constant Byte := 16#A1#;  --  certStatus revoked[1] IMPLICIT
   Tag_Unkn  : constant Byte := 16#82#;  --  certStatus unknown[2] IMPLICIT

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

   function Equal (A, B : Byte_Array) return Boolean is
     (A'Length = B'Length
      and then (for all I in 0 .. A'Length - 1 =>
                  A (A'First + I) = B (B'First + I)));

   function Gen_Time (Buf : Byte_Array; S : X.Span) return Gen_Time_String
     with Pre => Valid_Buffer (Buf)
                 and then S.Length = 15 and then X.In_Buf (S, Buf)
   is
      R : Gen_Time_String := (others => ' ');
   begin
      for K in 0 .. 14 loop
         R (K + 1) := Character'Val (Natural (Buf (S.First + K)));
      end loop;
      return R;
   end Gen_Time;

   ---------------------------------------------------------------------------

   procedure Parse (Buf : Byte_Array; Info : out OCSP_Info) is
      Resp, E, RB, Basic, TBSe : D.Element;
      Ok  : Boolean;
      Cur, Limit, P : D.Buf_Pos;
   begin
      Info := (Status => Unexpected, others => <>);

      --  OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED, [0] responseBytes }
      Resp := D.Read (Buf, 1);
      if not D.Is_OK (Resp) or else Resp.Tag /= D.Tag_Sequence
        or else Resp.Content_First > Buf'Last
      then
         return;
      end if;
      Cur := Resp.Content_First;
      Limit := Resp.Next;

      Step (Buf, Cur, Limit, E, Ok);
      if not Ok or else E.Tag /= Tag_Enum or else E.Length < 1 then return; end if;
      if Buf (E.Content_First) /= 0 then return; end if;   --  not "successful"
      Cur := E.Next;

      --  responseBytes [0] EXPLICIT { responseType OID, response OCTET STRING }.
      Step (Buf, Cur, Limit, E, Ok);
      if not Ok or else E.Tag /= Tag_Ctx0 or else E.Length = 0 then return; end if;
      Step (Buf, E.Content_First, E.Next, RB, Ok);
      if not Ok or else RB.Tag /= D.Tag_Sequence or else RB.Length = 0 then return; end if;

      declare
         RT, RO : D.Element;
         Ok2    : Boolean;
      begin
         Step (Buf, RB.Content_First, RB.Next, RT, Ok2);
         if not Ok2 or else RT.Tag /= D.Tag_OID or else RT.Length = 0 then return; end if;
         if not OID.Equals
                  (Buf (RT.Content_First .. RT.Content_First + RT.Length - 1),
                   OID.OCSP_Basic)
         then
            return;
         end if;
         Step (Buf, RT.Next, RB.Next, RO, Ok2);
         if not Ok2 or else RO.Tag /= D.Tag_Octet_String or else RO.Length = 0
           or else RO.Content_First > Buf'Last
         then
            return;
         end if;

         --  BasicOCSPResponse inside the OCTET STRING.
         Basic := D.Read (Buf, RO.Content_First);
         if not D.Is_OK (Basic) or else Basic.Tag /= D.Tag_Sequence
           or else Basic.Next > RO.Next
         then
            return;
         end if;
      end;

      --  BasicOCSPResponse ::= SEQUENCE { tbsResponseData, sigAlg, signature, ... }
      Cur := Basic.Content_First;
      Limit := Basic.Next;

      P := Cur;
      Step (Buf, Cur, Limit, TBSe, Ok);
      if not Ok or else TBSe.Tag /= D.Tag_Sequence then return; end if;
      Info.TBS := Full_Span (P, TBSe);
      Cur := TBSe.Next;

      --  signatureAlgorithm (SEQUENCE { OID, ... }).
      Step (Buf, Cur, Limit, E, Ok);
      if not Ok or else E.Tag /= D.Tag_Sequence or else E.Length = 0 then return; end if;
      declare
         O   : D.Element;
         Ok2 : Boolean;
      begin
         Step (Buf, E.Content_First, E.Next, O, Ok2);
         if not Ok2 or else O.Tag /= D.Tag_OID then return; end if;
         Info.Sig_Alg := X.Content_Span (O);
      end;
      Cur := E.Next;

      --  signature BIT STRING.
      Step (Buf, Cur, Limit, E, Ok);
      if not Ok or else E.Tag /= D.Tag_Bit_String or else E.Length = 0 then return; end if;
      Info.Sig_Value := (First => E.Content_First + 1, Length => E.Length - 1);

      --  Walk tbsResponseData (ResponseData) for the responses SEQUENCE.
      Cur := TBSe.Content_First;
      Limit := TBSe.Next;
      Step (Buf, Cur, Limit, E, Ok);
      if not Ok then return; end if;
      if E.Tag = Tag_Ctx0 then           --  version [0]
         Cur := E.Next;
         Step (Buf, Cur, Limit, E, Ok);
         if not Ok then return; end if;
      end if;
      if E.Tag = Tag_Ctx1 or else E.Tag = Tag_Ctx2 then   --  responderID
         Cur := E.Next;
         Step (Buf, Cur, Limit, E, Ok);
         if not Ok then return; end if;
      end if;
      if E.Tag /= D.Tag_Generalized_Time then return; end if;   --  producedAt
      Cur := E.Next;
      P := Cur;
      Step (Buf, Cur, Limit, E, Ok);
      if not Ok or else E.Tag /= D.Tag_Sequence then return; end if;
      Info.Responses := Full_Span (P, E);

      Info.Status := Parse_OK;
   end Parse;

   --  True iff CID's serialNumber INTEGER equals Serial.
   function Serial_Matches
     (Buf : Byte_Array; CID : D.Element; Serial : Byte_Array) return Boolean
     with Pre => Valid_Buffer (Buf)
                 and then D.In_Bounds (Buf, CID)
                 and then Valid_Buffer (Serial)
   is
      Cur : D.Buf_Pos := CID.Content_First;
      E   : D.Element;
      Ok  : Boolean;
   begin
      while Cur < CID.Next loop
         pragma Loop_Invariant (Cur <= CID.Next);
         pragma Loop_Variant (Decreases => CID.Next - Cur);
         Step (Buf, Cur, CID.Next, E, Ok);
         exit when not Ok;
         if E.Tag = D.Tag_Integer and then E.Length > 0 then
            if Equal (Buf (E.Content_First .. E.Content_First + E.Length - 1), Serial)
            then
               return True;
            end if;
         end if;
         Cur := E.Next;
      end loop;
      return False;
   end Serial_Matches;

   --  Decide a matched SingleResponse SR: read certStatus, thisUpdate and the
   --  optional nextUpdate, and combine with the validity window.
   function Decide
     (Buf : Byte_Array; SR : D.Element; CID : D.Element;
      Now : Gen_Time_String) return Verify_Status
     with Pre => Valid_Buffer (Buf)
                 and then D.In_Bounds (Buf, SR) and then D.In_Bounds (Buf, CID)
                 and then CID.Next <= SR.Next
   is
      CStat, TU, NU0, NUi : D.Element;
      Ok : Boolean;
   begin
      Step (Buf, CID.Next, SR.Next, CStat, Ok);
      if not Ok then return Cert_Status_Unknown; end if;
      if CStat.Tag = Tag_Revd then
         return Revoked;
      elsif CStat.Tag = Tag_Unkn then
         return Cert_Status_Unknown;
      elsif CStat.Tag /= Tag_Good then
         return Cert_Status_Unknown;
      end if;

      --  good: enforce the freshness window.
      Step (Buf, CStat.Next, SR.Next, TU, Ok);
      if not Ok or else TU.Tag /= D.Tag_Generalized_Time or else TU.Length /= 15 then
         return Bad_Encoding;
      end if;
      if Now < Gen_Time (Buf, X.Content_Span (TU)) then
         return Not_Yet_Valid;
      end if;
      Step (Buf, TU.Next, SR.Next, NU0, Ok);
      if Ok and then NU0.Tag = Tag_Ctx0 and then NU0.Length > 0 then
         Step (Buf, NU0.Content_First, NU0.Next, NUi, Ok);
         if Ok and then NUi.Tag = D.Tag_Generalized_Time and then NUi.Length = 15 then
            if Gen_Time (Buf, X.Content_Span (NUi)) < Now then
               return Expired;
            end if;
         end if;
      end if;
      return Valid;
   end Decide;

   function Walk_Responses
     (Buf : Byte_Array; Info : OCSP_Info; Serial : Byte_Array;
      Now : Gen_Time_String) return Verify_Status
     with Pre => Valid_Buffer (Buf)
                 and then Valid_Spans (Info, Buf)
                 and then Valid_Buffer (Serial)
   is
   begin
      if Info.Responses.Length = 0 then
         return Cert_Status_Unknown;
      end if;
      declare
         RSeq : constant D.Element := D.Read (Buf, Info.Responses.First);
      begin
         if not D.Is_OK (RSeq) or else RSeq.Tag /= D.Tag_Sequence then
            return Cert_Status_Unknown;
         end if;
         declare
            Cur : D.Buf_Pos := RSeq.Content_First;
            SR  : D.Element;
            CID : D.Element;
            Ok  : Boolean;
            Ok2 : Boolean;
         begin
            while Cur < RSeq.Next loop
               pragma Loop_Invariant (Cur <= RSeq.Next);
               pragma Loop_Variant (Decreases => RSeq.Next - Cur);
               Step (Buf, Cur, RSeq.Next, SR, Ok);
               exit when not Ok;
               if SR.Tag = D.Tag_Sequence and then SR.Length > 0 then
                  Step (Buf, SR.Content_First, SR.Next, CID, Ok2);
                  if Ok2 and then CID.Tag = D.Tag_Sequence
                    and then Serial_Matches (Buf, CID, Serial)
                  then
                     return Decide (Buf, SR, CID, Now);
                  end if;
               end if;
               Cur := SR.Next;
            end loop;
         end;
      end;
      return Cert_Status_Unknown;
   end Walk_Responses;

   function Check
     (OCSP_Buf      : Byte_Array;
      Responder_Buf : Byte_Array;
      Serial        : Byte_Array;
      Now           : Gen_Time_String) return Verify_Status
   is
      OI : OCSP_Info;
      RC : X.Cert_Info;
      Fo, Fr : Boolean;
      Ao, Ar : AL.Algorithm;
   begin
      Parse (OCSP_Buf, OI);
      if OI.Status /= Parse_OK then
         return Bad_Encoding;
      end if;
      X.Parse (Responder_Buf, RC);
      if RC.Status /= Parse_OK then
         return Bad_Encoding;
      end if;

      if OI.Sig_Alg.Length = 0 or else RC.SPKI_Alg.Length = 0 then
         return Unknown_Algorithm;
      end if;
      AL.Identify (OCSP_Buf (OI.Sig_Alg.First .. OI.Sig_Alg.First + OI.Sig_Alg.Length - 1), Fo, Ao);
      AL.Identify (Responder_Buf (RC.SPKI_Alg.First .. RC.SPKI_Alg.First + RC.SPKI_Alg.Length - 1), Fr, Ar);
      if not Fo or else not Fr or else Ao /= Ar then
         return Unknown_Algorithm;
      end if;

      if not AL.Verify (Ao,
                        PK      => Responder_Buf (RC.Pub_Key.First .. RC.Pub_Key.First + RC.Pub_Key.Length - 1),
                        Message => OCSP_Buf (OI.TBS.First .. OI.TBS.First + OI.TBS.Length - 1),
                        Sig     => OCSP_Buf (OI.Sig_Value.First .. OI.Sig_Value.First + OI.Sig_Value.Length - 1),
                        Ctx     => Empty)
      then
         return Bad_Signature;
      end if;

      return Walk_Responses (OCSP_Buf, OI, Serial, Now);
   end Check;

   ----------------------------------------------------------- request parsing

   --  First child element of Parent (1-based DER), or Ok=False.
   procedure First_Child
     (Buf : Byte_Array; Parent : D.Element; Child : out D.Element; Ok : out Boolean)
     with Pre  => Valid_Buffer (Buf)
                  and then D.In_Bounds (Buf, Parent),
          Post => (if Ok then D.In_Bounds (Buf, Child))
   is
   begin
      Child := (others => <>);
      Ok := False;
      if Parent.Length = 0 then
         return;
      end if;
      Step (Buf, Parent.Content_First, Parent.Next, Child, Ok);
   end First_Child;

   procedure Request_Serial
     (Buf : Byte_Array; Serial : out Byte_Array; Serial_Len : out Natural; Ok : out Boolean)
   is
      Req, Tbs, RL, R1, CID : D.Element;
      Ok1 : Boolean;
   begin
      Serial     := (others => 0);
      Serial_Len := 0;
      Ok         := False;

      Req := D.Read (Buf, 1);
      if not D.Is_OK (Req) or else Req.Tag /= D.Tag_Sequence then
         return;
      end if;
      First_Child (Buf, Req, Tbs, Ok1);            --  tbsRequest
      if not Ok1 or else Tbs.Tag /= D.Tag_Sequence then
         return;
      end if;

      --  requestList = first SEQUENCE child of tbsRequest (skip [0]/[1] optionals).
      declare
         Cur   : D.Buf_Pos := Tbs.Content_First;
         E     : D.Element;
         Got   : Boolean;
         Found : Boolean := False;
      begin
         while Cur < Tbs.Next loop
            pragma Loop_Invariant (Cur <= Tbs.Next);
            pragma Loop_Variant (Decreases => Tbs.Next - Cur);
            Step (Buf, Cur, Tbs.Next, E, Got);
            exit when not Got;
            if E.Tag = D.Tag_Sequence then
               RL := E; Found := True;
               exit;
            end if;
            Cur := E.Next;
         end loop;
         if not Found then
            return;
         end if;
      end;

      First_Child (Buf, RL, R1, Ok1);              --  first Request
      if not Ok1 or else R1.Tag /= D.Tag_Sequence then
         return;
      end if;
      First_Child (Buf, R1, CID, Ok1);             --  CertID
      if not Ok1 or else CID.Tag /= D.Tag_Sequence then
         return;
      end if;

      --  serialNumber = the INTEGER inside CertID.
      declare
         Cur : D.Buf_Pos := CID.Content_First;
         F   : D.Element;
         Got : Boolean;
      begin
         while Cur < CID.Next loop
            pragma Loop_Invariant (Cur <= CID.Next);
            pragma Loop_Variant (Decreases => CID.Next - Cur);
            Step (Buf, Cur, CID.Next, F, Got);
            exit when not Got;
            if F.Tag = D.Tag_Integer and then F.Length > 0 then
               declare
                  L : constant Natural := Natural'Min (F.Length, Serial'Length);
               begin
                  for K in 0 .. L - 1 loop
                     Serial (Serial'First + K) := Buf (F.Content_First + K);
                  end loop;
                  Serial_Len := L;
                  Ok := True;
                  return;
               end;
            end if;
            Cur := F.Next;
         end loop;
      end;
   end Request_Serial;

   procedure Request_Nonce
     (Buf : Byte_Array; Nonce : out Byte_Array; Nonce_Len : out Natural;
      Has_Nonce : out Boolean)
   is
      Req, Tbs, Ext2, Exts : D.Element;
      Ok1 : Boolean;
   begin
      Nonce     := (others => 0);
      Nonce_Len := 0;
      Has_Nonce := False;

      Req := D.Read (Buf, 1);
      if not D.Is_OK (Req) or else Req.Tag /= D.Tag_Sequence then
         return;
      end if;
      First_Child (Buf, Req, Tbs, Ok1);
      if not Ok1 or else Tbs.Tag /= D.Tag_Sequence then
         return;
      end if;

      --  requestExtensions = [2] in tbsRequest.
      declare
         Cur   : D.Buf_Pos := Tbs.Content_First;
         E     : D.Element;
         Got   : Boolean;
         Found : Boolean := False;
      begin
         while Cur < Tbs.Next loop
            pragma Loop_Invariant (Cur <= Tbs.Next);
            pragma Loop_Variant (Decreases => Tbs.Next - Cur);
            Step (Buf, Cur, Tbs.Next, E, Got);
            exit when not Got;
            if E.Tag = 16#A2# then
               Ext2 := E; Found := True;
               exit;
            end if;
            Cur := E.Next;
         end loop;
         if not Found then
            return;
         end if;
      end;

      First_Child (Buf, Ext2, Exts, Ok1);            --  Extensions SEQUENCE
      if not Ok1 or else Exts.Tag /= D.Tag_Sequence then
         return;
      end if;

      --  Find the nonce Extension and copy its inner OCTET STRING.
      declare
         Cur : D.Buf_Pos := Exts.Content_First;
         X   : D.Element;
         Got : Boolean;
      begin
         while Cur < Exts.Next loop
            pragma Loop_Invariant (Cur <= Exts.Next);
            pragma Loop_Variant (Decreases => Exts.Next - Cur);
            Step (Buf, Cur, Exts.Next, X, Got);
            exit when not Got;
            if X.Tag = D.Tag_Sequence and then X.Length > 0 then
               declare
                  OIDe : D.Element;
                  Oe   : Boolean;
               begin
                  First_Child (Buf, X, OIDe, Oe);
                  if Oe and then OIDe.Tag = D.Tag_OID and then OIDe.Length > 0
                    and then OID.Equals
                               (Buf (OIDe.Content_First .. OIDe.Content_First + OIDe.Length - 1),
                                OID.OCSP_Nonce)
                  then
                     declare
                        EV  : D.Element;
                        Eok : Boolean;
                     begin
                        Step (Buf, OIDe.Next, X.Next, EV, Eok);
                        if Eok and then EV.Tag = D.Tag_Boolean then
                           Step (Buf, EV.Next, X.Next, EV, Eok);   --  skip critical
                        end if;
                        if Eok and then EV.Tag = D.Tag_Octet_String
                          and then EV.Length > 0
                        then
                           declare
                              Inner : D.Element;
                              Iok   : Boolean;
                           begin
                              Step (Buf, EV.Content_First, EV.Next, Inner, Iok);
                              if Iok and then Inner.Tag = D.Tag_Octet_String
                                and then Inner.Length > 0
                              then
                                 declare
                                    L : constant Natural :=
                                      Natural'Min (Inner.Length, Nonce'Length);
                                 begin
                                    for K in 0 .. L - 1 loop
                                       Nonce (Nonce'First + K) := Buf (Inner.Content_First + K);
                                    end loop;
                                    Nonce_Len := L;
                                    Has_Nonce := True;
                                    return;
                                 end;
                              end if;
                           end;
                        end if;
                     end;
                  end if;
               end;
            end if;
            Cur := X.Next;
         end loop;
      end;
   end Request_Nonce;

   ------------------------------------------------------------ response builder


   procedure Build_Response
     (Responder_SK      : Byte_Array;
      Responder_Ed_Seed : Byte_Array;
      Responder_CN      : String;
      Serial            : Byte_Array;
      Revoked           : Boolean;
      This_Update       : Gen_Time_String;
      Next_Update       : Gen_Time_String;
      Revoked_At        : Gen_Time_String;
      Nonce             : Byte_Array;
      Has_Nonce         : Boolean;
      Resp              : out SPARK.Certificates.Writer.Builder;
      Ok                : out Boolean)
   is
      CN_OID    : constant Byte_Array := (16#55#, 16#04#, 16#03#);
      SHA256_OID : constant Byte_Array :=
        (16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#02#, 16#01#);
      Comp_OID  : Byte_Array renames OID.Composite_MLDSA65_Ed25519;
      Zero_Rnd  : constant Byte_Array (1 .. 32) := (others => 0);

      function GT (S : Gen_Time_String) return Builder is (Wrap (16#18#, Raw_String (S)));
      Name : constant Builder :=
        Seq (Set_TLV (Seq (OID_V (CN_OID) & Wrap (16#13#, Raw_String (Responder_CN)))));
      CStat : constant Builder :=
        (if Revoked then Wrap (16#A1#, GT (Revoked_At))
         else Wrap (16#80#, Writer.Empty));
      CertID : constant Builder :=
        Seq (Seq (OID_V (SHA256_OID) & Raw ((16#05#, 16#00#)))
             & Oct (Raw ((1 .. 4 => 0)))
             & Oct (Raw ((1 .. 4 => 0)))
             & Int_V (Serial));
      Single : constant Builder :=
        Seq (CertID & CStat & GT (This_Update) & Explicit (16#A0#, GT (Next_Update)));
      --  responseExtensions [1] echoing the nonce (RFC 8954), when present.
      Nonce_Ext : constant Builder :=
        (if Has_Nonce and then Nonce'Length > 0
         then Explicit (16#A1#,
                Seq (Seq (OID_V (OID.OCSP_Nonce) & Oct (Oct (Raw (Nonce))))))
         else Writer.Empty);
      TBS : constant Builder :=
        Seq (Explicit (16#A1#, Name) & GT (This_Update) & Seq (Single) & Nonce_Ext);
   begin
      Resp := Writer.Empty;
      Ok := False;
      if not Writer.Ok (TBS) then
         return;
      end if;
      declare
         TBS_Buf : Byte_Array (1 .. Writer.Max_Len) := (others => 0);
         TBS_Len : Writer.Count;
         Sig     : Byte_Array (1 .. CS.Composite_Sig_Len);
         Sok     : Boolean;
         Basic_B : Builder;
      begin
         To_Bytes (TBS, TBS_Buf, TBS_Len);
       declare
         TBSb : constant Byte_Array := TBS_Buf (1 .. TBS_Len);
       begin
         CS.Sign (Responder_SK, Responder_Ed_Seed, TBSb, Empty, Zero_Rnd, Sig, Sok);
         Basic_B := Seq (Raw (TBSb) & Seq (OID_V (Comp_OID)) & Bits (Sig));
         if not Writer.Ok (Basic_B) then
            return;
         end if;
         declare
            Basic_Buf : Byte_Array (1 .. Writer.Max_Len) := (others => 0);
            Basic_Len : Writer.Count;
         begin
            To_Bytes (Basic_B, Basic_Buf, Basic_Len);
          declare
            Basic : constant Byte_Array := Basic_Buf (1 .. Basic_Len);
          begin
            Resp := Seq (Wrap (16#0A#, Raw ((1 => 0)))
                         & Explicit (16#A0#,
                             Seq (OID_V (OID.OCSP_Basic) & Oct (Raw (Basic)))));
            Ok := Sok and then Writer.Ok (Resp);
          end;
         end;
       end;
      end;
   end Build_Response;

end SPARK.Certificates.OCSP;
