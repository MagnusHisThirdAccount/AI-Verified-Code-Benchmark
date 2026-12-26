with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.OID;

package body SPARK.Certificates.X509
  with SPARK_Mode => On
is
   use type D.Element;

   --  Span over the whole element E that began at offset Start.
   function Full_Span (Start : D.Buf_Pos; E : D.Element) return Span is
     (First => Start, Length => E.Next - Start)
     with Pre => D.Is_OK (E) and then E.Next >= Start;

   --  Span over the content (value) octets of E.
   procedure Parse (Buf : Byte_Array; Info : out Cert_Info) is

      --  Read one element at Cur within a parent whose content ends just before
      --  Limit.  Ok is False (and E meaningless) on any error.
      procedure Step
        (Cur : D.Buf_Pos; Limit : D.Buf_Pos; E : out D.Element; Ok : out Boolean)
        with Pre  => Buf'First = 1 and then Buf'Last <= Max_Object,
             Post =>
          (if Ok then D.Is_OK (E)
                      and then E = D.Read (Buf, Cur)
                      and then E.Content_First > Cur
                      and then E.Length <= Buf'Last
                      and then E.Content_First <= Buf'Last - E.Length + 1
                      and then E.Next = E.Content_First + E.Length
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

      --  Descend into a SEQUENCE-like element and read its first child.
      procedure First_Child
        (Parent : D.Element; Child : out D.Element; Ok : out Boolean)
        with Pre  => Buf'First = 1 and then Buf'Last <= Max_Object
                     and then D.Is_OK (Parent)
                     and then Parent.Length <= Buf'Last
                     and then Parent.Content_First <= Buf'Last - Parent.Length + 1
                     and then Parent.Next = Parent.Content_First + Parent.Length,
             Post =>
               (if Ok then D.Is_OK (Child)
                           and then Child.Length <= Buf'Last
                           and then Child.Content_First <= Buf'Last - Child.Length + 1
                           and then Child.Next = Child.Content_First + Child.Length)
      is
      begin
         if Parent.Length = 0 then
            Child := (others => <>); Ok := False; return;
         end if;
         Step (Parent.Content_First, Parent.Next, Child, Ok);
      end First_Child;

      --  Read the OID value span that is the first child of an AlgorithmId.
      procedure Alg_OID (Alg : D.Element; Out_Span : out Span; Ok : out Boolean)
        with Pre  => Buf'First = 1 and then Buf'Last <= Max_Object
                     and then D.Is_OK (Alg)
                     and then Alg.Length <= Buf'Last
                     and then Alg.Content_First <= Buf'Last - Alg.Length + 1
                     and then Alg.Next = Alg.Content_First + Alg.Length,
             Post => (if Ok then In_Buf (Out_Span, Buf))
      is
         O : D.Element;
      begin
         Out_Span := (others => <>);
         First_Child (Alg, O, Ok);
         if Ok and then O.Tag = D.Tag_OID then
            Out_Span := Content_Span (O);
            Ok := True;
         else
            Ok := False;
         end if;
      end Alg_OID;

      --  Decode a small INTEGER value (pathLenConstraint), clamped to 0 .. 255.
      function Decode_Small (E : D.Element) return Natural
        with Pre => Buf'First = 1 and then Buf'Last <= Max_Object
                    and then D.Is_OK (E) and then E.Length >= 1
                    and then E.Length <= Buf'Last
                    and then E.Content_First <= Buf'Last - E.Length + 1
      is
      begin
         if E.Length = 1 then
            return Natural (Buf (E.Content_First));
         elsif E.Length = 2 and then Buf (E.Content_First) = 0 then
            return Natural (Buf (E.Content_First + 1));
         else
            return 255;
         end if;
      end Decode_Small;

      --  Recognize one extension (extnID at OID_First..+OID_Len, extnValue OCTET
      --  STRING in Val) and record it in Info.  Preserves Valid_Spans.
      procedure Dispatch
        (OID_First : D.Buf_Pos; OID_Len : D.Length_T;
         Val : D.Element; Crit : Boolean; Info : in out Cert_Info)
        with Pre => Buf'First = 1 and then Buf'Last <= Max_Object
                    and then OID_Len >= 1
                    and then OID_First - 1 + OID_Len <= Buf'Last
                    and then D.Is_OK (Val)
                    and then Val.Length <= Buf'Last
                    and then Val.Content_First <= Buf'Last - Val.Length + 1
                    and then Val.Next = Val.Content_First + Val.Length
                    and then Valid_Spans (Info, Buf),
             Post => Valid_Spans (Info, Buf)
                     and then Info.TBS = Info.TBS'Old   --  extensions never touch
                     and then Info.Issuer = Info.Issuer'Old   --  the core name /
                     and then Info.Subject = Info.Subject'Old --  TBS spans
      is
         Id    : Byte_Array renames Buf (OID_First .. OID_First + OID_Len - 1);
         VS    : constant Span := (First => Val.Content_First, Length => Val.Length);
         Inner : D.Element;
         Ok2   : Boolean;
      begin
         if OID.Equals (Id, OID.Basic_Constraints) then
            Step (Val.Content_First, Val.Next, Inner, Ok2);
            if Ok2 and then Inner.Tag = D.Tag_Sequence and then Inner.Length > 0 then
               declare
                  C1, C2 : D.Element;
                  Ok3    : Boolean;
               begin
                  First_Child (Inner, C1, Ok3);
                  if Ok3 and then C1.Tag = D.Tag_Boolean and then C1.Length >= 1 then
                     if Buf (C1.Content_First) /= 0 then
                        Info.Is_CA := True;
                     end if;
                     Step (C1.Next, Inner.Next, C2, Ok3);
                     if Ok3 and then C2.Tag = D.Tag_Integer and then C2.Length >= 1 then
                        Info.Path_Len := Decode_Small (C2);
                        Info.Path_Len_Present := True;
                     end if;
                  end if;
               end;
            end if;
         elsif OID.Equals (Id, OID.Key_Usage) then
            Step (Val.Content_First, Val.Next, Inner, Ok2);
            if Ok2 and then Inner.Tag = D.Tag_Bit_String and then Inner.Length >= 2 then
               declare
                  B0 : constant Byte := Buf (Inner.Content_First + 1);
               begin
                  Info.Has_Key_Usage := True;
                  Info.Key_Usage.Digital_Signature := (B0 and 16#80#) /= 0;
                  Info.Key_Usage.Key_Cert_Sign     := (B0 and 16#04#) /= 0;
                  Info.Key_Usage.CRL_Sign          := (B0 and 16#02#) /= 0;
               end;
            end if;
         elsif OID.Equals (Id, OID.Ext_Key_Usage) then
            Info.Has_EKU := True; Info.EKU := VS;
         elsif OID.Equals (Id, OID.Subject_Alt_Name) then
            Info.Has_SAN := True; Info.SAN := VS;
         elsif OID.Equals (Id, OID.Authority_Key_Id) then
            Info.Has_AKI := True; Info.AKI := VS;
         elsif OID.Equals (Id, OID.Subject_Key_Id) then
            Info.Has_SKI := True; Info.SKI := VS;
         elsif OID.Equals (Id, OID.Name_Constraints) then
            Info.Has_NC := True; Info.Name_Constraints := VS;
         elsif OID.Equals (Id, OID.Cert_Policies) then
            Info.Has_CP := True; Info.Cert_Policies := VS;
         elsif OID.Equals (Id, OID.CRL_Dist_Points) then
            Info.Has_CRLDP := True; Info.CRL_DP := VS;
         elsif OID.Equals (Id, OID.Authority_Info_Access) then
            Info.Has_AIA := True; Info.AIA := VS;
         elsif OID.Equals (Id, OID.Policy_Mappings) then
            Info.Has_Pol_Map := True; Info.Pol_Map := VS;
         elsif OID.Equals (Id, OID.Policy_Constraints) then
            Info.Has_Pol_Con := True; Info.Pol_Con := VS;
         elsif OID.Equals (Id, OID.Inhibit_Any_Policy) then
            Info.Has_Inhibit_Any := True; Info.Inhibit_Any := VS;
         else
            if Crit then
               Info.Has_Unknown_Critical := True;
            end if;
         end if;
      end Dispatch;

      Cert, Tbs, E : D.Element;
      Ok           : Boolean;
      Cur, Limit, Start : D.Buf_Pos;

   begin
      Info := (Status => Unexpected, others => <>);

      --  Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
      Cert := D.Read (Buf, 1);
      if not D.Is_OK (Cert) or else Cert.Tag /= D.Tag_Sequence
        or else Cert.Content_First > Buf'Last
      then
         Info.Status := Unexpected;
         return;
      end if;

      --  tbsCertificate (its DER is the signed message).
      Tbs := D.Read (Buf, Cert.Content_First);
      if not D.Is_OK (Tbs) or else Tbs.Tag /= D.Tag_Sequence then
         Info.Status := Unexpected;
         return;
      end if;
      Info.TBS := (First => Cert.Content_First, Length => Tbs.Next - Cert.Content_First);
      --  Pin the TBS functional facts here (fresh context) so they carry to the
      --  postcondition: TBS.First = Cert.Content_First, Read there IS Tbs (Read is
      --  deterministic), and the span is a >= 2-byte SEQUENCE.
      pragma Assert (D.Read (Buf, Info.TBS.First) = Tbs);
      pragma Assert (Info.TBS.Length >= 2);

      --  Walk the TBSCertificate fields.
      Cur   := Tbs.Content_First;
      Limit := Tbs.Next;

      --  version [0] EXPLICIT (optional) then serialNumber INTEGER.
      Step (Cur, Limit, E, Ok);
      if not Ok then Info.Status := Unexpected; return; end if;
      if E.Tag = D.Tag_Ctx0 then
         Cur := E.Next;
         Step (Cur, Limit, E, Ok);
         if not Ok then Info.Status := Unexpected; return; end if;
      end if;
      if E.Tag /= D.Tag_Integer then Info.Status := Unexpected; return; end if;
      Info.Serial := Content_Span (E);
      Cur := E.Next;

      --  signature AlgorithmIdentifier (redundant copy; skip).
      Step (Cur, Limit, E, Ok);
      if not Ok or else E.Tag /= D.Tag_Sequence then Info.Status := Unexpected; return; end if;
      Cur := E.Next;

      --  issuer Name (store full DER for linkage).
      Start := Cur;
      Step (Cur, Limit, E, Ok);
      if not Ok or else E.Tag /= D.Tag_Sequence then Info.Status := Unexpected; return; end if;
      Info.Issuer := Full_Span (Start, E);
      pragma Assert (Span_Is_Sequence (Info.Issuer, Buf));
      Cur := E.Next;

      --  validity SEQUENCE { notBefore, notAfter }.
      Step (Cur, Limit, E, Ok);
      if not Ok or else E.Tag /= D.Tag_Sequence then Info.Status := Unexpected; return; end if;
      Cur := E.Next;
      declare
         NB, NA : D.Element;
         Ok2    : Boolean;
      begin
         First_Child (E, NB, Ok2);
         if not Ok2 then Info.Status := Unexpected; return; end if;
         if NB.Tag = D.Tag_UTCTime then
            Info.NB_Kind := UTC;
         elsif NB.Tag = D.Tag_Generalized_Time then
            Info.NB_Kind := Generalized;
         else
            Info.Status := Unexpected; return;
         end if;
         Info.Not_Before := Content_Span (NB);

         Step (NB.Next, E.Next, NA, Ok2);
         if not Ok2 then Info.Status := Unexpected; return; end if;
         if NA.Tag = D.Tag_UTCTime then
            Info.NA_Kind := UTC;
         elsif NA.Tag = D.Tag_Generalized_Time then
            Info.NA_Kind := Generalized;
         else
            Info.Status := Unexpected; return;
         end if;
         Info.Not_After := Content_Span (NA);
      end;

      --  subject Name (store full DER).
      Start := Cur;
      Step (Cur, Limit, E, Ok);
      if not Ok or else E.Tag /= D.Tag_Sequence then Info.Status := Unexpected; return; end if;
      Info.Subject := Full_Span (Start, E);
      pragma Assert (Span_Is_Sequence (Info.Subject, Buf));
      pragma Assert (Span_Is_Sequence (Info.Issuer, Buf));
      Cur := E.Next;

      --  subjectPublicKeyInfo SEQUENCE { algorithm, subjectPublicKey BIT STRING }.
      Step (Cur, Limit, E, Ok);
      if not Ok or else E.Tag /= D.Tag_Sequence then Info.Status := Unexpected; return; end if;
      Cur := E.Next;
      declare
         Alg, Bits : D.Element;
         Ok2       : Boolean;
      begin
         First_Child (E, Alg, Ok2);
         if not Ok2 or else Alg.Tag /= D.Tag_Sequence then Info.Status := Unexpected; return; end if;
         Alg_OID (Alg, Info.SPKI_Alg, Ok2);
         if not Ok2 then Info.Status := Unexpected; return; end if;

         Step (Alg.Next, E.Next, Bits, Ok2);
         if not Ok2 or else Bits.Tag /= D.Tag_Bit_String or else Bits.Length = 0 then
            Info.Status := Unexpected; return;
         end if;
         --  Drop the leading "unused bits" octet (must be 0 for our keys).
         Info.Pub_Key := (First => Bits.Content_First + 1, Length => Bits.Length - 1);
      end;

      --  extensions [3] EXPLICIT (optional): find basicConstraints cA.
      if Cur < Limit then
         Step (Cur, Limit, E, Ok);
         if Ok and then E.Tag = D.Tag_Ctx3 then
            declare
               Exts, Ext, OIDe : D.Element;
               Ok2             : Boolean;
               XC, XL          : D.Buf_Pos;
            begin
               First_Child (E, Exts, Ok2);
               if Ok2 and then Exts.Tag = D.Tag_Sequence and then Exts.Length > 0 then
                  XC := Exts.Content_First;
                  XL := Exts.Next;
                  while XC < XL loop
                     pragma Loop_Invariant (XC <= Buf'Last + 1);
                     pragma Loop_Invariant (XL <= Buf'Last + 1);
                     pragma Loop_Invariant (Valid_Spans (Info, Buf));
                     pragma Loop_Invariant (Info.TBS.Length >= 2);
                     pragma Loop_Invariant (D.Read (Buf, Info.TBS.First) = Tbs);
                     pragma Loop_Invariant
                       (Info.TBS.First + Info.TBS.Length = Tbs.Next);
                     pragma Loop_Invariant (Span_Is_Sequence (Info.Issuer, Buf));
                     pragma Loop_Invariant (Span_Is_Sequence (Info.Subject, Buf));
                     pragma Loop_Variant (Decreases => XL - XC);
                     Step (XC, XL, Ext, Ok2);
                     exit when not Ok2;
                     if Ext.Tag = D.Tag_Sequence and then Ext.Length > 0 then
                        First_Child (Ext, OIDe, Ok2);
                        if Ok2 and then OIDe.Tag = D.Tag_OID
                          and then OIDe.Length >= 1
                        then
                           --  extnID, optional critical BOOLEAN, extnValue OCTET STRING.
                           declare
                              N    : D.Element;
                              Ok3  : Boolean;
                              Crit : Boolean := False;
                           begin
                              Step (OIDe.Next, Ext.Next, N, Ok3);
                              if Ok3 and then N.Tag = D.Tag_Boolean then
                                 if N.Length >= 1 and then Buf (N.Content_First) /= 0 then
                                    Crit := True;
                                 end if;
                                 Step (N.Next, Ext.Next, N, Ok3);
                              end if;
                              if Ok3 and then N.Tag = D.Tag_Octet_String then
                                 Dispatch (OIDe.Content_First, OIDe.Length, N, Crit, Info);
                              end if;
                           end;
                        end if;
                     end if;
                     XC := Ext.Next;
                  end loop;
               end if;
            end;
         end if;
      end if;

      --  signatureAlgorithm + signatureValue (siblings of tbsCertificate).
      Cur   := Tbs.Next;
      Limit := Cert.Next;

      Step (Cur, Limit, E, Ok);
      if not Ok or else E.Tag /= D.Tag_Sequence then Info.Status := Unexpected; return; end if;
      Alg_OID (E, Info.Sig_Alg, Ok);
      if not Ok then Info.Status := Unexpected; return; end if;
      Cur := E.Next;

      Step (Cur, Limit, E, Ok);
      if not Ok or else E.Tag /= D.Tag_Bit_String or else E.Length = 0 then
         Info.Status := Unexpected; return;
      end if;
      Info.Sig_Value := (First => E.Content_First + 1, Length => E.Length - 1);

      Info.Status := Parse_OK;
   end Parse;

end SPARK.Certificates.X509;
