with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.DER;
with SPARK.Certificates.OID;

package body SPARK.Certificates.Cert_DB
  with SPARK_Mode => On
is
   package DR renames SPARK.Certificates.DER;
   package X  renames SPARK.Certificates.X509;
   use type X.Time_Kind;

   --  Fixed line offsets (1-based), totalling Line_Len = 175.
   O_SerLen : constant := 1;     --  2 hex digits  (serial byte length)
   O_Ser    : constant := 3;     --  64 hex digits (32 bytes)
   O_Status : constant := 67;    --  1 char  'A' | 'R'
   O_NB     : constant := 68;    --  13
   O_NA     : constant := 81;    --  13
   O_Rev    : constant := 94;    --  13
   O_Reason : constant := 107;   --  3 decimal digits
   O_CNLen  : constant := 110;   --  2 hex digits (CN length)
   O_CN     : constant := 112;   --  64 chars

   --------------------------------------------------------------- small codecs

   function Hex_Char (N : Natural) return Character is
     (if N < 10 then Character'Val (Character'Pos ('0') + N)
      else Character'Val (Character'Pos ('a') + (N - 10)))
     with Pre => N <= 15;

   function Hex_Val (C : Character) return Natural is
     (case C is
        when '0' .. '9' => Character'Pos (C) - Character'Pos ('0'),
        when 'a' .. 'f' => Character'Pos (C) - Character'Pos ('a') + 10,
        when 'A' .. 'F' => Character'Pos (C) - Character'Pos ('A') + 10,
        when others     => 16);

   function Dec_Char (N : Natural) return Character is
     (Character'Val (Character'Pos ('0') + N))
     with Pre => N <= 9;

   function Dec_Val (C : Character) return Natural is
     (if C in '0' .. '9' then Character'Pos (C) - Character'Pos ('0') else 10);

   ----------------------------------------------------------------- DER helper

   procedure Step
     (Buf : Byte_Array; Cur : DR.Buf_Pos; Limit : DR.Buf_Pos;
      E : out DR.Element; Ok : out Boolean)
     with Pre  => Valid_Buffer (Buf),
          Post => (if Ok then DR.In_Bounds (Buf, E)
                              and then E.Content_First > Cur
                              and then E.Next <= Limit)
   is
   begin
      if Cur >= Limit or else Cur > Buf'Last then
         E := (others => <>); Ok := False; return;
      end if;
      E := DR.Read (Buf, Cur);
      Ok := DR.Is_OK (E) and then E.Next <= Limit;
      if not Ok then
         E := (others => <>);
      end if;
   end Step;

   ------------------------------------------------------------------- model

   function Make_Serial (B : Byte_Array) return Serial_T is
      R : Serial_T;
      L : constant Natural := Natural'Min (B'Length, Max_Ser);
   begin
      for K in 0 .. L - 1 loop
         R.Data (K + 1) := B (B'First + K);
      end loop;
      R.Len := L;
      return R;
   end Make_Serial;

   function Find (D : DB; Serial : Serial_T) return Natural is
   begin
      for I in 1 .. D.Count loop
         if Same_Serial (D.Records (I).Serial, Serial) then
            return I;
         end if;
      end loop;
      return 0;
   end Find;

   procedure Insert (D : in out DB; R : Cert_Record; Ok : out Boolean) is
   begin
      Ok := False;
      if D.Count >= Max_Records then
         return;
      end if;
      if Find (D, R.Serial) /= 0 then
         return;                          --  duplicate serial
      end if;
      D.Count := D.Count + 1;
      D.Records (D.Count) := R;
      Ok := True;
   end Insert;

   procedure Revoke
     (D : in out DB; Serial : Serial_T; At_Time : Time_Str;
      Reason : Natural; Ok : out Boolean)
   is
      I : constant Natural := Find (D, Serial);
   begin
      if I = 0 then
         Ok := False;
         return;
      end if;
      D.Records (I).Status := Revoked;
      D.Records (I).Revoked_At := At_Time;
      D.Records (I).Reason := Reason;
      Ok := True;
   end Revoke;

   function Is_Revoked (D : DB; Serial : Serial_T) return Boolean is
      I : constant Natural := Find (D, Serial);
   begin
      return I /= 0 and then D.Records (I).Status = Revoked;
   end Is_Revoked;

   --------------------------------------------------------- cert extraction

   function Span_Time (Buf : Byte_Array; S : X.Span) return Time_Str
     with Pre => Valid_Buffer (Buf)
                 and then S.Length = 13 and then X.In_Buf (S, Buf)
   is
      R : Time_Str := (others => '0');
   begin
      for K in 0 .. 12 loop
         R (K + 1) := Character'Val (Natural (Buf (S.First + K)));
      end loop;
      return R;
   end Span_Time;

   procedure Extract_CN (Buf : Byte_Array; S : X.Span; CN : out CN_T)
     with Pre => Valid_Buffer (Buf)
                 and then X.In_Buf (S, Buf)
   is
      CN_OID : constant Byte_Array := (16#55#, 16#04#, 16#03#);
      Tag_Set : constant Byte := 16#31#;
      Name : DR.Element;
   begin
      CN := (Len => 0, others => <>);
      if S.Length = 0 then
         return;
      end if;
      Name := DR.Read (Buf, S.First);
      if not DR.Is_OK (Name) or else Name.Tag /= DR.Tag_Sequence then
         return;
      end if;
      declare
         Cur : DR.Buf_Pos := Name.Content_First;
         RDN, ATV, O, V : DR.Element;
         Ok, Ok2, Ok3, Ok4 : Boolean;
      begin
         while Cur < Name.Next loop
            pragma Loop_Invariant (Cur <= Name.Next);
            pragma Loop_Variant (Decreases => Name.Next - Cur);
            Step (Buf, Cur, Name.Next, RDN, Ok);
            exit when not Ok;
            if RDN.Tag = Tag_Set and then RDN.Length > 0 then
               Step (Buf, RDN.Content_First, RDN.Next, ATV, Ok2);
               if Ok2 and then ATV.Tag = DR.Tag_Sequence and then ATV.Length > 0 then
                  Step (Buf, ATV.Content_First, ATV.Next, O, Ok3);
                  if Ok3 and then O.Tag = DR.Tag_OID and then O.Length > 0
                    and then OID.Equals
                               (Buf (O.Content_First .. O.Content_First + O.Length - 1),
                                CN_OID)
                  then
                     Step (Buf, O.Next, ATV.Next, V, Ok4);
                     if Ok4 and then V.Length > 0 then
                        declare
                           L : constant Natural := Natural'Min (V.Length, Max_CN);
                        begin
                           for K in 0 .. L - 1 loop
                              CN.Data (K + 1) :=
                                Character'Val (Natural (Buf (V.Content_First + K)));
                           end loop;
                           CN.Len := L;
                        end;
                        return;
                     end if;
                  end if;
               end if;
            end if;
            Cur := RDN.Next;
         end loop;
      end;
   end Extract_CN;

   procedure From_Cert (Cert : Byte_Array; R : out Cert_Record; Ok : out Boolean) is
      CI : X.Cert_Info;
   begin
      R  := (Serial => (Len => 0, others => <>), Status => Active,
             Not_Before => (others => '0'), Not_After => (others => '0'),
             Revoked_At => (others => '-'), Reason => 0,
             CN => (Len => 0, others => <>));
      Ok := False;
      X.Parse (Cert, CI);
      if CI.Status /= Parse_OK then
         return;
      end if;
      if CI.Serial.Length > 0 then
         R.Serial :=
           Make_Serial (Cert (CI.Serial.First .. CI.Serial.First + CI.Serial.Length - 1));
      end if;
      if CI.NB_Kind = X.UTC and then CI.Not_Before.Length = 13 then
         R.Not_Before := Span_Time (Cert, CI.Not_Before);
      end if;
      if CI.NA_Kind = X.UTC and then CI.Not_After.Length = 13 then
         R.Not_After := Span_Time (Cert, CI.Not_After);
      end if;
      Extract_CN (Cert, CI.Subject, R.CN);
      Ok := True;
   end From_Cert;

   ------------------------------------------------------------------- codec

   procedure Format (R : Cert_Record; Line : out String; Last : out Natural) is
   begin
      for I in Line'Range loop          --  fully initialise the out buffer
         Line (I) := '0';
      end loop;
      --  Line'First = 1 (precondition), so Line (O_x) addresses fixed columns.
      Line (O_SerLen)     := Hex_Char (R.Serial.Len / 16);
      Line (O_SerLen + 1) := Hex_Char (R.Serial.Len mod 16);
      for K in 0 .. R.Serial.Len - 1 loop
         declare
            B : constant Natural := Natural (R.Serial.Data (K + 1));
         begin
            Line (O_Ser + 2 * K)     := Hex_Char (B / 16);
            Line (O_Ser + 2 * K + 1) := Hex_Char (B mod 16);
         end;
      end loop;
      Line (O_Status) := (if R.Status = Revoked then 'R' else 'A');
      Line (O_NB  .. O_NB  + 12) := R.Not_Before;
      Line (O_NA  .. O_NA  + 12) := R.Not_After;
      Line (O_Rev .. O_Rev + 12) := R.Revoked_At;
      Line (O_Reason)     := Dec_Char (R.Reason / 100);
      Line (O_Reason + 1) := Dec_Char ((R.Reason / 10) mod 10);
      Line (O_Reason + 2) := Dec_Char (R.Reason mod 10);
      Line (O_CNLen)     := Hex_Char (R.CN.Len / 16);
      Line (O_CNLen + 1) := Hex_Char (R.CN.Len mod 16);
      for K in 0 .. R.CN.Len - 1 loop
         Line (O_CN + K) := R.CN.Data (K + 1);
      end loop;
      Last := Line_Len;
   end Format;

   procedure Parse_Line (Line : String; R : out Cert_Record; Ok : out Boolean) is
   begin
      R  := (Serial => (Len => 0, others => <>), Status => Active,
             Not_Before => (others => '0'), Not_After => (others => '0'),
             Revoked_At => (others => '-'), Reason => 0,
             CN => (Len => 0, others => <>));
      Ok := False;
      if Line'Last < Line_Len then          --  Line'First = 1
         return;
      end if;

      --  serial
      declare
         Hi : constant Natural := Hex_Val (Line (O_SerLen));
         Lo : constant Natural := Hex_Val (Line (O_SerLen + 1));
      begin
         if Hi > 15 or else Lo > 15 then return; end if;
         declare
            SL : constant Natural := Hi * 16 + Lo;
         begin
            if SL > Max_Ser then return; end if;
            R.Serial.Len := SL;
            for K in 0 .. SL - 1 loop
               declare
                  H2 : constant Natural := Hex_Val (Line (O_Ser + 2 * K));
                  L2 : constant Natural := Hex_Val (Line (O_Ser + 2 * K + 1));
               begin
                  if H2 > 15 or else L2 > 15 then return; end if;
                  R.Serial.Data (K + 1) := Byte (H2 * 16 + L2);
               end;
            end loop;
         end;
      end;

      --  status
      case Line (O_Status) is
         when 'A'    => R.Status := Active;
         when 'R'    => R.Status := Revoked;
         when others => return;
      end case;

      R.Not_Before := Line (O_NB  .. O_NB  + 12);
      R.Not_After  := Line (O_NA  .. O_NA  + 12);
      R.Revoked_At := Line (O_Rev .. O_Rev + 12);

      --  reason (3 decimal digits)
      declare
         D0 : constant Natural := Dec_Val (Line (O_Reason));
         D1 : constant Natural := Dec_Val (Line (O_Reason + 1));
         D : constant Natural := Dec_Val (Line (O_Reason + 2));
      begin
         if D0 > 9 or else D1 > 9 or else D > 9 then return; end if;
         declare
            RV : constant Natural := D0 * 100 + D1 * 10 + D;
         begin
            if RV > 255 then return; end if;
            R.Reason := RV;
         end;
      end;

      --  CN
      declare
         Hi : constant Natural := Hex_Val (Line (O_CNLen));
         Lo : constant Natural := Hex_Val (Line (O_CNLen + 1));
      begin
         if Hi > 15 or else Lo > 15 then return; end if;
         declare
            CL : constant Natural := Hi * 16 + Lo;
         begin
            if CL > Max_CN then return; end if;
            R.CN.Len := CL;
            for K in 0 .. CL - 1 loop
               R.CN.Data (K + 1) := Line (O_CN + K);
            end loop;
         end;
      end;

      Ok := True;
   end Parse_Line;

end SPARK.Certificates.Cert_DB;
