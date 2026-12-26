with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.DER;

package body SPARK.Certificates.Name_Constraints
  with SPARK_Mode => On
is
   package D renames SPARK.Certificates.DER;

   Tag_Email : constant Byte := 16#81#;  --  [1] rfc822Name (IA5String)
   Tag_DNS   : constant Byte := 16#82#;  --  [2] dNSName (IA5String)
   Tag_Dir   : constant Byte := 16#A4#;  --  [4] directoryName (EXPLICIT Name)
   Tag_IP    : constant Byte := 16#87#;  --  [7] iPAddress (OCTET STRING)
   Tag_Perm  : constant Byte := 16#A0#;  --  [0] permittedSubtrees
   Tag_Excl  : constant Byte := 16#A1#;  --  [1] excludedSubtrees
   Dot       : constant Byte := Byte (Character'Pos ('.'));
   At_Sign   : constant Byte := Byte (Character'Pos ('@'));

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

   function Lower (B : Byte) return Byte is
     (if B in 16#41# .. 16#5A# then B + 32 else B);

   function Ci_Eq (A, B : Byte_Array) return Boolean is
   begin
      if A'Length /= B'Length then
         return False;
      end if;
      for K in 0 .. A'Length - 1 loop
         if Lower (A (A'First + K)) /= Lower (B (B'First + K)) then
            return False;
         end if;
      end loop;
      return True;
   end Ci_Eq;

   --  RFC 5280 dNSName matching: Name is within subtree Sub iff (after stripping
   --  a leading '.' from Sub) Name equals Sub, or Name ends with "." & Sub.
   function Dns_In (Name, Sub : Byte_Array) return Boolean
     with Pre => Sub'Last <= Max_Object and then Name'Last <= Max_Object;

   function Dns_In (Name, Sub : Byte_Array) return Boolean is
   begin
      if Sub'Length = 0 then
         return False;
      end if;
      declare
         Strip : constant Boolean := Sub (Sub'First) = Dot;
         SF    : constant Positive := (if Strip then Sub'First + 1 else Sub'First);
      begin
         if SF > Sub'Last then
            return False;
         end if;
         declare
            Sub2 : constant Byte_Array := Sub (SF .. Sub'Last);
         begin
            if Ci_Eq (Name, Sub2) then
               return True;
            end if;
            if Name'Length > Sub2'Length then
               declare
                  Tail_First : constant Natural := Name'Last - Sub2'Length + 1;
               begin
                  if Tail_First > Name'First
                    and then Name (Tail_First - 1) = Dot
                    and then Ci_Eq (Name (Tail_First .. Name'Last), Sub2)
                  then
                     return True;
                  end if;
               end;
            end if;
            return False;
         end;
      end;
   end Dns_In;

   --  RFC 5280 rfc822Name matching.  Sub forms: a full mailbox ("user@host");
   --  a host ("host"); or a domain with a leading '.' ("\.example.com", matching
   --  any host strictly below it).  Name is the SAN email address.
   function Email_In (Name, Sub : Byte_Array) return Boolean
     with Pre => Sub'Last <= Max_Object and then Name'Last <= Max_Object;

   function Email_In (Name, Sub : Byte_Array) return Boolean is
      Sub_At : Natural := 0;
   begin
      if Sub'Length = 0 or else Name'Length = 0 then
         return False;
      end if;
      for K in Sub'Range loop
         pragma Loop_Invariant (Sub_At = 0 or else Sub_At in Sub'Range);
         if Sub (K) = At_Sign then
            Sub_At := K;
         end if;
      end loop;
      --  Constraint is a full mailbox: compare the whole address.
      if Sub_At /= 0 then
         return Ci_Eq (Name, Sub);
      end if;
      --  Constraint is a host or a leading-dot domain: compare the host part of
      --  Name (everything after its last '@').
      declare
         Name_At : Natural := 0;
      begin
         for K in Name'Range loop
            pragma Loop_Invariant (Name_At = 0 or else Name_At in Name'Range);
            if Name (K) = At_Sign then
               Name_At := K;
            end if;
         end loop;
         if Name_At = 0 or else Name_At >= Name'Last then
            return False;
         end if;
         declare
            Host : constant Byte_Array := Name (Name_At + 1 .. Name'Last);
         begin
            if Sub (Sub'First) = Dot then
               return Host'Length > Sub'Length
                 and then Ci_Eq
                            (Host (Host'Last - Sub'Length + 1 .. Host'Last), Sub);
            else
               return Ci_Eq (Host, Sub);
            end if;
         end;
      end;
   end Email_In;

   --  RFC 5280 iPAddress matching.  Name is a raw 4- or 16-octet address; Sub is
   --  twice that length: network address followed by mask.
   function Ip_In (Name, Sub : Byte_Array) return Boolean
     with Pre => Sub'Last <= Max_Object and then Name'Last <= Max_Object;

   function Ip_In (Name, Sub : Byte_Array) return Boolean is
      L : constant Natural := Name'Length;
   begin
      if (L /= 4 and then L /= 16) or else Sub'Length /= 2 * L then
         return False;
      end if;
      for K in 0 .. L - 1 loop
         declare
            A   : constant Byte := Name (Name'First + K);
            Net : constant Byte := Sub (Sub'First + K);
            Msk : constant Byte := Sub (Sub'First + L + K);
         begin
            if (A and Msk) /= (Net and Msk) then
               return False;
            end if;
         end;
      end loop;
      return True;
   end Ip_In;

   --  Dispatch a SAN GeneralName of the given context tag against a subtree base
   --  of the same type.
   function Matches (Tag : Byte; Name, Base : Byte_Array) return Boolean
     with Pre => Name'Last <= Max_Object and then Base'Last <= Max_Object
   is
   begin
      if Tag = Tag_DNS then
         return Dns_In (Name, Base);
      elsif Tag = Tag_Email then
         return Email_In (Name, Base);
      elsif Tag = Tag_IP then
         return Ip_In (Name, Base);
      else
         return False;
      end if;
   end Matches;

   --  Iterate the GeneralSubtree entries of a [0]/[1] subtrees element, looking
   --  only at bases whose type matches San_Tag.
   --  Want_Match: return True if Name matches such a base (else False).
   --  not Want_Match: return True if any base of that type exists at all.
   function Scan_Subtrees
     (Buf : Byte_Array; Subtrees : D.Element; San_Tag : Byte; Name : Byte_Array;
      Want_Match : Boolean) return Boolean
     with Pre => Valid_Buffer (Buf)
                 and then Name'Last <= Max_Object
                 and then D.In_Bounds (Buf, Subtrees)
   is
      Cur  : D.Buf_Pos := Subtrees.Content_First;
      GS   : D.Element;
      Base : D.Element;
      Ok   : Boolean;
      Ok2  : Boolean;
   begin
      while Cur < Subtrees.Next loop
         pragma Loop_Invariant (Cur <= Subtrees.Next);
         pragma Loop_Variant (Decreases => Subtrees.Next - Cur);
         Step (Buf, Cur, Subtrees.Next, GS, Ok);
         exit when not Ok;
         if GS.Tag = D.Tag_Sequence and then GS.Length > 0 then
            Step (Buf, GS.Content_First, GS.Next, Base, Ok2);
            if Ok2 and then Base.Tag = San_Tag and then Base.Length > 0 then
               if not Want_Match then
                  return True;   --  a subtree of this type exists
               elsif Matches (San_Tag, Name,
                              Buf (Base.Content_First
                                   .. Base.Content_First + Base.Length - 1))
               then
                  return True;   --  Name matches this subtree
               end if;
            end if;
         end if;
         Cur := GS.Next;
      end loop;
      return False;
   end Scan_Subtrees;

   --  directoryName "within subtree": the constraint's RDNSequence is an initial
   --  subsequence of the candidate's.  Because DER RDNs are length-delimited and
   --  canonical, that is exactly a byte-prefix of the SEQUENCE content.
   function Dn_Prefix
     (Cand_Buf : Byte_Array; Cand_Seq : D.Element;
      Sub_Buf  : Byte_Array; Sub_Seq  : D.Element) return Boolean
     with Pre => Valid_Buffer (Cand_Buf)
                 and then D.In_Bounds (Cand_Buf, Cand_Seq)
                 and then Valid_Buffer (Sub_Buf)
                 and then D.In_Bounds (Sub_Buf, Sub_Seq)
   is
   begin
      if Sub_Seq.Length > Cand_Seq.Length then
         return False;
      end if;
      for K in 0 .. Sub_Seq.Length - 1 loop
         if Sub_Buf (Sub_Seq.Content_First + K)
            /= Cand_Buf (Cand_Seq.Content_First + K)
         then
            return False;
         end if;
      end loop;
      return True;
   end Dn_Prefix;

   --  Iterate dirName ([4]) bases in a subtrees element, unwrapping the explicit
   --  [4] to its inner Name SEQUENCE and comparing against candidate Cand_Seq.
   --  Want_Match: True if the candidate lies within such a base; otherwise True
   --  if any dirName base exists at all.
   function Scan_Dir
     (Buf : Byte_Array; Subtrees : D.Element;
      Cand_Buf : Byte_Array; Cand_Seq : D.Element; Want_Match : Boolean)
      return Boolean
     with Pre => Valid_Buffer (Buf)
                 and then D.In_Bounds (Buf, Subtrees)
                 and then Valid_Buffer (Cand_Buf)
                 and then D.In_Bounds (Cand_Buf, Cand_Seq)
   is
      Cur   : D.Buf_Pos := Subtrees.Content_First;
      GS    : D.Element;
      Base  : D.Element;
      Inner : D.Element;
      Ok    : Boolean;
      Ok2   : Boolean;
   begin
      while Cur < Subtrees.Next loop
         pragma Loop_Invariant (Cur <= Subtrees.Next);
         pragma Loop_Variant (Decreases => Subtrees.Next - Cur);
         Step (Buf, Cur, Subtrees.Next, GS, Ok);
         exit when not Ok;
         if GS.Tag = D.Tag_Sequence and then GS.Length > 0 then
            Step (Buf, GS.Content_First, GS.Next, Base, Ok2);
            if Ok2 and then Base.Tag = Tag_Dir and then Base.Length > 0 then
               Step (Buf, Base.Content_First, Base.Next, Inner, Ok2);
               if Ok2 and then Inner.Tag = D.Tag_Sequence then
                  if not Want_Match then
                     return True;
                  elsif Dn_Prefix (Cand_Buf, Cand_Seq, Buf, Inner) then
                     return True;
                  end if;
               end if;
            end if;
         end if;
         Cur := GS.Next;
      end loop;
      return False;
   end Scan_Dir;

   --  Locate the [0] permitted / [1] excluded subtrees of an already-parsed
   --  NameConstraints SEQUENCE.
   procedure Find_Subtrees
     (NC : Byte_Array; NC_Seq : D.Element;
      Perm : out D.Element; Perm_Ok : out Boolean;
      Excl : out D.Element; Excl_Ok : out Boolean)
     with Pre  => Valid_Buffer (NC)
                  and then D.In_Bounds (NC, NC_Seq),
          Post => (if Perm_Ok then D.In_Bounds (NC, Perm))
                  and then (if Excl_Ok then D.In_Bounds (NC, Excl))
   is
      Cur : D.Buf_Pos := NC_Seq.Content_First;
      E   : D.Element;
      Ok  : Boolean;
   begin
      Perm := (others => <>); Excl := (others => <>);
      Perm_Ok := False; Excl_Ok := False;
      while Cur < NC_Seq.Next loop
         pragma Loop_Invariant (Cur <= NC_Seq.Next);
         pragma Loop_Invariant (if Perm_Ok then D.In_Bounds (NC, Perm));
         pragma Loop_Invariant (if Excl_Ok then D.In_Bounds (NC, Excl));
         pragma Loop_Variant (Decreases => NC_Seq.Next - Cur);
         Step (NC, Cur, NC_Seq.Next, E, Ok);
         exit when not Ok;
         if E.Tag = Tag_Perm then
            Perm := E; Perm_Ok := True;
         elsif E.Tag = Tag_Excl then
            Excl := E; Excl_Ok := True;
         end if;
         Cur := E.Next;
      end loop;
   end Find_Subtrees;

   function Subject_Within (NC : Byte_Array; Subject : Byte_Array) return Boolean is
      NC_Seq : constant D.Element := D.Read (NC, 1);
      Subj   : constant D.Element := D.Read (Subject, 1);
      Perm, Excl       : D.Element;
      Perm_Ok, Excl_Ok : Boolean;
   begin
      if not D.Is_OK (NC_Seq) or else NC_Seq.Tag /= D.Tag_Sequence
        or else not D.Is_OK (Subj) or else Subj.Tag /= D.Tag_Sequence
      then
         return True;
      end if;
      Find_Subtrees (NC, NC_Seq, Perm, Perm_Ok, Excl, Excl_Ok);

      if Excl_Ok and then Scan_Dir (NC, Excl, Subject, Subj, True) then
         return False;
      end if;
      if Perm_Ok
        and then Scan_Dir (NC, Perm, Subject, Subj, False)    --  dirName present?
        and then not Scan_Dir (NC, Perm, Subject, Subj, True) --  but no match
      then
         return False;
      end if;
      return True;
   end Subject_Within;

   function Satisfies (NC : Byte_Array; SAN : Byte_Array) return Boolean is
      NC_Seq  : constant D.Element := D.Read (NC, 1);
      SAN_Seq : constant D.Element := D.Read (SAN, 1);
      Perm, Excl       : D.Element;
      Perm_Ok, Excl_Ok : Boolean;
   begin
      if not D.Is_OK (NC_Seq) or else NC_Seq.Tag /= D.Tag_Sequence
        or else not D.Is_OK (SAN_Seq) or else SAN_Seq.Tag /= D.Tag_Sequence
      then
         return True;
      end if;

      --  Locate [0] permitted and [1] excluded subtrees.
      Find_Subtrees (NC, NC_Seq, Perm, Perm_Ok, Excl, Excl_Ok);

      --  Every constrained GeneralName in the SAN must avoid all excluded
      --  subtrees and (if any permitted subtree of its type exists) lie within
      --  some permitted subtree.
      declare
         Cur : D.Buf_Pos := SAN_Seq.Content_First;
         GN  : D.Element;
         Ok  : Boolean;
      begin
         while Cur < SAN_Seq.Next loop
            pragma Loop_Invariant (Cur <= SAN_Seq.Next);
            pragma Loop_Invariant (if Perm_Ok then D.In_Bounds (NC, Perm));
            pragma Loop_Invariant (if Excl_Ok then D.In_Bounds (NC, Excl));
            pragma Loop_Variant (Decreases => SAN_Seq.Next - Cur);
            Step (SAN, Cur, SAN_Seq.Next, GN, Ok);
            exit when not Ok;
            if (GN.Tag = Tag_DNS or else GN.Tag = Tag_Email or else GN.Tag = Tag_IP)
              and then GN.Length > 0
            then
               declare
                  Name : constant Byte_Array :=
                    SAN (GN.Content_First .. GN.Content_First + GN.Length - 1);
               begin
                  if Excl_Ok
                    and then Scan_Subtrees (NC, Excl, GN.Tag, Name, True)
                  then
                     return False;
                  end if;
                  if Perm_Ok
                    and then Scan_Subtrees (NC, Perm, GN.Tag, Name, False)  --  type present?
                    and then not Scan_Subtrees (NC, Perm, GN.Tag, Name, True)  --  but no match
                  then
                     return False;
                  end if;
               end;
            elsif GN.Tag = Tag_Dir and then GN.Length > 0 then
               --  directoryName SAN entry: unwrap the explicit [4] to its Name.
               declare
                  Inner : D.Element;
                  Iok   : Boolean;
               begin
                  Step (SAN, GN.Content_First, GN.Next, Inner, Iok);
                  if Iok and then Inner.Tag = D.Tag_Sequence then
                     if Excl_Ok and then Scan_Dir (NC, Excl, SAN, Inner, True) then
                        return False;
                     end if;
                     if Perm_Ok
                       and then Scan_Dir (NC, Perm, SAN, Inner, False)
                       and then not Scan_Dir (NC, Perm, SAN, Inner, True)
                     then
                        return False;
                     end if;
                  end if;
               end;
            end if;
            Cur := GN.Next;
         end loop;
      end;

      return True;
   end Satisfies;

end SPARK.Certificates.Name_Constraints;
