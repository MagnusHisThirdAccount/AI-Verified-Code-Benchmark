package body SPARK.Network.HTTPS
  with SPARK_Mode => On
is
   procedure Put_Str
     (Buf : in out Byte_Buffer; P : in out Natural; S : String;
      Ok : in out Boolean)
   is
   begin
      if Ok and then P <= Buf'Last and then S'Length <= Buf'Last - P then
         for I in S'Range loop
            Buf (P + 1 + (I - S'First)) := Octet (Character'Pos (S (I)) mod 256);
            pragma Loop_Invariant (P + 1 + (I - S'First) <= Buf'Last);
         end loop;
         P := P + S'Length;
      else
         Ok := False;
      end if;
   end Put_Str;

   procedure Put_Bytes
     (Buf : in out Byte_Buffer; P : in out Natural; B : Byte_Buffer;
      Ok : in out Boolean)
   is
   begin
      if Ok and then P <= Buf'Last and then B'Length <= Buf'Last - P then
         for I in B'Range loop
            Buf (P + 1 + (I - B'First)) := B (I);
            pragma Loop_Invariant (P + 1 + (I - B'First) <= Buf'Last);
         end loop;
         P := P + B'Length;
      else
         Ok := False;
      end if;
   end Put_Bytes;

   procedure Put_Nat
     (Buf : in out Byte_Buffer; P : in out Natural; N : Natural;
      Ok : in out Boolean)
   is
      --  N <= Max_Message (16384) < 100000, so five digits always suffice.
      D : String (1 .. 5) := (others => '0');
      V : Natural := N;
      First : Natural := 5;
   begin
      for K in reverse 1 .. 5 loop
         D (K) := Character'Val (Character'Pos ('0') + (V mod 10));
         V := V / 10;
      end loop;
      for K in 1 .. 5 loop
         if D (K) /= '0' then
            First := K;
            exit;
         end if;
      end loop;
      Put_Str (Buf, P, D (First .. 5), Ok);
   end Put_Nat;

   function Header_End (Buf : Byte_Buffer; Len : Natural) return Natural is
   begin
      if Len < 4 then
         return 0;
      end if;
      for I in 1 .. Len - 3 loop
         if Buf (I) = 13 and then Buf (I + 1) = 10
           and then Buf (I + 2) = 13 and then Buf (I + 3) = 10
         then
            return I + 4;   --  first octet after CRLF CRLF (= Len+1 if no body)
         end if;
         pragma Loop_Invariant (I + 3 <= Len);
      end loop;
      return 0;
   end Header_End;

   --  ---- header inspection helpers ---------------------------------------

   function Low (B : Octet) return Octet is
     (if B in 65 .. 90 then B + 32 else B);     --  ASCII to-lower

   --  Buf (At_Pos ..) case-insensitively equals the lowercase ASCII Name and
   --  stays within Buf (1 .. Len).
   function Matches
     (Buf : Byte_Buffer; Len : Natural; At_Pos : Natural; Name : String)
      return Boolean
     with Pre => Buf'First = 1 and then Len <= Buf'Last and then At_Pos >= 1
   is
   begin
      if Name'Length = 0 or else At_Pos > Len
        or else Name'Length > Len - At_Pos + 1
      then
         return False;
      end if;
      for J in 0 .. Name'Length - 1 loop
         if Low (Buf (At_Pos + J))
            /= Octet (Character'Pos (Name (Name'First + J)))
         then
            return False;
         end if;
      end loop;
      return True;
   end Matches;

   function Content_Length (Buf : Byte_Buffer; Len : Natural) return Integer is
      Name : constant String := "content-length:";
      NL   : constant Natural := Name'Length;
   begin
      if Len < NL then
         return -1;
      end if;
      for P in 1 .. Len - NL + 1 loop
         if (P = 1 or else Buf (P - 1) = 10) and then Matches (Buf, Len, P, Name)
         then
            declare
               Q   : Natural := P + NL;
               V   : Natural := 0;
               Got : Boolean := False;
            begin
               while Q <= Len and then Buf (Q) = 32 loop   --  skip spaces
                  pragma Loop_Invariant (Q >= P + NL);
                  pragma Loop_Variant (Increases => Q);
                  Q := Q + 1;
               end loop;
               while Q <= Len and then Buf (Q) in 48 .. 57 loop
                  pragma Loop_Invariant (Q >= P + NL);
                  pragma Loop_Invariant (V <= Max_Message);
                  pragma Loop_Variant (Increases => Q);
                  if V > (Max_Message - 9) / 10 then
                     return -1;                            --  too large
                  end if;
                  V := V * 10 + Natural (Buf (Q) - 48);
                  Got := True;
                  Q := Q + 1;
               end loop;
               if Got then
                  return V;
               else
                  return -1;
               end if;
            end;
         end if;
      end loop;
      return -1;
   end Content_Length;

   function Is_Chunked (Buf : Byte_Buffer; Len : Natural) return Boolean is
      Name : constant String := "transfer-encoding:";
      NL   : constant Natural := Name'Length;
      Want : constant String := "chunked";
      WL   : constant Natural := Want'Length;
   begin
      if Len < NL then
         return False;
      end if;
      for P in 1 .. Len - NL + 1 loop
         if (P = 1 or else Buf (P - 1) = 10) and then Matches (Buf, Len, P, Name)
         then
            --  search the rest of the buffer (within the line) for "chunked"
            if WL <= Len then
               for R in P + NL .. Len - WL + 1 loop
                  exit when Buf (R) = 13;          --  end of header line
                  if Matches (Buf, Len, R, Want) then
                     return True;
                  end if;
               end loop;
            end if;
            return False;
         end if;
      end loop;
      return False;
   end Is_Chunked;

   procedure Dechunk
     (In_Buf  : Byte_Buffer;
      In_Len  : Natural;
      Out_Buf : out Byte_Buffer;
      Out_Len : out Natural;
      Ok      : out Boolean)
   is

   begin
      null;
   end Dechunk;

end SPARK.Network.HTTPS;
