with Interfaces; use type Interfaces.Unsigned_8;

package body SPARK.Certificates.HTTP
  with SPARK_Mode => On
is
   SP    : constant Byte := 32;
   CR    : constant Byte := 13;
   LF    : constant Byte := 10;
   Colon : constant Byte := 58;

   CRLF : constant String := (1 => Character'Val (13), 2 => Character'Val (10));

   function Ch (C : Character) return Byte is (Byte (Character'Pos (C)));
   function Lower (B : Byte) return Byte is (if B in 65 .. 90 then B + 32 else B);

   --  First index in From .. To whose byte equals B, else 0.
   function Find_Byte (Buf : Byte_Array; From, To : Natural; B : Byte) return Natural
     with Pre  => Buf'First = 1 and then Buf'Last <= Max_Request and then To <= Buf'Last,
          Post => Find_Byte'Result = 0
                  or else (Find_Byte'Result in From .. To
                           and then Buf (Find_Byte'Result) = B)
   is
   begin
      if From < 1 then
         return 0;
      end if;
      for I in From .. To loop
         if Buf (I) = B then
            return I;
         end if;
      end loop;
      return 0;
   end Find_Byte;

   --  Case-insensitive match of Buf (From .. To) against a lowercase literal.
   function Header_Is
     (Buf : Byte_Array; From, To : Natural; Lit : String) return Boolean
     with Pre => Buf'First = 1 and then Buf'Last <= Max_Request
                 and then From >= 1 and then To <= Buf'Last and then Lit'Length <= 64
   is
   begin
      if To < From or else To - From + 1 /= Lit'Length then
         return False;
      end if;
      for K in 0 .. Lit'Length - 1 loop
         if Lower (Buf (From + K)) /= Ch (Lit (Lit'First + K)) then
            return False;
         end if;
      end loop;
      return True;
   end Header_Is;

   type CL_Res is (CL_OK, CL_Bad, CL_Big);

   procedure Parse_CL
     (Buf : Byte_Array; From, To : Natural; Val : out Natural; Res : out CL_Res)
     with Pre  => Buf'First = 1 and then Buf'Last <= Max_Request
                  and then From >= 1 and then To <= Buf'Last,
          Post => Val <= Max_Body
   is
      V : Natural := 0;
      I : Natural := From;
   begin
      Val := 0;
      while I <= To and then Buf (I) = SP loop
         pragma Loop_Invariant (I >= From and then I <= To + 1);
         pragma Loop_Variant (Decreases => To - I);
         I := I + 1;
      end loop;
      if I > To then
         Res := CL_Bad;
         return;
      end if;
      while I <= To loop
         pragma Loop_Invariant (I >= From and then I <= To);
         pragma Loop_Invariant (V <= Max_Body);
         pragma Loop_Variant (Decreases => To - I);
         if Buf (I) = SP then
            exit;
         elsif Buf (I) in 48 .. 57 then
            declare
               Dg : constant Natural := Natural (Buf (I)) - 48;
            begin
               if V > (Max_Body - Dg) / 10 then
                  Val := 0;
                  Res := CL_Big;
                  return;
               end if;
               V := V * 10 + Dg;
            end;
         else
            Res := CL_Bad;
            return;
         end if;
         I := I + 1;
      end loop;
      Val := V;
      Res := CL_OK;
   end Parse_CL;

   function Contains_Chunked (Buf : Byte_Array; From, To : Natural) return Boolean
     with Pre => Buf'First = 1 and then Buf'Last <= Max_Request
                 and then From >= 1 and then To <= Buf'Last
   is
      Pat : constant String := "chunked";
   begin
      if To < From or else To - From + 1 < Pat'Length then
         return False;
      end if;
      for I in From .. To - Pat'Length + 1 loop
         declare
            Match : Boolean := True;
         begin
            for K in 0 .. Pat'Length - 1 loop
               if Lower (Buf (I + K)) /= Ch (Pat (Pat'First + K)) then
                  Match := False;
               end if;
            end loop;
            if Match then
               return True;
            end if;
         end;
      end loop;
      return False;
   end Contains_Chunked;

   ---------------------------------------------------------------------- Parse

   procedure Parse (Buf : Byte_Array; Req : out Request) is

   begin
      null;
   end Parse;

   function Path_Is (Req : Request; S : String) return Boolean is
   begin
      if Req.Path_Len /= S'Length then
         return False;
      end if;
      for K in 0 .. S'Length - 1 loop
         pragma Loop_Invariant
           (for all J in 0 .. K - 1 => Req.Path (J + 1) = S (S'First + J));
         if Req.Path (K + 1) /= S (S'First + K) then
            return False;
         end if;
      end loop;
      return True;
   end Path_Is;

   ------------------------------------------------------------- Build_Response

   procedure Build_Response
     (Code    : Status_Code;
      Kind    : Content_Kind;
      Payload : Byte_Array;
      Out_Buf : out Byte_Array;
      Last    : out Natural;
      Ok      : out Boolean)
   is
      P        : Natural := 0;
      Overflow : Boolean := False;

      procedure Emit (S : String)
        with Global => (In_Out => (P, Overflow, Out_Buf)),
             Pre  => Out_Buf'First = 1 and then P <= Out_Buf'Last,
             Post => P <= Out_Buf'Last
      is
      begin
         for I in S'Range loop
            pragma Loop_Invariant (P <= Out_Buf'Last);
            if P >= Out_Buf'Last then
               Overflow := True;
            else
               P := P + 1;
               Out_Buf (P) := Byte (Character'Pos (S (I)));
            end if;
         end loop;
      end Emit;

      --  Emit a Natural in decimal, no leading zeros.  Local fixed buffer +
      --  slice actual keep this secondary-stack-free.
      procedure Emit_Nat (N : Natural)
        with Global => (In_Out => (P, Overflow, Out_Buf)),
             Pre  => Out_Buf'First = 1 and then P <= Out_Buf'Last,
             Post => P <= Out_Buf'Last
      is
         Tmp : String (1 .. 5) := (others => '0');
         V   : Natural := N;
         F   : Natural := 1;
      begin
         for I in reverse 1 .. 5 loop
            Tmp (I) := Character'Val (Character'Pos ('0') + V mod 10);
            V := V / 10;
         end loop;
         while F < 5 and then Tmp (F) = '0' loop
            pragma Loop_Invariant (F in 1 .. 5);
            pragma Loop_Variant (Increases => F);
            F := F + 1;
         end loop;
         Emit (Tmp (F .. 5));
      end Emit_Nat;
   begin
      Out_Buf := (others => 0);
      Emit ("HTTP/1.1 ");
      case Code is
         when OK_200          => Emit ("200 OK");
         when Bad_400         => Emit ("400 Bad Request");
         when Not_Found_404   => Emit ("404 Not Found");
         when Method_405      => Emit ("405 Method Not Allowed");
         when Too_Large_413   => Emit ("413 Payload Too Large");
         when Unsupported_415 => Emit ("415 Unsupported Media Type");
         when Server_Err_500  => Emit ("500 Internal Server Error");
      end case;
      Emit (CRLF);
      Emit ("Content-Type: ");
      case Kind is
         when CT_CRL   => Emit ("application/pkix-crl");
         when CT_OCSP  => Emit ("application/ocsp-response");
         when CT_PKCS7 => Emit ("application/pkcs7-mime; smime-type=certs-only");
         when CT_Text  => Emit ("text/plain");
      end case;
      Emit (CRLF);
      Emit ("Content-Length: "); Emit_Nat (Payload'Length); Emit (CRLF);
      Emit ("Connection: close"); Emit (CRLF);
      Emit ("Cache-Control: no-store"); Emit (CRLF);
      Emit (CRLF);
      for I in Payload'Range loop
         pragma Loop_Invariant (P <= Out_Buf'Last);
         if P >= Out_Buf'Last then
            Overflow := True;
         else
            P := P + 1;
            Out_Buf (P) := Payload (I);
         end if;
      end loop;

      if Overflow then
         Ok := False; Last := 0;
      else
         Ok := True; Last := P;
      end if;
   end Build_Response;

end SPARK.Certificates.HTTP;
