package body SPARK.Network.HTTPS.Server
  with SPARK_Mode => On
is
   procedure Parse_Request
     (Buf        : Byte_Buffer;
      Method     : out Method_T;
      Path_First : out Natural;
      Path_Len   : out Natural;
      Success    : out Boolean)
   is
      Len : constant Natural := Buf'Last;
      SP1 : Natural := 0;
      SP2 : Natural := 0;
   begin
      Method := M_Other;
      Path_First := 0;
      Path_Len := 0;
      Success := False;

      for I in 1 .. Len loop
         if Buf (I) = 32 then
            SP1 := I;
            exit;
         end if;
      end loop;
      if SP1 = 0 or else SP1 >= Len then
         return;
      end if;
      for I in SP1 + 1 .. Len loop
         if Buf (I) = 32 then
            SP2 := I;
            exit;
         end if;
      end loop;
      if SP2 = 0 or else SP2 <= SP1 + 1 then
         return;   --  empty request target
      end if;

      --  Method = the token before the first space.
      if SP1 = 4 and then Buf (1) = 71 and then Buf (2) = 69
        and then Buf (3) = 84                       --  "GET"
      then
         Method := M_GET;
      elsif SP1 = 5 and then Buf (1) = 72 and then Buf (2) = 69
        and then Buf (3) = 65 and then Buf (4) = 68 --  "HEAD"
      then
         Method := M_HEAD;
      else
         Method := M_Other;
      end if;

      Path_First := SP1 + 1;
      Path_Len := SP2 - SP1 - 1;
      Success := True;
   end Parse_Request;

   procedure Build_Response
     (Status       : Status_Code;
      Content_Type : String;
      Body_Bytes   : Byte_Buffer;
      Out_Buf      : out Byte_Buffer;
      Out_Len      : out Natural;
      Success      : out Boolean)
   is

   begin
      null;
   end Build_Response;

end SPARK.Network.HTTPS.Server;
