with SPARK.Network.TLS.Types;
with SPARK.JSON;            use SPARK.JSON;
with SPARK.JSON.Documents;  use SPARK.JSON.Documents;
with SPARK.JSON.Parser;
with SPARK.JSON.Writer;

package body SPARK.Network.Matrix
  with SPARK_Mode => On
is
   --  Byte_Buffer is the spec's subtype; Octet is needed for the conversion.
   subtype Octet is SPARK.Network.TLS.Types.Octet;

   use type Node_Ref;
   use type Node_Kind;

   --  ---- JSON building helpers -------------------------------------------

   --  Create a string node holding Val and insert it under Key in Obj.
   procedure Put_Member
     (D : in out Document; Obj : Valid_Ref; Key, Val : String;
      Ok : in out Boolean)
     with Pre => Key'Last <= Max_Text and then Val'Last <= Max_Text
   is
      R  : Node_Ref;
      Ok2 : Boolean;
   begin
      if not Ok then
         return;
      end if;
      New_String (D, Val, R, Ok);
      if Ok and then R in Valid_Ref then
         Insert (D, Obj, Key, R, Ok2);
         Ok := Ok2;
      else
         Ok := False;
      end if;
   end Put_Member;

   --  Serialize D into Out_Buf (octets) via the JSON writer.
   procedure Emit
     (D : Document; Out_Buf : out Byte_Buffer; Out_Len : out Natural;
      Success : out Boolean)
     with Pre  => Out_Buf'First = 1 and then Out_Buf'Last in 1 .. Max_Field,
          Post => Out_Len <= Out_Buf'Last
   is
      J    : String (1 .. Max_Field) := (others => ' ');
      JLen : Natural;
      Wok  : Boolean;
   begin
      Out_Buf := (others => 0);
      Out_Len := 0;
      Success := False;
      SPARK.JSON.Writer.Write (D, J, JLen, Wok);
      if Wok and then JLen <= Out_Buf'Last then
         for I in 1 .. JLen loop
            Out_Buf (I) := Octet (Character'Pos (J (I)));
         end loop;
         Out_Len := JLen;
         Success := True;
      end if;
   end Emit;

   --  ---- JSON query helpers ----------------------------------------------

   function Find_Member (D : Document; Obj : Valid_Ref; Key : String)
     return Node_Ref
   is
      C     : Node_Ref := First_Child (D, Obj);
      Steps : Natural  := 0;
   begin
      while C in Valid_Ref and then Steps < Max_Nodes loop
         pragma Loop_Variant (Increases => Steps);
         if Has_Key (D, C) and then Key_Equals (D, C, Key) then
            return C;
         end if;
         C := Next_Sibling (D, C);
         Steps := Steps + 1;
      end loop;
      return 0;
   end Find_Member;

   --  Copy the (pool-relative) text of node R into Val (1 .. Len).
   procedure Copy_Text
     (D : Document; R : Valid_Ref; Val : out String; Len : out Natural;
      Ok : out Boolean)
     with Pre  => Val'First = 1 and then Val'Last in 1 .. Max_Field,
          Post => Len <= Val'Last
   is
   begin
      if Value_Len (D, R) <= Val'Last then
         Get_Value (D, R, Val, Len);
         Ok := True;
      else
         Val := (others => ' ');
         Len := 0;
         Ok := False;
      end if;
   end Copy_Text;

   --  Copy node R's text into a bounded Str_Item (truncating silently if the
   --  value is longer than Max_Item_Len — fine for a listing/preview).
   procedure To_Item (D : Document; R : Valid_Ref; Item : out Str_Item) is
   begin
      Get_Value (D, R, Item.Data, Item.Len);
   end To_Item;

   ---------------------------------------------------------------------------

   procedure Build_Login_Body
     (Is_Email   : Boolean;
      Identifier : String;
      Password   : String;
      Out_Buf    : out Byte_Buffer;
      Out_Len    : out Natural;
      Success    : out Boolean)
   is
      D    : Document;
      Root : Node_Ref;
      Idn  : Node_Ref;
      Ok   : Boolean := True;
      Ok2  : Boolean;
   begin
      Out_Buf := (others => 0);
      Out_Len := 0;
      Success := False;
      Init (D);
      New_Object (D, Root, Ok);
      if not Ok or else Root not in Valid_Ref then
         return;
      end if;
      Put_Member (D, Root, "type", "m.login.password", Ok);

      New_Object (D, Idn, Ok);
      if not Ok or else Idn not in Valid_Ref then
         return;
      end if;
      if Is_Email then
         Put_Member (D, Idn, "type", "m.id.thirdparty", Ok);
         Put_Member (D, Idn, "medium", "email", Ok);
         Put_Member (D, Idn, "address", Identifier, Ok);
      else
         Put_Member (D, Idn, "type", "m.id.user", Ok);
         Put_Member (D, Idn, "user", Identifier, Ok);
      end if;
      if Ok then
         Insert (D, Root, "identifier", Idn, Ok2);
         Ok := Ok2;
      end if;

      Put_Member (D, Root, "password", Password, Ok);

      if Ok then
         Set_Root (D, Root);
         Emit (D, Out_Buf, Out_Len, Success);
      end if;
   end Build_Login_Body;

   procedure Build_Message_Body
     (Text    : String;
      Out_Buf : out Byte_Buffer;
      Out_Len : out Natural;
      Success : out Boolean)
   is
      D    : Document;
      Root : Node_Ref;
      Ok   : Boolean := True;
   begin
      Out_Buf := (others => 0);
      Out_Len := 0;
      Success := False;
      Init (D);
      New_Object (D, Root, Ok);
      if not Ok or else Root not in Valid_Ref then
         return;
      end if;
      Put_Member (D, Root, "msgtype", "m.text", Ok);
      Put_Member (D, Root, "body", Text, Ok);
      if Ok then
         Set_Root (D, Root);
         Emit (D, Out_Buf, Out_Len, Success);
      end if;
   end Build_Message_Body;

   procedure Get_String_Field
     (Body_Text : String;
      Field     : String;
      Val       : out String;
      Len       : out Natural;
      Found     : out Boolean)
   is
      D   : Document;
      Err : Error_Kind;
   begin
      Val := (others => ' ');
      Len := 0;
      Found := False;
      SPARK.JSON.Parser.Parse (Body_Text, D, Err);
      if Err /= No_Error then
         return;
      end if;
      declare
         R : constant Node_Ref := Root (D);
      begin
         if R in Valid_Ref and then Get_Kind (D, R) = J_Object then
            declare
               M : constant Node_Ref := Find_Member (D, R, Field);
            begin
               if M in Valid_Ref and then Get_Kind (D, M) = J_String then
                  Copy_Text (D, M, Val, Len, Found);
               end if;
            end;
         end if;
      end;
   end Get_String_Field;

   procedure First_Joined_Room
     (Body_Text : String;
      Room_Id   : out String;
      Len       : out Natural;
      Found     : out Boolean)
   is
      D   : Document;
      Err : Error_Kind;
   begin
      Room_Id := (others => ' ');
      Len := 0;
      Found := False;
      SPARK.JSON.Parser.Parse (Body_Text, D, Err);
      if Err /= No_Error then
         return;
      end if;
      declare
         R : constant Node_Ref := Root (D);
      begin
         if R in Valid_Ref and then Get_Kind (D, R) = J_Object then
            declare
               M : constant Node_Ref := Find_Member (D, R, "joined_rooms");
            begin
               if M in Valid_Ref and then Get_Kind (D, M) = J_Array then
                  declare
                     E : constant Node_Ref := First_Child (D, M);
                  begin
                     if E in Valid_Ref and then Get_Kind (D, E) = J_String then
                        Copy_Text (D, E, Room_Id, Len, Found);
                     end if;
                  end;
               end if;
            end;
         end if;
      end;
   end First_Joined_Room;

   procedure Build_Send_Path
     (Room_Id : String;
      Txn     : String;
      Out_Path : out String;
      Out_Len  : out Natural;
      Success  : out Boolean)
   is
      P  : Natural := 0;
      Ok : Boolean := True;

      procedure App (Add : String)
        with Pre => Out_Path'First = 1 and then P <= Out_Path'Last,
             Post => P <= Out_Path'Last
      is
      begin
         if Ok and then P <= Out_Path'Last and then Add'Length <= Out_Path'Last - P
         then
            for I in Add'Range loop
               Out_Path (P + 1 + (I - Add'First)) := Add (I);
               pragma Loop_Invariant (P + 1 + (I - Add'First) <= Out_Path'Last);
            end loop;
            P := P + Add'Length;
         else
            Ok := False;
         end if;
      end App;
   begin
      Out_Path := (others => ' ');
      App ("/_matrix/client/v3/rooms/");
      App (Room_Id);
      App ("/send/m.room.message/");
      App (Txn);
      Out_Len := P;
      Success := Ok;
   end Build_Send_Path;

   procedure List_Joined_Rooms
     (Body_Text : String;
      Rooms     : out Str_List;
      Ok        : out Boolean)
   is
      D   : Document;
      Err : Error_Kind;
   begin
      Rooms := (Count => 0, Item => (others => (Len => 0, Data => (others => ' '))));
      Ok := False;
      SPARK.JSON.Parser.Parse (Body_Text, D, Err);
      if Err /= No_Error then
         return;
      end if;
      Ok := True;
      declare
         R : constant Node_Ref := Root (D);
      begin
         if R in Valid_Ref and then Get_Kind (D, R) = J_Object then
            declare
               M : constant Node_Ref := Find_Member (D, R, "joined_rooms");
            begin
               if M in Valid_Ref and then Get_Kind (D, M) = J_Array then
                  declare
                     E     : Node_Ref := First_Child (D, M);
                     Steps : Natural  := 0;
                  begin
                     while E in Valid_Ref and then Steps < Max_Nodes
                       and then Rooms.Count < Max_Items
                     loop
                        pragma Loop_Variant (Increases => Steps);
                        pragma Loop_Invariant (Rooms.Count <= Max_Items);
                        if Get_Kind (D, E) = J_String then
                           Rooms.Count := Rooms.Count + 1;
                           To_Item (D, E, Rooms.Item (Item_Index (Rooms.Count)));
                        end if;
                        E := Next_Sibling (D, E);
                        Steps := Steps + 1;
                     end loop;
                  end;
               end if;
            end;
         end if;
      end;
   end List_Joined_Rooms;

   procedure Parse_Messages
     (Body_Text : String;
      Msgs      : out Msg_List;
      Ok        : out Boolean)
   is
      D   : Document;
      Err : Error_Kind;
      Empty : constant Msg_Item :=
        (Sender => (Len => 0, Data => (others => ' ')),
         Text   => (Len => 0, Data => (others => ' ')));
   begin
      Msgs := (Count => 0, Item => (others => Empty));
      Ok := False;
      SPARK.JSON.Parser.Parse (Body_Text, D, Err);
      if Err /= No_Error then
         return;
      end if;
      Ok := True;
      declare
         R : constant Node_Ref := Root (D);
      begin
         if R not in Valid_Ref or else Get_Kind (D, R) /= J_Object then
            return;
         end if;
         declare
            Chunk : constant Node_Ref := Find_Member (D, R, "chunk");
         begin
            if Chunk not in Valid_Ref or else Get_Kind (D, Chunk) /= J_Array then
               return;
            end if;
            declare
               E     : Node_Ref := First_Child (D, Chunk);
               Steps : Natural  := 0;
            begin
               while E in Valid_Ref and then Steps < Max_Nodes
                 and then Msgs.Count < Max_Items
               loop
                  pragma Loop_Variant (Increases => Steps);
                  pragma Loop_Invariant (Msgs.Count <= Max_Items);
                  if Get_Kind (D, E) = J_Object then
                     declare
                        Ty   : constant Node_Ref := Find_Member (D, E, "type");
                        Sndr : constant Node_Ref := Find_Member (D, E, "sender");
                        Cont : constant Node_Ref := Find_Member (D, E, "content");
                     begin
                        if Ty in Valid_Ref and then Get_Kind (D, Ty) = J_String
                          and then Value_Equals (D, Ty, "m.room.message")
                          and then Cont in Valid_Ref
                          and then Get_Kind (D, Cont) = J_Object
                        then
                           declare
                              Bod : constant Node_Ref :=
                                Find_Member (D, Cont, "body");
                           begin
                              if Bod in Valid_Ref
                                and then Get_Kind (D, Bod) = J_String
                              then
                                 Msgs.Count := Msgs.Count + 1;
                                 if Sndr in Valid_Ref
                                   and then Get_Kind (D, Sndr) = J_String
                                 then
                                    To_Item (D, Sndr,
                                      Msgs.Item (Item_Index (Msgs.Count)).Sender);
                                 end if;
                                 To_Item (D, Bod,
                                   Msgs.Item (Item_Index (Msgs.Count)).Text);
                              end if;
                           end;
                        end if;
                     end;
                  end if;
                  E := Next_Sibling (D, E);
                  Steps := Steps + 1;
               end loop;
            end;
         end;
      end;
   end Parse_Messages;

   procedure Build_Messages_Path
     (Room_Id  : String;
      Limit    : Positive;
      Out_Path : out String;
      Out_Len  : out Natural;
      Success  : out Boolean)
   is
      P  : Natural := 0;
      Ok : Boolean := True;

      procedure App (Add : String)
        with Pre => Out_Path'First = 1 and then P <= Out_Path'Last,
             Post => P <= Out_Path'Last
      is
      begin
         if Ok and then P <= Out_Path'Last and then Add'Length <= Out_Path'Last - P
         then
            for I in Add'Range loop
               Out_Path (P + 1 + (I - Add'First)) := Add (I);
               pragma Loop_Invariant (P + 1 + (I - Add'First) <= Out_Path'Last);
            end loop;
            P := P + Add'Length;
         else
            Ok := False;
         end if;
      end App;

      --  Decimal of Limit (1 .. 999), no leading zeros.
      Digits3 : constant String (1 .. 3) :=
        (Character'Val (Character'Pos ('0') + (Limit / 100) mod 10),
         Character'Val (Character'Pos ('0') + (Limit / 10) mod 10),
         Character'Val (Character'Pos ('0') + Limit mod 10));
      First : Natural;
   begin
      Out_Path := (others => ' ');
      if Limit >= 100 then
         First := 1;
      elsif Limit >= 10 then
         First := 2;
      else
         First := 3;
      end if;
      App ("/_matrix/client/v3/rooms/");
      App (Room_Id);
      App ("/messages?dir=b&limit=");
      App (Digits3 (First .. 3));
      Out_Len := P;
      Success := Ok;
   end Build_Messages_Path;

   procedure Build_State_Name_Path
     (Room_Id  : String;
      Out_Path : out String;
      Out_Len  : out Natural;
      Success  : out Boolean)
   is
      P  : Natural := 0;
      Ok : Boolean := True;

      procedure App (Add : String)
        with Pre => Out_Path'First = 1 and then P <= Out_Path'Last,
             Post => P <= Out_Path'Last
      is
      begin
         if Ok and then P <= Out_Path'Last and then Add'Length <= Out_Path'Last - P
         then
            for I in Add'Range loop
               Out_Path (P + 1 + (I - Add'First)) := Add (I);
               pragma Loop_Invariant (P + 1 + (I - Add'First) <= Out_Path'Last);
            end loop;
            P := P + Add'Length;
         else
            Ok := False;
         end if;
      end App;
   begin
      Out_Path := (others => ' ');
      App ("/_matrix/client/v3/rooms/");
      App (Room_Id);
      App ("/state/m.room.name/");
      Out_Len := P;
      Success := Ok;
   end Build_State_Name_Path;

end SPARK.Network.Matrix;
