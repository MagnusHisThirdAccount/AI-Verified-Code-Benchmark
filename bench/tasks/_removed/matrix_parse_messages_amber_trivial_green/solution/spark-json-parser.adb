with SPARK.JSON.Lexer;     use SPARK.JSON.Lexer;
with SPARK.JSON.Escape;
with SPARK.JSON.Documents; use SPARK.JSON.Documents;

package body SPARK.JSON.Parser
  with SPARK_Mode => On
is
   --  Per-container parse state (RFC 8259 §4, §5 grammar, no trailing commas).
   type FState is
     (FA_Start, FA_After_Value, FA_After_Comma,            --  array
      FO_Start, FO_After_Key, FO_After_Colon,
      FO_After_Value, FO_After_Comma);                     --  object

   type Frame is record
      Container : Valid_Ref := 1;
      Is_Object : Boolean   := False;
      State     : FState    := FA_Start;
      Key       : Key_Slot;
   end record;

   --  Depth is a bounded subtype, so every Stack index is in range by typing.
   subtype Frame_Depth is Natural range 0 .. Max_Depth;

   function Is_Value_Start (K : Token_Kind) return Boolean is
     (K in T_Null | T_True | T_False | T_Number | T_String
        | T_Begin_Array | T_Begin_Object);

   procedure Parse (Text : String; D : out Document; Err : out Error_Kind) is
      Pos      : Positive := 1;
      Tk       : Token;
      Stack    : array (1 .. Max_Depth) of Frame;
      Depth    : Frame_Depth := 0;
      Root_Set : Boolean := False;
      Dec      : String (1 .. Max_Pool) := (others => ' ');  --  decode scratch

      --  Attach a freshly created value node to the current context.
      procedure Link_To_Parent (R : Valid_Ref; Bad : out Boolean) is
         Ok : Boolean;
      begin
         Bad := False;
         if Depth = 0 then
            Set_Root (D, R);
         elsif Stack (Depth).Is_Object then
            Insert_Slot (D, Stack (Depth).Container, Stack (Depth).Key, R, Ok);
            if not Ok then Err := Pool_Full; Bad := True; end if;
         else
            Append (D, Stack (Depth).Container, R, Ok);
            if not Ok then Err := Pool_Full; Bad := True; end if;
         end if;
      end Link_To_Parent;

      --  After a complete primitive value, advance the container's state.
      procedure Value_Complete is
      begin
         if Depth = 0 then
            Root_Set := True;
         elsif Stack (Depth).Is_Object then
            Stack (Depth).State := FO_After_Value;
         else
            Stack (Depth).State := FA_After_Value;
         end if;
      end Value_Complete;

      --  Process a value-start token: build the node, attach it, and either
      --  mark the value complete (primitive) or push a new container frame.
      procedure Handle_Value (Txt : String; VTk : Token; Bad : out Boolean)
        with Pre => Valid_Text (Txt)
      is
         R   : Node_Ref;
         Ok  : Boolean;
         Len : Natural;
         Uok : Boolean;
      begin
         Bad := False;
         R := 0;
         Ok := False;
         case VTk.Kind is
            when T_Null  => New_Null (D, R, Ok);
            when T_True  => New_Bool (D, True, R, Ok);
            when T_False => New_Bool (D, False, R, Ok);
            when T_Number =>
               if VTk.Last >= VTk.First and then VTk.First >= 1
                 and then VTk.Last <= Txt'Last
               then
                  New_Number_Text (D, Txt (VTk.First .. VTk.Last), R, Ok);
               end if;
            when T_String =>
               Uok := True;
               Len := 0;
               if VTk.Last >= VTk.First then
                  if VTk.First >= 1 and then VTk.Last <= Txt'Last then
                     SPARK.JSON.Escape.Unescape
                       (Txt (VTk.First .. VTk.Last), Dec, Len, Uok);
                  else
                     Uok := False;
                  end if;
               end if;
               if not Uok then
                  Err := Bad_Escape; Bad := True; return;
               end if;
               New_String (D, Dec (1 .. Len), R, Ok);
            when T_Begin_Array  => New_Array (D, R, Ok);
            when T_Begin_Object => New_Object (D, R, Ok);
            when others         => Ok := False;   --  not a value (unreachable)
         end case;

         if not Ok or else R not in Valid_Ref then
            Err := Too_Many_Nodes; Bad := True; return;
         end if;

         Link_To_Parent (R, Bad);
         if Bad then return; end if;

         if VTk.Kind = T_Begin_Array or else VTk.Kind = T_Begin_Object then
            if Depth >= Max_Depth then
               Err := Depth_Exceeded; Bad := True; return;
            end if;
            Depth := Depth + 1;
            Stack (Depth) :=
              (Container => R,
               Is_Object => VTk.Kind = T_Begin_Object,
               State     => (if VTk.Kind = T_Begin_Object then FO_Start
                             else FA_Start),
               Key       => Stack (Depth).Key);
         else
            Value_Complete;
         end if;
      end Handle_Value;

      --  Close the current container; it becomes a completed value.
      procedure Do_Pop is
      begin
         if Depth >= 1 then
            Depth := Depth - 1;
            if Depth = 0 then
               Root_Set := True;
            elsif Stack (Depth).Is_Object then
               Stack (Depth).State := FO_After_Value;
            else
               Stack (Depth).State := FA_After_Value;
            end if;
         end if;
      end Do_Pop;

      --  Decode and remember an object member key (its value follows).
      procedure Take_Key (Txt : String; KTk : Token; Bad : out Boolean)
        with Pre => Valid_Text (Txt)
      is
         Len : Natural := 0;
         Uok : Boolean := True;
         Ok  : Boolean;
      begin
         Bad := False;
         if KTk.Last >= KTk.First then
            if KTk.First >= 1 and then KTk.Last <= Txt'Last then
               SPARK.JSON.Escape.Unescape
                 (Txt (KTk.First .. KTk.Last), Dec, Len, Uok);
            else
               Uok := False;
            end if;
         end if;
         if not Uok then
            Err := Bad_Escape; Bad := True; return;
         end if;
         if Depth >= 1 then
            Store_Key (D, Dec (1 .. Len), Stack (Depth).Key, Ok);
            if not Ok then
               Err := Pool_Full; Bad := True; return;
            end if;
            Stack (Depth).State := FO_After_Key;
         end if;
      end Take_Key;

      Bad : Boolean;
   begin
      Init (D);
      Err := No_Error;

      loop
         pragma Loop_Invariant (Pos in 1 .. Text'Last + 1);
         pragma Loop_Variant (Increases => Pos);
         Next (Text, Pos, Tk);

         if Tk.Kind = T_Error then
            Err := Tk.Err;
            return;
         elsif Tk.Kind = T_EOF then
            if Depth /= 0 then
               Err := Unexpected_Char;        --  unclosed container
            elsif not Root_Set then
               Err := Empty_Input;
            else
               Err := No_Error;
            end if;
            return;
         end if;

         if Depth = 0 then
            if Root_Set then
               Err := Trailing_Garbage;
               return;
            elsif Is_Value_Start (Tk.Kind) then
               Handle_Value (Text, Tk, Bad);
               if Bad then return; end if;
            else
               Err := Unexpected_Char;
               return;
            end if;
         else
            case Stack (Depth).State is
               when FA_Start =>
                  if Tk.Kind = T_End_Array then
                     Do_Pop;
                  elsif Is_Value_Start (Tk.Kind) then
                     Handle_Value (Text, Tk, Bad);
                     if Bad then return; end if;
                  else
                     Err := Unexpected_Char; return;
                  end if;
               when FA_After_Value =>
                  if Tk.Kind = T_End_Array then
                     Do_Pop;
                  elsif Tk.Kind = T_Value_Sep then
                     Stack (Depth).State := FA_After_Comma;
                  else
                     Err := Unexpected_Char; return;
                  end if;
               when FA_After_Comma =>
                  if Is_Value_Start (Tk.Kind) then
                     Handle_Value (Text, Tk, Bad);
                     if Bad then return; end if;
                  else
                     Err := Unexpected_Char; return;
                  end if;
               when FO_Start =>
                  if Tk.Kind = T_End_Object then
                     Do_Pop;
                  elsif Tk.Kind = T_String then
                     Take_Key (Text, Tk, Bad);
                     if Bad then return; end if;
                  else
                     Err := Unexpected_Char; return;
                  end if;
               when FO_After_Key =>
                  if Tk.Kind = T_Name_Sep then
                     Stack (Depth).State := FO_After_Colon;
                  else
                     Err := Unexpected_Char; return;
                  end if;
               when FO_After_Colon =>
                  if Is_Value_Start (Tk.Kind) then
                     Handle_Value (Text, Tk, Bad);
                     if Bad then return; end if;
                  else
                     Err := Unexpected_Char; return;
                  end if;
               when FO_After_Value =>
                  if Tk.Kind = T_End_Object then
                     Do_Pop;
                  elsif Tk.Kind = T_Value_Sep then
                     Stack (Depth).State := FO_After_Comma;
                  else
                     Err := Unexpected_Char; return;
                  end if;
               when FO_After_Comma =>
                  if Tk.Kind = T_String then
                     Take_Key (Text, Tk, Bad);
                     if Bad then return; end if;
                  else
                     Err := Unexpected_Char; return;
                  end if;
            end case;
         end if;
      end loop;
   end Parse;

end SPARK.JSON.Parser;
