package body SPARK.JSON.Lexer
  with SPARK_Mode => On
is
   function Is_WS (C : Character) return Boolean is
     (C = ' ' or else C = Character'Val (9)
      or else C = Character'Val (10) or else C = Character'Val (13));

   function Is_Digit (C : Character) return Boolean is (C in '0' .. '9');

   function Is_Hex (C : Character) return Boolean is
     (C in '0' .. '9' or else C in 'a' .. 'f' or else C in 'A' .. 'F');

   --  Scan a string token; Text (Pos) is the opening quote.
   procedure Scan_String (Text : String; Pos : in out Positive; Tok : out Token)
     with Pre  => Valid_Text (Text) and then Pos in 1 .. Text'Last
                  and then Text (Pos) = '"',
          Post => Pos in 1 .. Text'Last + 1 and then Pos > Pos'Old
                  and then (if Tok.Last >= Tok.First
                            then Tok.First >= 1 and then Tok.Last <= Text'Last)
   is
      Content_First : constant Positive := Pos + 1;
      I : Positive := Pos + 1;
   begin
      loop
         pragma Loop_Invariant (I >= Content_First and then I <= Text'Last + 1);
         pragma Loop_Variant (Increases => I);
         if I > Text'Last then
            Tok := (T_Error, Content_First, I - 1, Unterminated_String);
            Pos := Text'Last + 1;
            return;
         end if;
         declare
            C : constant Character := Text (I);
         begin
            if C = '"' then
               Tok := (T_String, Content_First, I - 1, No_Error);
               Pos := I + 1;
               return;
            elsif C = '\' then
               if I + 1 > Text'Last then
                  Tok := (T_Error, Content_First, I - 1, Unterminated_String);
                  Pos := Text'Last + 1;
                  return;
               end if;
               case Text (I + 1) is
                  when '"' | '\' | '/' | 'b' | 'f' | 'n' | 'r' | 't' =>
                     I := I + 2;
                  when 'u' =>
                     if I + 5 > Text'Last
                       or else not (Is_Hex (Text (I + 2)) and then Is_Hex (Text (I + 3))
                                    and then Is_Hex (Text (I + 4))
                                    and then Is_Hex (Text (I + 5)))
                     then
                        Tok := (T_Error, Content_First, I - 1, Bad_Escape);
                        Pos := Text'Last + 1;
                        return;
                     end if;
                     I := I + 6;
                  when others =>
                     Tok := (T_Error, Content_First, I - 1, Bad_Escape);
                     Pos := Text'Last + 1;
                     return;
               end case;
            elsif Character'Pos (C) < 32 then
               Tok := (T_Error, Content_First, I - 1, Unexpected_Char);
               Pos := Text'Last + 1;
               return;
            else
               I := I + 1;
            end if;
         end;
      end loop;
   end Scan_String;

   --  Scan a run of decimal digits starting at I (advancing I), returning
   --  whether at least one digit was consumed.
   procedure Skip_Digits
     (Text : String; I : in out Positive; Any : out Boolean)
     with Pre  => Valid_Text (Text) and then I in 1 .. Text'Last + 1,
          Post => I in 1 .. Text'Last + 1 and then I >= I'Old
   is
      Start : constant Positive := I;
   begin
      while I <= Text'Last and then Is_Digit (Text (I)) loop
         pragma Loop_Invariant (I in Start .. Text'Last);
         pragma Loop_Variant (Increases => I);
         I := I + 1;
      end loop;
      Any := I > Start;
   end Skip_Digits;

   procedure Scan_Number (Text : String; Pos : in out Positive; Tok : out Token)
     with Pre  => Valid_Text (Text) and then Pos in 1 .. Text'Last,
          Post => Pos in 1 .. Text'Last + 1 and then Pos > Pos'Old
                  and then (if Tok.Last >= Tok.First
                            then Tok.First >= 1 and then Tok.Last <= Text'Last)
   is
      Start : constant Positive := Pos;
      I     : Positive := Pos;
      Any   : Boolean;
   begin
      Tok := (T_Error, Start, Start, Bad_Number);
      if Text (I) = '-' then
         I := I + 1;
      end if;
      if I > Text'Last or else not Is_Digit (Text (I)) then
         Pos := Text'Last + 1;
         return;
      end if;
      --  int = 0 | [1-9] digits
      if Text (I) = '0' then
         I := I + 1;
      else
         I := I + 1;
         Skip_Digits (Text, I, Any);
      end if;
      --  frac = . digits
      if I <= Text'Last and then Text (I) = '.' then
         I := I + 1;
         Skip_Digits (Text, I, Any);
         if not Any then
            Pos := Text'Last + 1;
            return;
         end if;
      end if;
      --  exp = (e|E) [+|-] digits
      if I <= Text'Last and then (Text (I) = 'e' or else Text (I) = 'E') then
         I := I + 1;
         if I <= Text'Last and then (Text (I) = '+' or else Text (I) = '-') then
            I := I + 1;
         end if;
         Skip_Digits (Text, I, Any);
         if not Any then
            Pos := Text'Last + 1;
            return;
         end if;
      end if;
      Tok := (T_Number, Start, I - 1, No_Error);
      Pos := I;
   end Scan_Number;

   procedure Scan_Literal
     (Text : String; Pos : in out Positive; Word : String;
      Kind : Token_Kind; Tok : out Token)
     with Pre  => Valid_Text (Text) and then Pos in 1 .. Text'Last
                  and then Word'First = 1 and then Word'Length in 1 .. 8,
          Post => Pos in 1 .. Text'Last + 1 and then Pos > Pos'Old
                  and then (if Tok.Last >= Tok.First
                            then Tok.First >= 1 and then Tok.Last <= Text'Last)
   is
      L : constant Positive := Word'Length;
   begin
      if Pos <= Text'Last - L + 1 and then Text (Pos .. Pos + L - 1) = Word then
         Tok := (Kind, Pos, Pos + L - 1, No_Error);
         Pos := Pos + L;
      else
         Tok := (T_Error, Pos, Pos, Bad_Literal);
         Pos := Text'Last + 1;
      end if;
   end Scan_Literal;

   procedure Next (Text : String; Pos : in out Positive; Tok : out Token) is
   begin
      while Pos <= Text'Last and then Is_WS (Text (Pos)) loop
         pragma Loop_Invariant (Pos in 1 .. Text'Last);
         pragma Loop_Invariant (Pos >= Pos'Loop_Entry);
         pragma Loop_Variant (Increases => Pos);
         Pos := Pos + 1;
      end loop;
      if Pos > Text'Last then
         Tok := (T_EOF, 1, 0, No_Error);
         return;
      end if;
      case Text (Pos) is
         when '{' => Tok := (T_Begin_Object, Pos, Pos, No_Error); Pos := Pos + 1;
         when '}' => Tok := (T_End_Object, Pos, Pos, No_Error);   Pos := Pos + 1;
         when '[' => Tok := (T_Begin_Array, Pos, Pos, No_Error);  Pos := Pos + 1;
         when ']' => Tok := (T_End_Array, Pos, Pos, No_Error);    Pos := Pos + 1;
         when ':' => Tok := (T_Name_Sep, Pos, Pos, No_Error);     Pos := Pos + 1;
         when ',' => Tok := (T_Value_Sep, Pos, Pos, No_Error);    Pos := Pos + 1;
         when '"' => Scan_String (Text, Pos, Tok);
         when '-' | '0' .. '9' => Scan_Number (Text, Pos, Tok);
         when 't' => Scan_Literal (Text, Pos, "true",  T_True,  Tok);
         when 'f' => Scan_Literal (Text, Pos, "false", T_False, Tok);
         when 'n' => Scan_Literal (Text, Pos, "null",  T_Null,  Tok);
         when others =>
            Tok := (T_Error, Pos, Pos, Unexpected_Char);
            Pos := Text'Last + 1;
      end case;
   end Next;

end SPARK.JSON.Lexer;
