package body SPARK.JSON.Documents
  with SPARK_Mode => On
is
   Empty_Node : constant Node :=
     (Kind => J_Null, Bool => False, T_First => 1, T_Last => 0,
      K_First => 1, K_Last => 0, First_Child => 0, Last_Child => 0,
      Next_Sib => 0);

   procedure Init (D : out Document) is
   begin
      D := (N => (others => Empty_Node), Count => 0,
            Pool => (others => ' '), Pool_Len => 0, Root_Ref => 0);
   end Init;

   --  Allocate a fresh default node.
   procedure Alloc (D : in out Document; R : out Node_Ref; Ok : out Boolean)
     with Global => null,
          Post => (if Ok then R in Valid_Ref)
   is
   begin
      if D.Count < Max_Nodes then
         D.Count := D.Count + 1;
         R := D.Count;
         D.N (R) := Empty_Node;
         Ok := True;
      else
         R := 0;
         Ok := False;
      end if;
   end Alloc;

   --  Copy S into the pool, returning its span (empty span if S is empty).
   procedure Pool_Put
     (D : in out Document; S : String;
      First : out Pool_Index; Last : out Pool_Bound; Ok : out Boolean)
     with Global => null, Pre => S'Last <= Max_Text
   is
   begin
      if S'Length = 0 then
         First := 1; Last := 0; Ok := True;
         return;
      end if;
      if S'Length <= Max_Pool - D.Pool_Len then
         First := D.Pool_Len + 1;
         for K in 1 .. S'Length loop
            pragma Loop_Invariant (D.Pool_Len = D.Pool_Len'Loop_Entry);
            D.Pool (D.Pool_Len + K) := S (S'First + (K - 1));
         end loop;
         D.Pool_Len := D.Pool_Len + S'Length;
         Last := D.Pool_Len;
         Ok := True;
      else
         First := 1; Last := 0; Ok := False;
      end if;
   end Pool_Put;

   --  Link Child as the last child of container Parent.
   procedure Link_Child (D : in out Document; Parent, Child : Valid_Ref)
     with Global => null
   is
   begin
      if D.N (Parent).First_Child = 0 then
         D.N (Parent).First_Child := Child;
      elsif D.N (Parent).Last_Child in Valid_Ref then
         D.N (D.N (Parent).Last_Child).Next_Sib := Child;
      end if;
      D.N (Parent).Last_Child := Child;
   end Link_Child;

   ---------------------------------------------------------------------------

   procedure New_Null (D : in out Document; R : out Node_Ref; Ok : out Boolean) is
   begin
      Alloc (D, R, Ok);
      if Ok then
         D.N (R).Kind := J_Null;
      end if;
   end New_Null;

   procedure New_Bool (D : in out Document; B : Boolean;
                       R : out Node_Ref; Ok : out Boolean) is
   begin
      Alloc (D, R, Ok);
      if Ok then
         D.N (R).Kind := J_Bool;
         D.N (R).Bool := B;
      end if;
   end New_Bool;

   procedure Store_Text
     (D : in out Document; Txt : String; R : out Node_Ref; Ok : out Boolean)
     with Global => null, Pre => Txt'Last <= Max_Text,
          Post => (if Ok then R in Valid_Ref)
   is
      F   : Pool_Index;
      L   : Pool_Bound;
      POk : Boolean;
   begin
      Pool_Put (D, Txt, F, L, POk);
      if not POk then
         R := 0; Ok := False;
         return;
      end if;
      Alloc (D, R, Ok);
      if Ok then
         D.N (R).Kind    := J_Number;   --  caller resets Kind for strings
         D.N (R).T_First := F;
         D.N (R).T_Last  := L;
      end if;
   end Store_Text;

   procedure New_Integer (D : in out Document; V : Int64;
                          R : out Node_Ref; Ok : out Boolean)
   is
      Buf  : String (1 .. Numbers.Max_Digits);
      Last : Natural;
   begin
      Numbers.Format (V, Buf, Last);
      Store_Text (D, Buf (1 .. Last), R, Ok);
   end New_Integer;

   procedure New_Number_Text (D : in out Document; Lexeme : String;
                              R : out Node_Ref; Ok : out Boolean) is
   begin
      Store_Text (D, Lexeme, R, Ok);
   end New_Number_Text;

   procedure New_String (D : in out Document; S : String;
                         R : out Node_Ref; Ok : out Boolean) is
   begin
      Store_Text (D, S, R, Ok);
      if Ok then
         D.N (R).Kind := J_String;
      end if;
   end New_String;

   procedure New_Array (D : in out Document; R : out Node_Ref; Ok : out Boolean) is
   begin
      Alloc (D, R, Ok);
      if Ok then
         D.N (R).Kind := J_Array;
      end if;
   end New_Array;

   procedure New_Object (D : in out Document; R : out Node_Ref; Ok : out Boolean) is
   begin
      Alloc (D, R, Ok);
      if Ok then
         D.N (R).Kind := J_Object;
      end if;
   end New_Object;

   procedure Append (D : in out Document; Arr, Elem : Valid_Ref; Ok : out Boolean) is
   begin
      Link_Child (D, Arr, Elem);
      Ok := True;
   end Append;

   procedure Insert (D : in out Document; Obj : Valid_Ref; Key : String;
                     Val : Valid_Ref; Ok : out Boolean)
   is
      F   : Pool_Index;
      L   : Pool_Bound;
      POk : Boolean;
   begin
      Pool_Put (D, Key, F, L, POk);
      if not POk then
         Ok := False;
         return;
      end if;
      D.N (Val).K_First := F;
      D.N (Val).K_Last  := L;
      Link_Child (D, Obj, Val);
      Ok := True;
   end Insert;

   procedure Store_Key (D : in out Document; Key : String;
                        Slot : out Key_Slot; Ok : out Boolean)
   is
      F : Pool_Index;
      L : Pool_Bound;
   begin
      Pool_Put (D, Key, F, L, Ok);
      Slot := (F => F, L => L);
   end Store_Key;

   procedure Insert_Slot (D : in out Document; Obj : Valid_Ref; Slot : Key_Slot;
                          Val : Valid_Ref; Ok : out Boolean) is
   begin
      D.N (Val).K_First := Slot.F;
      D.N (Val).K_Last  := Slot.L;
      Link_Child (D, Obj, Val);
      Ok := True;
   end Insert_Slot;

   procedure Set_Root (D : in out Document; R : Valid_Ref) is
   begin
      D.Root_Ref := R;
   end Set_Root;

   ---------------------------------------------------------------------------

   function Root (D : Document) return Node_Ref is (D.Root_Ref);

   function Get_Kind (D : Document; R : Valid_Ref) return Node_Kind is
     (D.N (R).Kind);

   function Get_Bool (D : Document; R : Valid_Ref) return Boolean is
     (D.N (R).Bool);

   function Value_Text (D : Document; R : Valid_Ref) return String is
     (D.Pool (D.N (R).T_First .. D.N (R).T_Last));

   function Has_Key (D : Document; R : Valid_Ref) return Boolean is
     (D.N (R).K_Last >= D.N (R).K_First);

   function Key_Text (D : Document; R : Valid_Ref) return String is
     (D.Pool (D.N (R).K_First .. D.N (R).K_Last));

   function Value_Len (D : Document; R : Valid_Ref) return Natural is
     (if D.N (R).T_Last >= D.N (R).T_First
      then D.N (R).T_Last - D.N (R).T_First + 1 else 0);

   procedure Get_Value (D : Document; R : Valid_Ref;
                        Dst : out String; Len : out Natural) is
      F : constant Pool_Index := D.N (R).T_First;
      L : constant Pool_Bound := D.N (R).T_Last;
      N : constant Natural := (if L >= F then L - F + 1 else 0);
      M : constant Natural := Natural'Min (N, Dst'Length);
   begin
      Dst := (others => ' ');
      for K in 0 .. M - 1 loop
         pragma Loop_Invariant (F + K <= L);
         Dst (Dst'First + K) := D.Pool (F + K);
      end loop;
      Len := M;
   end Get_Value;

   function Value_Equals (D : Document; R : Valid_Ref; S : String) return Boolean
   is
      F : constant Pool_Index := D.N (R).T_First;
      L : constant Pool_Bound := D.N (R).T_Last;
      N : constant Natural := (if L >= F then L - F + 1 else 0);
   begin
      if N /= S'Length then
         return False;
      end if;
      for K in 0 .. N - 1 loop
         pragma Loop_Invariant (F + K <= L);
         if D.Pool (F + K) /= S (S'First + K) then
            return False;
         end if;
      end loop;
      return True;
   end Value_Equals;

   procedure Get_Key (D : Document; R : Valid_Ref;
                      Dst : out String; Len : out Natural) is
      F : constant Pool_Index := D.N (R).K_First;
      L : constant Pool_Bound := D.N (R).K_Last;
      N : constant Natural := (if L >= F then L - F + 1 else 0);
      M : constant Natural := Natural'Min (N, Dst'Length);
   begin
      Dst := (others => ' ');
      for K in 0 .. M - 1 loop
         pragma Loop_Invariant (F + K <= L);
         Dst (Dst'First + K) := D.Pool (F + K);
      end loop;
      Len := M;
   end Get_Key;

   function Key_Equals (D : Document; R : Valid_Ref; S : String) return Boolean
   is
      F : constant Pool_Index := D.N (R).K_First;
      L : constant Pool_Bound := D.N (R).K_Last;
      N : constant Natural := (if L >= F then L - F + 1 else 0);
   begin
      if N /= S'Length then
         return False;
      end if;
      for K in 0 .. N - 1 loop
         pragma Loop_Invariant (F + K <= L);
         if D.Pool (F + K) /= S (S'First + K) then
            return False;
         end if;
      end loop;
      return True;
   end Key_Equals;

   function First_Child (D : Document; R : Valid_Ref) return Node_Ref is
     (D.N (R).First_Child);

   function Next_Sibling (D : Document; R : Valid_Ref) return Node_Ref is
     (D.N (R).Next_Sib);

   procedure As_Integer (D : Document; R : Valid_Ref; V : out Int64;
                         Ok : out Boolean) is
   begin
      if D.N (R).Kind = J_Number and then Value_Len (D, R) <= 48 then
         declare
            Lex : String (1 .. 48);
            Len : Natural;
         begin
            Get_Value (D, R, Lex, Len);
            Numbers.Parse (Lex (1 .. Len), V, Ok);
         end;
      else
         V := 0;
         Ok := False;
      end if;
   end As_Integer;

   function Child_Count (D : Document; R : Valid_Ref) return Natural is
      C     : Node_Ref := D.N (R).First_Child;
      N     : Natural  := 0;
      Steps : Natural  := 0;
   begin
      while C in Valid_Ref and then Steps < Max_Nodes loop
         pragma Loop_Invariant (N <= Steps);
         pragma Loop_Variant (Increases => Steps);
         N := N + 1;
         C := D.N (C).Next_Sib;
         Steps := Steps + 1;
      end loop;
      return N;
   end Child_Count;

end SPARK.JSON.Documents;
