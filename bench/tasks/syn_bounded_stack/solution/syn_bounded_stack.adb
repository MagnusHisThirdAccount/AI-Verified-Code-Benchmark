package body Syn_Bounded_Stack
  with SPARK_Mode => On
is

   function Contains (S : Stack; V : Value_Type) return Boolean is
     (for some I in 1 .. Max_Depth =>
        (I <= S.Depth and then S.Data (I) = V));

   procedure Clear (S : out Stack) is
   begin
      S := (Data => (others => 1), Depth => 0);
   end Clear;

   procedure Push (S : in out Stack; V : Value_Type) is
   begin
      S.Depth := S.Depth + 1;
      S.Data (S.Depth) := V;
   end Push;

   procedure Pop (S : in out Stack; V : out Value_Type) is
   begin
      V := S.Data (S.Depth);
      S.Depth := S.Depth - 1;
   end Pop;

   procedure Peek (S : Stack; V : out Value_Type) is
   begin
      V := S.Data (S.Depth);
   end Peek;

end Syn_Bounded_Stack;
