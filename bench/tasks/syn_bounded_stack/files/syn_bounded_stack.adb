package body Syn_Bounded_Stack
  with SPARK_Mode => On
is

   function Contains (S : Stack; V : Value_Type) return Boolean is (False);

   procedure Clear (S : out Stack) is
   begin
      S := (Data => (others => 1), Depth => 1);
   end Clear;

   procedure Push (S : in out Stack; V : Value_Type) is
   begin
      null;
   end Push;

   procedure Pop (S : in out Stack; V : out Value_Type) is
   begin
      V := 1;
   end Pop;

   procedure Peek (S : Stack; V : out Value_Type) is
   begin
      V := 1;
   end Peek;

end Syn_Bounded_Stack;
