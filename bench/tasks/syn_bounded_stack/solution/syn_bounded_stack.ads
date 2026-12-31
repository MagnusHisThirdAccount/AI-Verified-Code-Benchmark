package Syn_Bounded_Stack
  with SPARK_Mode => On
is

   Max_Depth : constant := 8;
   subtype Value_Type is Integer range 1 .. 20;
   type Slot_Array is array (1 .. Max_Depth) of Value_Type;

   type Stack is record
      Data  : Slot_Array;
      Depth : Natural range 0 .. Max_Depth;
   end record;

   function Contains (S : Stack; V : Value_Type) return Boolean
     with Ghost,
          Post => Contains'Result =
             (for some I in 1 .. Max_Depth =>
                (I <= S.Depth and then S.Data (I) = V));

   procedure Clear (S : out Stack)
     with Post => S.Depth = 0
                  and then (for all V in Value_Type => not Contains (S, V));

   procedure Push (S : in out Stack; V : Value_Type)
     with Pre  => S.Depth < Max_Depth,
          Post => S.Depth = S.Depth'Old + 1
                  and then S.Data (S.Depth) = V
                  and then (for all I in 1 .. S.Depth'Old => S.Data (I) = S'Old.Data (I))
                  and then (for all W in Value_Type =>
                              Contains (S, W) = (Contains (S'Old, W) or else W = V));

   procedure Pop (S : in out Stack; V : out Value_Type)
     with Pre  => S.Depth > 0,
          Post => S.Depth = S.Depth'Old - 1
                  and then V = S'Old.Data (S.Depth'Old)
                  and then (for all I in 1 .. S.Depth => S.Data (I) = S'Old.Data (I));

   procedure Peek (S : Stack; V : out Value_Type)
     with Pre  => S.Depth > 0,
          Post => V = S.Data (S.Depth);

end Syn_Bounded_Stack;
