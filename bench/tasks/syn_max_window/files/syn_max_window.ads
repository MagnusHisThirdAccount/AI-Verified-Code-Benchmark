package Syn_Max_Window
  with SPARK_Mode => On
is

   Max_Size : constant := 16;
   subtype Index_Type is Positive range 1 .. Max_Size;
   subtype Value_Type is Integer range -1000 .. 1000;

   type Values is array (Index_Type) of Value_Type;

   --  Ghost: value at the maximum of the 3-element window starting at K.
   function Window_Max_Of (Data : Values; K : Index_Type) return Value_Type
     with Ghost,
          Pre  => K <= Max_Size - 2;

   --  Out_Arr (K) = max (Data (K), Data (K + 1), Data (K + 2)) for K in 1..Last-2.
   procedure Window_Max (Data : Values; Last : Natural; Out_Arr : out Values;
                         Len : out Natural)
     with Pre  => Last >= 3 and then Last <= Max_Size,
          Post => Len = Last - 2
                  and then (for all K in 1 .. Last - 2 =>
                              Out_Arr (K) = Window_Max_Of (Data, K));

end Syn_Max_Window;
