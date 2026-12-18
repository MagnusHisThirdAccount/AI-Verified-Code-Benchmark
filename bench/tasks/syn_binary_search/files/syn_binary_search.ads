package Syn_Binary_Search
  with SPARK_Mode => On
is

   Max_Size : constant := 32;
   subtype Index_Type is Positive range 1 .. Max_Size;
   subtype Key_Type is Integer range -1000 .. 1000;

   type Sorted_Array is array (Index_Type) of Key_Type;

   function Is_Sorted (Data : Sorted_Array; Last : Natural) return Boolean
     with Ghost,
          Pre  => Last <= Max_Size;

   function Lower_Bound (Data : Sorted_Array; Last : Natural; X : Key_Type) return Natural
     with Pre  => Last >= 1 and then Last <= Max_Size and then Is_Sorted (Data, Last),
          Post => Lower_Bound'Result in 1 .. Last + 1
                  and then (if Lower_Bound'Result <= Last then
                              Data (Lower_Bound'Result) >= X
                              and then (for all J in 1 .. Lower_Bound'Result - 1 =>
                                          Data (J) < X)
                            else
                              (for all J in 1 .. Last => Data (J) < X));

end Syn_Binary_Search;
