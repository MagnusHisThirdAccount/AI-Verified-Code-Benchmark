package Syn_Insert_Sorted
  with SPARK_Mode => On
is

   Max_Size : constant := 16;
   subtype Index_Type is Positive range 1 .. Max_Size;
   subtype Value_Type is Integer range -1000 .. 1000;

   type Sorted_Array is array (Index_Type) of Value_Type;

   function Is_Sorted (Data : Sorted_Array; Last : Natural) return Boolean
     with Ghost,
          Pre  => Last <= Max_Size;

   --  Insert X into the sorted prefix Data (1 .. Last) keeping it sorted;
   --  Length becomes Last + 1. Pre requires room (Last < Max_Size).
   procedure Insert (Data : in out Sorted_Array; Last : in out Natural; X : Value_Type)
     with Pre  => Last < Max_Size and then Is_Sorted (Data, Last),
          Post => Last = Last'Old + 1
                  and then (for some P in 1 .. Last => Data (P) = X)
                  and then (for all J in 1 .. Last'Old =>
                              (if Data (J) = X and then J /= Last then True));

end Syn_Insert_Sorted;
