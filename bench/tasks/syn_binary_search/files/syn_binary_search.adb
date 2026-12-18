package body Syn_Binary_Search
  with SPARK_Mode => On
is

   function Is_Sorted (Data : Sorted_Array; Last : Natural) return Boolean
   is (for all J in 2 .. Last => Data (J - 1) <= Data (J));

   function Lower_Bound (Data : Sorted_Array; Last : Natural; X : Key_Type) return Natural
   is
   begin
      return 1;  --  TODO: implement the binary search lower bound
   end Lower_Bound;

end Syn_Binary_Search;
