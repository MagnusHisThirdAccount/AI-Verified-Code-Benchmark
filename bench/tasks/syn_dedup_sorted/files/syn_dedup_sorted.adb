package body Syn_Dedup_Sorted
  with SPARK_Mode => On
is

   function Is_Strict (Data : Sorted_Array; Last : Natural) return Boolean
   is (for all J in 2 .. Last => Data (J - 1) < Data (J));

   procedure Dedup (Data : in out Sorted_Array; Last : in out Natural)
   is
   begin
      if Last < Max_Size then
         Last := Last + 1;  --  TODO: implement the real in-place dedup
      end if;
   end Dedup;

end Syn_Dedup_Sorted;
