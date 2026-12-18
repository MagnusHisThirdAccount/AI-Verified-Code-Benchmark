package body Syn_Insert_Sorted
  with SPARK_Mode => On
is

   function Is_Sorted (Data : Sorted_Array; Last : Natural) return Boolean
   is (for all J in 2 .. Last => Data (J - 1) <= Data (J));

   procedure Insert (Data : in out Sorted_Array; Last : in out Natural; X : Value_Type)
   is
   begin
      null;  --  TODO: implement insert into the sorted prefix
   end Insert;

end Syn_Insert_Sorted;
