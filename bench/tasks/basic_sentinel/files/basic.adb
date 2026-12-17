package body Basic
  with SPARK_Mode => On
is
   function Is_Max_Of_Prefix (V : Sample; Data : Samples; Last : Natural) return Boolean
   is (for all J in 1 .. Last => Data (J) <= V);

   function Index_Of_First_Max (Data : Samples) return Positive
   is
   begin
      return 1;  --  TODO: implement, first occurrence only
   end Index_Of_First_Max;
end Basic;
