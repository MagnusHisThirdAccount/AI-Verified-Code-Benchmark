package body Syn_Count_Above
  with SPARK_Mode => On
is

   function Count_Above (Data : Values; Last : Natural; Threshold : Value_Type) return Count_Type
   is (if Last = 0 then 0
       else Count_Above (Data, Last - 1, Threshold)
            + (if Data (Last) > Threshold then 1 else 0));

   procedure Count_Larger (Data : Values; Last : Natural; Threshold : Value_Type;
                           Result : out Count_Type)
   is
   begin
      Result := 0;  --  TODO: implement
   end Count_Larger;

end Syn_Count_Above;
