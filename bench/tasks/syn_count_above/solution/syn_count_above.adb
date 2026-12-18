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
      C : Count_Type := 0;
   begin
      Result := 0;
      for I in 1 .. Last loop
         pragma Loop_Invariant (C = Count_Above (Data, I - 1, Threshold));
         if Data (I) > Threshold then
            C := C + 1;
         end if;
      end loop;
      Result := C;
   end Count_Larger;

end Syn_Count_Above;
