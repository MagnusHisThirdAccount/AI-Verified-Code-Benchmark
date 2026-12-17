package body Basic
  with SPARK_Mode => On
is
   function Is_Max_Of_Prefix (V : Sample; Data : Samples; Last : Natural) return Boolean
   is (for all J in 1 .. Last => Data (J) <= V);

   function Index_Of_First_Max (Data : Samples) return Positive
   is
      Best : Index_Type := 1;
   begin
      for I in 2 .. Data'Last loop
         if Data (I) > Data (Best) then
            Best := I;
         end if;
         pragma Loop_Invariant (Is_Max_Of_Prefix (Data (Best), Data, I));
         pragma Loop_Invariant
           (for all J in 1 .. Best - 1 => Data (J) < Data (Best));
      end loop;
      return Best;
   end Index_Of_First_Max;
end Basic;
