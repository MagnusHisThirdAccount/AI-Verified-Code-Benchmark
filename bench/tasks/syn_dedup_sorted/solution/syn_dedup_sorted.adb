package body Syn_Dedup_Sorted
  with SPARK_Mode => On
is

   function Is_Strict (Data : Sorted_Array; Last : Natural) return Boolean
   is (for all J in 2 .. Last => Data (J - 1) < Data (J));

   procedure Dedup (Data : in out Sorted_Array; Last : in out Natural)
   is
      W : Natural := 0;
   begin
      for R in 1 .. Last loop
         pragma Loop_Invariant (W <= R - 1);
         pragma Loop_Invariant (for all J in 2 .. W => Data (J - 1) < Data (J));
         pragma Loop_Invariant (for all J in R .. Last => Data (J) = Data'Loop_Entry (J));
         pragma Loop_Invariant (W = 0 or else Data (W) <= Data (R));
         if W = 0 or else Data (R) /= Data (W) then
            W := W + 1;
            Data (W) := Data (R);
         end if;
      end loop;
      Last := W;
   end Dedup;

end Syn_Dedup_Sorted;
