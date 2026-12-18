package body Syn_Partition
  with SPARK_Mode => On
is

   function Is_Partitioned (Data : Values; Last : Natural; Pivot : Value_Type;
                            Cut : Natural) return Boolean
   is ((for all J in 1 .. Cut => Data (J) <= Pivot)
       and then (for all J in Cut + 1 .. Last => Data (J) > Pivot));

   procedure Partition (Data : in out Values; Last : Natural; Pivot : Value_Type;
                        Cut : out Natural)
   is
      W : Natural := 0;
      Tmp : Value_Type;
   begin
      for R in 1 .. Last loop
         pragma Loop_Invariant (W <= R - 1);
         pragma Loop_Invariant (for all J in 1 .. W => Data (J) <= Pivot);
         pragma Loop_Invariant (for all J in W + 1 .. R - 1 => Data (J) > Pivot);
         if Data (R) <= Pivot then
            W := W + 1;
            Tmp := Data (W);
            Data (W) := Data (R);
            Data (R) := Tmp;
         end if;
      end loop;
      Cut := W;
   end Partition;

end Syn_Partition;
