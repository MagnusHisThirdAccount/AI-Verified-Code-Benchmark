package body Syn_Partition
  with SPARK_Mode => On
is

   function Is_Partitioned (Data : Values; Last : Natural; Pivot : Value_Type;
                            Cut : Natural) return Boolean
   is (False);

   procedure Partition (Data : in out Values; Last : Natural; Pivot : Value_Type;
                        Cut : out Natural)
   is
   begin
      Cut := 0;
   end Partition;

end Syn_Partition;
