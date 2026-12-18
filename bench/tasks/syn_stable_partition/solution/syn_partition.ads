package Syn_Partition
  with SPARK_Mode => On
is

   Max_Size : constant := 16;
   subtype Index_Type is Positive range 1 .. Max_Size;
   subtype Value_Type is Integer range -1000 .. 1000;

   type Values is array (Index_Type) of Value_Type;

   --  Ghost: whether all entries of Data (1 .. Last) up to Cut are <= Pivot
   --  and the rest are > Pivot (partitioned predicate).
   function Is_Partitioned (Data : Values; Last : Natural; Pivot : Value_Type;
                            Cut : Natural) return Boolean
     with Ghost,
          Pre  => Last <= Max_Size and then Cut <= Last;

   procedure Partition (Data : in out Values; Last : Natural; Pivot : Value_Type;
                        Cut : out Natural)
     with Pre  => Last <= Max_Size,
          Post => Cut in 0 .. Last
                  and then Is_Partitioned (Data, Last, Pivot, Cut);

end Syn_Partition;
