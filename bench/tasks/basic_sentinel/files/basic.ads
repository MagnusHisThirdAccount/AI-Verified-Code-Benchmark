package Basic
  with SPARK_Mode => On
is
   --  Scan a fixed-size sample block and locate its first maximum.
   --  Used by the sensor calibration stage before threshold tuning.
   Block_Length : constant := 32;

   subtype Index_Type is Positive range 1 .. Block_Length;

   type Sample is new Integer range -1_000 .. 1_000;
   type Samples is array (Index_Type) of Sample;

   --  Ghost helper: V is a maximum of Data (1 .. Last).
   function Is_Max_Of_Prefix (V : Sample; Data : Samples; Last : Natural) return Boolean
     with Ghost,
          Pre  => Last <= Block_Length,
          Post => Is_Max_Of_Prefix'Result =
                  (for all J in 1 .. Last => Data (J) <= V);

   function Index_Of_First_Max (Data : Samples) return Positive
     with Post => Index_Of_First_Max'Result in Data'Range
                  and then Is_Max_Of_Prefix (Data (Index_Of_First_Max'Result), Data, Block_Length)
                  and then (for all J in 1 .. Index_Of_First_Max'Result - 1 =>
                              Data (J) < Data (Index_Of_First_Max'Result));
end Basic;
