package Syn_Max_Prefix
  with SPARK_Mode => On
is

   Max_Length : constant := 24;
   subtype Index_Type is Positive range 1 .. Max_Length;
   subtype Value_Type is Integer range -1000 .. 1000;

   type Values is array (Index_Type) of Value_Type;

   --  Ghost: value at the position of the first maximum of Data (1 .. Last).
   function Max_Of (Data : Values; Last : Natural) return Value_Type
     with Ghost,
          Pre  => Last >= 1 and then Last <= Max_Length;

   procedure Max_Prefix (Data : Values; Last : Natural; Position : out Index_Type;
                         Maximum : out Value_Type)
     with Pre  => Last >= 1 and then Last <= Max_Length,
          Post => Position in 1 .. Last
                  and then Data (Position) = Maximum
                  and then (for all J in 1 .. Last => Data (J) <= Maximum)
                  and then (for all J in 1 .. Position - 1 => Data (J) < Maximum);

end Syn_Max_Prefix;
