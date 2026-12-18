package Syn_Count_Above
  with SPARK_Mode => On
is

   Max_Length : constant := 20;
   subtype Index_Type is Positive range 1 .. Max_Length;
   subtype Value_Type is Integer range -1000 .. 1000;

   type Values is array (Index_Type) of Value_Type;

   subtype Count_Type is Natural range 0 .. Max_Length;

   function Count_Above (Data : Values; Last : Natural; Threshold : Value_Type) return Count_Type
     with Ghost,
          Pre  => Last <= Max_Length,
          Subprogram_Variant => (Decreases => Last),
          Post => Count_Above'Result <= Last;

   procedure Count_Larger (Data : Values; Last : Natural; Threshold : Value_Type;
                           Result : out Count_Type)
     with Pre  => Last >= 1 and then Last <= Max_Length,
          Post => Result = Count_Above (Data, Last, Threshold);

end Syn_Count_Above;
