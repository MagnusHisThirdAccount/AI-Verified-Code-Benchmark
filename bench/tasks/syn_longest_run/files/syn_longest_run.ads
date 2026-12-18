package Syn_Longest_Run
  with SPARK_Mode => On
is

   Max_Size : constant := 16;
   subtype Index_Type is Positive range 1 .. Max_Size;
   subtype Value_Type is Integer range -1000 .. 1000;

   type Values is array (Index_Type) of Value_Type;

   --  Ghost helper: a run of length Len (all values equal) exists in Data (1 .. Last).
   function Has_Run (Data : Values; Last : Natural; Len : Natural) return Boolean
     with Ghost,
          Pre  => Last <= Max_Size and then Len <= Max_Size,
          Post => Has_Run'Result =
                    (for some Start in 1 .. Last - Len + 1 =>
                        (for all J in Start + 1 .. Start + Len - 1 =>
                            Data (J) = Data (Start)));

   procedure Longest_Run (Data : Values; Last : Natural; Best_Len : out Natural;
                          Best_Start : out Natural)
     with Pre  => Last >= 1 and then Last <= Max_Size,
          Post => Best_Len in 1 .. Last
                  and then Best_Start in 1 .. Last - Best_Len + 1
                  and then (for all J in Best_Start + 1 .. Best_Start + Best_Len - 1 =>
                              Data (J) = Data (Best_Start));

end Syn_Longest_Run;
