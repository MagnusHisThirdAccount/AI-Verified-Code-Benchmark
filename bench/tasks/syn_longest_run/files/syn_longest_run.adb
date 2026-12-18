package body Syn_Longest_Run
  with SPARK_Mode => On
is

   function Has_Run (Data : Values; Last : Natural; Len : Natural) return Boolean
   is (False);

   procedure Longest_Run (Data : Values; Last : Natural; Best_Len : out Natural;
                          Best_Start : out Natural)
   is
   begin
      Best_Len := 1;
      Best_Start := 1;
   end Longest_Run;

end Syn_Longest_Run;
