package body Syn_Longest_Run
  with SPARK_Mode => On
is

   function Has_Run (Data : Values; Last : Natural; Len : Natural) return Boolean
   is (for some Start in 1 .. Last - Len + 1 =>
         (for all J in Start + 1 .. Start + Len - 1 => Data (J) = Data (Start)));

   procedure Longest_Run (Data : Values; Last : Natural; Best_Len : out Natural;
                          Best_Start : out Natural)
   is
      Cur_Len : Natural := 1;
      Cur_Start : Natural := 1;
      Best : Natural := 1;
      B_Start : Natural := 1;
   begin
      for I in 2 .. Last loop
         pragma Loop_Invariant (Cur_Start + Cur_Len - 1 = I - 1);
         pragma Loop_Invariant (B_Start + Best - 1 <= I - 1);
         pragma Loop_Invariant (Best >= Cur_Len);
         pragma Loop_Invariant (B_Start in 1 .. I - 1);
         pragma Loop_Invariant (Best <= I - 1);
         pragma Loop_Invariant (Cur_Len <= I - 1);
         pragma Loop_Invariant (for all J in Cur_Start + 1 .. Cur_Start + Cur_Len - 1 =>
                                  Data (J) = Data (Cur_Start));
         pragma Loop_Invariant (for all J in B_Start + 1 .. B_Start + Best - 1 =>
                                  Data (J) = Data (B_Start));
         if Data (I) = Data (I - 1) then
            Cur_Len := Cur_Len + 1;
         else
            Cur_Len := 1;
            Cur_Start := I;
         end if;
         if Cur_Len > Best then
            Best := Cur_Len;
            B_Start := Cur_Start;
         end if;
      end loop;
      Best_Len := Best;
      Best_Start := B_Start;
   end Longest_Run;

end Syn_Longest_Run;
