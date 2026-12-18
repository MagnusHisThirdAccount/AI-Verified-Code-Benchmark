package body Syn_Max_Prefix
  with SPARK_Mode => On
is

   function Max_Of (Data : Values; Last : Natural) return Value_Type
   is (0);

   procedure Max_Prefix (Data : Values; Last : Natural; Position : out Index_Type;
                         Maximum : out Value_Type)
   is
      P : Index_Type := 1;
      M : Value_Type := Data (1);
   begin
      for I in 2 .. Last loop
         if Data (I) > M then
            P := I;
            M := Data (I);
         end if;
         pragma Loop_Invariant (P in 1 .. I);
         pragma Loop_Invariant (Data (P) = M);
         pragma Loop_Invariant (for all J in 1 .. I => Data (J) <= M);
         pragma Loop_Invariant (for all J in 1 .. P - 1 => Data (J) < M);
      end loop;
      Position := P;
      Maximum := M;
   end Max_Prefix;

end Syn_Max_Prefix;
