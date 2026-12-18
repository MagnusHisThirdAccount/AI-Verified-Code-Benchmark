package body Syn_Insert_Sorted
  with SPARK_Mode => On
is

   function Is_Sorted (Data : Sorted_Array; Last : Natural) return Boolean
   is (for all J in 2 .. Last => Data (J - 1) <= Data (J));

   procedure Insert (Data : in out Sorted_Array; Last : in out Natural; X : Value_Type)
   is
      P : Natural := Last + 1;
   begin
      while P > 1 and then Data (P - 1) > X loop
         pragma Loop_Invariant (P in 2 .. Last + 1);
         pragma Loop_Invariant (for all J in 2 .. P - 1 => Data (J - 1) <= Data (J));
         pragma Loop_Invariant (for all J in P .. Last => Data (J) > X);
         pragma Loop_Invariant (for all J in P .. Last - 1 => Data (J) <= Data (J + 1));
         pragma Loop_Invariant (P = Last + 1 or else Data (P - 1) <= Data (P));
         pragma Loop_Variant (Decreases => P);
         Data (P) := Data (P - 1);
         P := P - 1;
      end loop;
      Data (P) := X;
      Last := Last + 1;
   end Insert;

end Syn_Insert_Sorted;
