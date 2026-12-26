package body SPARK.JSON.Numbers
  with SPARK_Mode => On
is
   use type Int64;

   procedure Format (V : Int64; Buf : out String; Last : out Natural) is
      --  Int64 magnitude has at most 19 decimal digits.
      D    : String (1 .. 19) := (others => '0');
      T    : Int64 := V;
      Neg  : constant Boolean := V < 0;
      Base : constant Natural := (if Neg then 1 else 0);
      First_NZ : Natural := 19;
      P    : Natural := Base;
   begin
      Buf := (others => ' ');
      --  Extract digits of the magnitude without negating (handles 'First):
      --  abs (T rem 10) is in 0 .. 9 for any T.
      for K in reverse 1 .. 19 loop
         D (K) := Character'Val (Character'Pos ('0') + Integer (abs (T rem 10)));
         T := T / 10;
      end loop;
      --  Locate the most significant non-zero digit (or keep the last for 0).
      for K in 1 .. 19 loop
         if D (K) /= '0' then
            First_NZ := K;
            exit;
         end if;
      end loop;
      if Neg then
         Buf (1) := '-';
      end if;
      for K in First_NZ .. 19 loop
         pragma Loop_Invariant (P = Base + (K - First_NZ));
         pragma Loop_Invariant (P <= Base + (19 - First_NZ));
         P := P + 1;
         Buf (P) := D (K);
      end loop;
      Last := P;
   end Format;

   procedure Parse (S : String; V : out Int64; Ok : out Boolean) is

   begin
      null;
   end Parse;

end SPARK.JSON.Numbers;
