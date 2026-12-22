--  SPARK.JSON.Numbers — 64-bit signed integer <-> decimal text.  Used by the
--  builder (New_Integer formats) and the accessor (As_Integer parses).  Proved
--  free of run-time errors, including the Integer_64'First / overflow edges.

with Interfaces;

package SPARK.JSON.Numbers
  with SPARK_Mode => On
is
   subtype Int64 is Interfaces.Integer_64;

   --  Longest output: "-9223372036854775808" = 20 characters.
   Max_Digits : constant := 20;

   --  Format V as decimal into Buf (1 .. Last).
   procedure Format (V : Int64; Buf : out String; Last : out Natural)
     with Global => null, Always_Terminates => True,
          Pre  => Buf'First = 1 and then Buf'Last >= Max_Digits,
          Post => Last in 1 .. Buf'Last;

   --  Parse S as a JSON *integer* (optional '-' then digits, no frac/exp).
   --  Ok = False if S is not an integer in Int64 range (e.g. a float lexeme).
   procedure Parse (S : String; V : out Int64; Ok : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre => S'First >= 1 and then S'Last <= Max_Text;

end SPARK.JSON.Numbers;
