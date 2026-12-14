--  SPARK.JSON.Writer — serialize a Document to compact JSON text.  Iterative
--  (an explicit bounded traversal stack, no recursion); strings and keys are
--  re-escaped (RFC 8259 §7).  Proved free of run-time errors; Ok = False if the
--  output does not fit Buf.

with SPARK.JSON.Documents; use SPARK.JSON.Documents;

package SPARK.JSON.Writer
  with SPARK_Mode => On
is
   procedure Write
     (D : Document; Buf : out String; Last : out Natural; Ok : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Buf'First = 1 and then Buf'Last in 1 .. Max_Text,
          Post => Last <= Buf'Last;

end SPARK.JSON.Writer;
