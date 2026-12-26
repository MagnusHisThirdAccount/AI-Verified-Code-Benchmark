--  SPARK.JSON.Parser — parse JSON text into a Document.  Iterative (an explicit
--  bounded frame stack, no recursion), depth-limited to Max_Depth; never raises
--  and reports any failure through Err.  Proved free of run-time errors.

with SPARK.JSON.Documents; use SPARK.JSON.Documents;

package SPARK.JSON.Parser
  with SPARK_Mode => On
is
   procedure Parse (Text : String; D : out Document; Err : out Error_Kind)
     with Global => null, Always_Terminates => True,
          Pre => Valid_Text (Text);

end SPARK.JSON.Parser;
