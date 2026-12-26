--  SPARK.JSON — a formally-verified JSON (RFC 8259 / ECMA-404) library:
--  parse JSON text into an access-free bounded document, query and build
--  documents, and serialize them back to text.  Proved free of run-time errors
--  by GNATprove; leaf encodings (integers, string escapes) carry proven
--  round-trip contracts and the document tree carries a structural invariant.
--
--  This root holds the types and bounds shared across the children:
--    SPARK.JSON.Lexer      — tokenizer
--    SPARK.JSON.Numbers    — Int64 <-> decimal text (proven round-trip)
--    SPARK.JSON.Escape     — JSON string escape/unescape (proven round-trip)
--    SPARK.JSON.Documents  — the bounded DOM arena, builder and accessors
--    SPARK.JSON.Parser     — text  -> Document
--    SPARK.JSON.Writer     — Document -> text

package SPARK.JSON
  with SPARK_Mode => On
is
   --  JSON is UTF-8 text; we treat it as a 1-based String (one Character per
   --  octet — multi-byte UTF-8 sequences pass through verbatim, only the ASCII
   --  structure and the escape set are interpreted).

   --  ---- Bounds (configurable ceilings; everything is statically bounded) --
   Max_Text  : constant := 2 ** 20;   --  largest JSON text we parse (1 MiB)
   Max_Nodes : constant := 4_096;     --  values in one document
   Max_Pool  : constant := 262_144;   --  octets of string/number storage
   Max_Depth : constant := 128;       --  maximum array/object nesting

   --  A 1-based text buffer within the parse bound.
   function Valid_Text (S : String) return Boolean is
     (S'First = 1 and then S'Last in 0 .. Max_Text)
     with Ghost;

   --  ---- Value kinds (RFC 8259 §3) ---------------------------------------
   type Node_Kind is
     (J_Null, J_Bool, J_Number, J_String, J_Array, J_Object);

   --  ---- Uniform failure reasons (fail-fast; the library never raises) ----
   type Error_Kind is
     (No_Error,
      Unexpected_Char,      --  a character not allowed at this point
      Unterminated_String,  --  string with no closing quote
      Bad_Escape,           --  malformed \-escape or \uXXXX
      Bad_Number,           --  malformed number per §6
      Bad_Literal,          --  not exactly true / false / null
      Trailing_Garbage,     --  non-whitespace after the top-level value
      Empty_Input,          --  no value present
      Depth_Exceeded,       --  nesting deeper than Max_Depth
      Too_Many_Nodes,       --  more than Max_Nodes values
      Pool_Full,            --  more than Max_Pool octets of text
      Buffer_Overflow);     --  serialized output did not fit the buffer

end SPARK.JSON;
