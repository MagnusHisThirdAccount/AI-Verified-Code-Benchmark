--  SPARK.JSON.Lexer — a pull tokenizer for JSON text (RFC 8259 §2, §6, §7).
--  Next reads one token from Text starting at Pos, skipping insignificant
--  whitespace, and advances Pos past it.  Strings and numbers are validated
--  for well-formedness here; their spans are returned for later decoding.
--  The lexer never raises and is proved free of run-time errors.

package SPARK.JSON.Lexer
  with SPARK_Mode => On
is
   type Token_Kind is
     (T_Begin_Object, T_End_Object,    --  {  }
      T_Begin_Array, T_End_Array,      --  [  ]
      T_Name_Sep, T_Value_Sep,         --  :  ,
      T_String, T_Number,              --  "..."  123
      T_True, T_False, T_Null,
      T_EOF, T_Error);

   --  Span First .. Last of the token's payload in Text.  For T_String the
   --  span is the raw content between the quotes (still escaped); for T_Number
   --  it is the whole numeric lexeme.  Last < First denotes an empty payload.
   type Token is record
      Kind  : Token_Kind := T_Error;
      First : Positive   := 1;
      Last  : Natural    := 0;
      Err   : Error_Kind := No_Error;
   end record;

   --  Read the next token.  Pos is the 1-based read position; on entry it lies
   --  in Text'First .. Text'Last + 1, and on return it has advanced past the
   --  token (and is never beyond Text'Last + 1).
   procedure Next (Text : String; Pos : in out Positive; Tok : out Token)
     with Global => null, Always_Terminates => True,
          Pre  => Valid_Text (Text) and then Pos in 1 .. Text'Last + 1,
          Post => Pos in 1 .. Text'Last + 1
                  and then Pos >= Pos'Old
                  --  Every non-EOF token consumes at least one octet, which is
                  --  what makes the parser's token loop terminate.
                  and then (if Tok.Kind /= T_EOF then Pos > Pos'Old)
                  and then (if Tok.Last >= Tok.First then
                              Tok.First >= 1 and then Tok.Last <= Text'Last);

end SPARK.JSON.Lexer;
