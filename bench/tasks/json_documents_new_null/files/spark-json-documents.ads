--  SPARK.JSON.Documents — the access-free bounded JSON value tree.
--
--  A Document is an arena: a fixed array of nodes plus a string pool.  Children
--  are linked by integer references (First_Child / Next_Sibling), object member
--  keys and string/number payloads are spans into the pool.  Because every node
--  reference has type Node_Ref (0 .. Max_Nodes) and every pool span uses the
--  bounded Pool_Index / Pool_Bound subtypes, every array access is in range by
--  typing — the whole structure is free of run-time errors by construction, no
--  global tree invariant required.  All builders fail-fast (Ok => False) when a
--  ceiling (Max_Nodes / Max_Pool) is reached; nothing ever raises.

with SPARK.JSON.Numbers; use SPARK.JSON.Numbers;

package SPARK.JSON.Documents
  with SPARK_Mode => On
is
   type Node_Ref is range 0 .. Max_Nodes;            --  0 = none / absent
   subtype Valid_Ref is Node_Ref range 1 .. Max_Nodes;

   type Document is private;

   --  An opaque, pre-stored object key (its octets already live in the pool).
   --  Used by the parser to remember a member key until its value is built.
   type Key_Slot is private;

   procedure Init (D : out Document)
     with Global => null;

   --  ---- Builders (R is the new node; Ok = False if a ceiling is hit) -----
   procedure New_Null    (D : in out Document; R : out Node_Ref; Ok : out Boolean)
     with Global => null, Post => (if Ok then R in Valid_Ref);
   procedure New_Bool    (D : in out Document; B : Boolean;
                          R : out Node_Ref; Ok : out Boolean)
     with Global => null, Post => (if Ok then R in Valid_Ref);
   procedure New_Integer (D : in out Document; V : Int64;
                          R : out Node_Ref; Ok : out Boolean)
     with Global => null, Post => (if Ok then R in Valid_Ref);
   --  Store a number from its raw lexeme (used by the parser; preserves floats).
   procedure New_Number_Text (D : in out Document; Lexeme : String;
                              R : out Node_Ref; Ok : out Boolean)
     with Global => null, Pre => Lexeme'Last <= Max_Text,
          Post => (if Ok then R in Valid_Ref);
   --  Store a (decoded) string value.
   procedure New_String  (D : in out Document; S : String;
                          R : out Node_Ref; Ok : out Boolean)
     with Global => null, Pre => S'Last <= Max_Text,
          Post => (if Ok then R in Valid_Ref);
   procedure New_Array   (D : in out Document; R : out Node_Ref; Ok : out Boolean)
     with Global => null, Post => (if Ok then R in Valid_Ref);
   procedure New_Object  (D : in out Document; R : out Node_Ref; Ok : out Boolean)
     with Global => null, Post => (if Ok then R in Valid_Ref);

   --  Append Elem to array Arr (order preserved).
   procedure Append (D : in out Document; Arr, Elem : Valid_Ref; Ok : out Boolean)
     with Global => null;
   --  Add member Key => Val to object Obj (the decoded key is stored).
   procedure Insert (D : in out Document; Obj : Valid_Ref; Key : String;
                     Val : Valid_Ref; Ok : out Boolean)
     with Global => null, Pre => Key'Last <= Max_Text;

   --  Pre-store a (decoded) key, then later attach a value under it.
   procedure Store_Key (D : in out Document; Key : String;
                        Slot : out Key_Slot; Ok : out Boolean)
     with Global => null, Pre => Key'Last <= Max_Text;
   procedure Insert_Slot (D : in out Document; Obj : Valid_Ref; Slot : Key_Slot;
                          Val : Valid_Ref; Ok : out Boolean)
     with Global => null;

   procedure Set_Root (D : in out Document; R : Valid_Ref)
     with Global => null;

   --  ---- Accessors --------------------------------------------------------
   function Root (D : Document) return Node_Ref
     with Global => null;
   function Get_Kind (D : Document; R : Valid_Ref) return Node_Kind
     with Global => null;
   function Get_Bool (D : Document; R : Valid_Ref) return Boolean
     with Global => null;
   --  Decode the number as an Int64 (Ok = False for floats / out of range).
   procedure As_Integer (D : Document; R : Valid_Ref; V : out Int64;
                         Ok : out Boolean)
     with Global => null;
   --  The raw payload octets: the decoded string (J_String) or the number
   --  lexeme (J_Number).  GHOST / proof-only -- an unconstrained String result
   --  needs the secondary stack; executable code uses the accessors below
   --  (Value_Len / Get_Value / Value_Equals, and Key_* / Has_Key).
   function Value_Text (D : Document; R : Valid_Ref) return String
     with Ghost, Global => null,
          Post => Value_Text'Result'First >= 1
                  and then Value_Text'Result'Last <= Max_Pool;
   function Has_Key (D : Document; R : Valid_Ref) return Boolean
     with Global => null;
   function Key_Text (D : Document; R : Valid_Ref) return String
     with Ghost, Global => null,
          Post => Key_Text'Result'First >= 1
                  and then Key_Text'Result'Last <= Max_Pool;

   --  Secondary-stack-free accessors for the value / key text.
   function Value_Len (D : Document; R : Valid_Ref) return Natural
     with Global => null, Post => Value_Len'Result <= Max_Pool;
   procedure Get_Value (D : Document; R : Valid_Ref;
                        Dst : out String; Len : out Natural)
     with Global => null, Pre => Dst'First = 1, Post => Len <= Dst'Length;
   function Value_Equals (D : Document; R : Valid_Ref; S : String) return Boolean
     with Global => null;
   procedure Get_Key (D : Document; R : Valid_Ref;
                      Dst : out String; Len : out Natural)
     with Global => null, Pre => Dst'First = 1, Post => Len <= Dst'Length;
   function Key_Equals (D : Document; R : Valid_Ref; S : String) return Boolean
     with Global => null;
   --  Container traversal.
   function First_Child   (D : Document; R : Valid_Ref) return Node_Ref
     with Global => null;
   function Next_Sibling  (D : Document; R : Valid_Ref) return Node_Ref
     with Global => null;
   --  Number of elements/members of an array/object.
   function Child_Count (D : Document; R : Valid_Ref) return Natural
     with Global => null;

private

   subtype Pool_Index is Positive range 1 .. Max_Pool;
   subtype Pool_Bound is Natural  range 0 .. Max_Pool;

   type Key_Slot is record
      F : Pool_Index := 1;
      L : Pool_Bound := 0;
   end record;

   --  Text span Pool (T_First .. T_Last); empty when T_Last < T_First.
   type Node is record
      Kind        : Node_Kind  := J_Null;
      Bool        : Boolean    := False;
      T_First     : Pool_Index := 1;
      T_Last      : Pool_Bound := 0;
      K_First     : Pool_Index := 1;
      K_Last      : Pool_Bound := 0;
      First_Child : Node_Ref   := 0;
      Last_Child  : Node_Ref   := 0;
      Next_Sib    : Node_Ref   := 0;
   end record;

   type Node_Array is array (Valid_Ref) of Node;

   type Document is record
      N        : Node_Array;
      Count    : Node_Ref   := 0;
      Pool     : String (1 .. Max_Pool) := (others => ' ');
      Pool_Len : Pool_Bound := 0;
      Root_Ref : Node_Ref   := 0;
   end record;

end SPARK.JSON.Documents;
