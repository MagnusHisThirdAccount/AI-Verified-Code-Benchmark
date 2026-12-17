with SPARK.Containers.Functional.Maps;
with SPARK.Big_Integers;

with Pools;

-- Package that provides an open-addressing hash map.  For lookup/insertion, the
-- key is hashed, and an index `Hash_Index` in the `Refs` array of the hash map
-- is computed from the hash. The data structure walks to the right of
-- `Hash_Index` (wrapping around at the array bounds) to find the first cell of
-- the array that is not occupied, and stores the reference to the key/value pair
-- there. The k/v pair itself is stored in the `Tups` array.

-- Main invariant: Whenever there is a reference to an element `(Key, Value)` at
-- `Refs (I)`, all cells "between" `Hash_Index (Key)` and `I - 1` (mod the array
-- bounds) are occupied.

generic
   -- Max. element count of map
   Map_Size  : Positive;
   -- Size of hash table, must be STRICTLY greater than Map_Size.  Use a power of
   -- 2 for best performance.  The strict inequality guarantees at least one free
   -- slot at all times (Size <= Map_Size < Hash_Size); open-addressing deletion
   -- (backward shift) is only correct when the table is never 100% full -- a full
   -- table would make Keys_Consecutive vacuous and admit unreachable arrangements
   -- on which the shift breaks reachability.
   Hash_Size : Positive;
   type Hash_Type is mod <>;
   type Key_Type is private;
   type Value_Type is private;
   with function Hash (Key : Key_Type) return Hash_Type;
   -- NOTE: "Equal" must have "Annotate => (GNATprove, Logical_Equal)", otherwise
   -- the proofs don't go through!
   -- TODO: try "Equivalent" instead, like for sets
   with function Equal (L, R : Key_Type) return Boolean;
package Hash_Maps
with SPARK_Mode
is

   pragma Compile_Time_Error
     (Hash_Size <= Map_Size,
      "hash table size must be strictly greater than map capacity");

   package Models is new SPARK.Containers.Functional.Maps
     (Key_Type        => Key_Type,
      Element_Type    => Value_Type,
      Equivalent_Keys => Equal);
   use type Models.Map;

   Max_Size : constant Positive := Map_Size;

   package Big_Ints renames SPARK.Big_Integers;
   use type Big_Ints.Big_Integer;

   type Reference_Type is new Integer range 0 .. Max_Size - 1;
   subtype Opt_Reference_Type is Reference_Type'Base
     range Reference_Type'First - 1 .. Reference_Type'Last;
   Null_Reference : constant Opt_Reference_Type := Opt_Reference_Type'First;

   type Hash_Map_Type is private
   with Default_Initial_Condition => Size (Hash_Map_Type) = 0 and
     Models.Is_Empty (Model (Hash_Map_Type));

   function Model (Map : Hash_Map_Type) return Models.Map
   with Ghost, Global => null;

   -- Number of currently stored key/value tuples
   function Size (Map : Hash_Map_Type) return Natural
   with
     Global => null,
     Post   => Big_Ints.To_Big_Integer (Size'Result) = Models.Length (Model (Map));

   -- True iff `Ref` currently denotes a live (used) slot of `Map`.  This is the
   -- "the reference is valid" contract gap closed: `Key`/`Value` may only be
   -- applied to a reference that is actually live, which `Find` guarantees for
   -- its result.  (Cf. Coq FMap `MapsTo`/`find` only being meaningful for keys
   -- in the map.)
   function Has_Reference (Map : Hash_Map_Type; Ref : Reference_Type) return Boolean
   with Ghost, Global => null;

   -- Get key from reference (obtained by function `Find` below)
   function Key (Map : Hash_Map_Type; Ref : Reference_Type) return Key_Type
   with Global => null, Pre => Has_Reference (Map, Ref);
   -- Correctness see under `Find` below

   -- Get value from reference (obtained by function `Find` below)
   function Value (Map : Hash_Map_Type; Ref : Reference_Type) return Value_Type
   with Global => null, Pre => Has_Reference (Map, Ref);
   -- Correctness see under `Find` below

   -- Try to find `Key` in `Map`. If the key is in the map, `Find'Result` points
   -- it, otherwise `Find'Result = Null_Reference`.
   function Find (Map : Hash_Map_Type; Key : Key_Type) return Opt_Reference_Type
   with
     Global => null,
     Post =>
       (Find'Result in Reference_Type) = Models.Has_Key (Model (Map), Key) and then
       (if Find'Result in Reference_Type
        then Has_Reference (Map, Find'Result) and then
          Hash_Maps.Key (Map, Find'Result) = Key and then
          Hash_Maps.Value (Map, Find'Result) = Models.Get (Model (Map), Key));

   -- Includes `(Key, Value)` tuple into map. If `Key` was already present, its
   -- old Value is discarded and replaced with `Value`. `Ref` points to the
   -- `(Key, Value)` pair afterwards.
   procedure Include
     (Map   : in out Hash_Map_Type;
      Key   :        Key_Type;
      Value :        Value_Type;
      Ref   :    out Reference_Type)
   with
     Global => null,
     --  Capacity is only required for a *new* key; including an already-present
     --  key is an in-place value update that consumes no slot, so it is allowed
     --  even at full capacity (hence the `or else Find ... in Reference_Type`).
     Pre    => Size (Map) < Max_Size or else Find (Map, Key) in Reference_Type,
     Post   =>
       (if Models.Has_Key (Model (Map'Old), Key)
        then Model (Map) = Models.Set (Model (Map'Old), Key, Value)
        else Model (Map) = Models.Add (Model (Map'Old), Key, Value)) and
       Ref = Find (Map, Key);

   -- Inserts `(Key, Value)` tuple into map if key not already present.
   procedure Insert
     (Map     : in out Hash_Map_Type;
      Key     :        Key_Type;
      Value   :        Value_Type;
      Ref     :    out Opt_Reference_Type)
   with
     Global => null,
     Pre  => Size (Map) < Max_Size,
     Post =>
       (Ref in Reference_Type) = not Models.Has_Key (Model (Map'Old), Key) and then
       (if Models.Has_Key (Model (Map'Old), Key)
        then Model (Map) = Model (Map'Old)
        else Model (Map) = Models.Add (Model (Map'Old), Key, Value) and
             Ref = Find (Map, Key));

   -- Inserts `(Key, Value)` tuple into map if key not already present.
   procedure Insert
     (Map     : in out Hash_Map_Type;
      Key     :        Key_Type;
      Value   :        Value_Type;
      Success :    out Boolean)
   with
     Global => null,
     Pre => Size (Map) < Max_Size,
     Post => Success = not Models.Has_Key (Model (Map'Old), Key) and then
       (if Models.Has_Key (Model (Map'Old), Key)
        then Model (Map) = Model (Map'Old)
        else Model (Map) = Models.Add (Model (Map'Old), Key, Value));

   -- Sets value of `Key` to `Value`, but only if `Key` was already present.
   procedure Update
     (Map   : in out Hash_Map_Type;
      Key   :        Key_Type;
      Value :        Value_Type;
      Ref   :    out Opt_Reference_Type)
   with
     Global => null,
     Post => (Ref in Reference_Type) = Models.Has_Key (Model (Map'Old), Key) and then
       (if Models.Has_Key (Model (Map'Old), Key)
        then Model (Map) = Models.Set (Model (Map'Old), Key, Value) and
          Ref = Find (Map, Key)
        else Model (Map) = Model (Map'Old));

   -- Sets value of `Key` to `Value`, but only if `Key` was already present.
   procedure Update
     (Map     : in out Hash_Map_Type;
      Key     :        Key_Type;
      Value   :        Value_Type;
      Success :    out Boolean)
   with
     Global => null,
     Post => Success = Models.Has_Key (Model (Map'Old), Key) and then
       (if Models.Has_Key (Model (Map'Old), Key)
        then Model (Map) = Models.Set (Model (Map'Old), Key, Value)
        else Model (Map) = Model (Map'Old));

   procedure Remove
     (Map     : in out Hash_Map_Type;
      Key     :        Key_Type;
      Success :    out Boolean)
   with
     Global => null,
     Post => Success = Models.Has_Key (Model (Map'Old), Key) and then
       (if Models.Has_Key (Model (Map'Old), Key)
        then Model (Map) = Models.Remove (Model (Map'Old), Key)
        else Model (Map) = Model (Map'Old));

   -- Make the map empty.
   procedure Clear (Map : out Hash_Map_Type)
   with
     Global => null,
     Post   => Size (Map) = 0 and Models.Is_Empty (Model (Map));

private

   type Opt_Index_Type is new Integer range -1 .. Hash_Size - 1;
   subtype Index_Type is Opt_Index_Type
     range Opt_Index_Type'First + 1 .. Opt_Index_Type'Last;
   Null_Index : constant Opt_Index_Type := Opt_Index_Type'First;

   subtype Size_Type is Index_Type'Base
     range 0 .. Index_Type (Reference_Type'Last) + 1;

   type Tuple_Type is record
      Key   : Key_Type;
      Value : Value_Type;
   end record;

   package Tup_Pools is new Pools
     (Index_Type   => Reference_Type,
      Element_Type => Tuple_Type);

   pragma Compile_Time_Error
     (Tup_Pools.Opt_Index_Type'First /= Opt_Reference_Type'First or
      Tup_Pools.Opt_Index_Type'Last /= Opt_Reference_Type'Last,
      "unmatched subtypes");

   type Ref_Slice is array (Index_Type range <>) of Opt_Reference_Type;
   subtype Ref_Array is Ref_Slice (Index_Type);

   function Hash_Index (Key : Key_Type) return Index_Type
   is (Index_Type (Hash (Key) mod Hash_Type (Hash_Size))); -- TODO: xor fold?

   function Occupied (Map : Hash_Map_Type; Index : Index_Type) return Boolean
   with Annotate => (GNATprove, Inline_For_Proof);

   -- Pool-consistency facts that the type invariant guarantees but which are
   -- not automatically assumed for body-internal subprograms: the tuple pool
   -- is Valid, and every non-null reference is a used pool cell.  Threading
   -- `Tups_Ok` through the internal lemmas' preconditions makes the
   -- `Tup_Pools.Get` calls in `Maps`/`Model_Rec` well-defined.
   function Tups_Ok (Map : Hash_Map_Type) return Boolean
   with Ghost, Annotate => (GNATprove, Inline_For_Proof);

   -- true if Low <= Index < Hi (modulo Index_Type'Size)
   function Between (Index, Low, Hi : Index_Type) return Boolean
   is (if Low <= Hi then Low <= Index and Index < Hi
       else Low <= Index or Index < Hi)
   with Ghost, Annotate => (GNATprove, Inline_For_Proof);

   function Maps
     (Map : Hash_Map_Type;
      Idx : Index_Type;
      Key : Key_Type)
     return Boolean
   with Pre => Tups_Ok (Map), Annotate => (GNATprove, Inline_For_Proof);

   function Keys_Consecutive (Map : Hash_Map_Type) return Boolean
   with Ghost, Pre => Tups_Ok (Map);

   function Count_Occupied (Refs : Ref_Slice) return Size_Type'Base
   with
     Subprogram_Variant => (Decreases => Refs'Length),
     Post => 0 <= Count_Occupied'Result
       and then Count_Occupied'Result <= Refs'Length;

   function Refs_Distinct (Refs : Ref_Slice) return Boolean
   with Ghost;

   procedure Count_Occupied_Null_Lemma (Refs : Ref_Array)
   with
     Ghost,
     Global   => null,
     Pre      => (for all I in Refs'Range => Refs (I) = Null_Reference),
     Post     => Count_Occupied (Refs) = 0,
     Annotate => (GNATprove, Automatic_Instantiation);

   procedure Count_Occupied_Full_Lemma (Refs : Ref_Array)
   with
     Ghost,
     Global => null,
     Pre  => (for all I in Refs'Range => Refs (I) /= Null_Reference),
     Post => Count_Occupied (Refs) = Refs'Length,
     Annotate => (GNATprove, Automatic_Instantiation);

   procedure Count_Occupied_Full_Lemma_Rev (Refs : Ref_Array)
   with
     Ghost,
     Global => null,
     Pre    => (for some I in Refs'Range => Refs (I) = Null_Reference),
     Post   => Count_Occupied (Refs) < Refs'Length,
     Annotate => (GNATprove, Automatic_Instantiation);

   function Count_Occupied (Refs : Ref_Slice) return Size_Type'Base
   is (if Refs'Length = 0 then 0
       elsif Refs (Refs'First) /= Null_Reference
       then 1 + Count_Occupied (Refs (Refs'First + 1 .. Refs'Last))
       else Count_Occupied (Refs (Refs'First + 1 .. Refs'Last)));

   function Refs_Distinct (Refs : Ref_Slice) return Boolean
   is (for all I in Refs'Range => (for all J in Refs'Range =>
       (if Refs (I) /= Null_Reference and Refs (I) = Refs (J)
        then I = J)));

   type Hash_Map_Type is record
     Size : Size_Type           := 0;
     Refs : Ref_Array           := (others => Null_Reference);
     Tups : Tup_Pools.Pool_Type := Tup_Pools.Make_Empty;
   end record
   with Type_Invariant =>
     Tup_Pools.Valid (Tups) and then
     (for all Ref of Hash_Map_Type.Refs =>
       (if Ref /= Null_Reference
        then Tup_Pools.Is_Used (Hash_Map_Type.Tups, Ref))) and then
     Refs_Distinct (Hash_Map_Type.Refs) and then
     Hash_Map_Type.Size = Count_Occupied (Refs) and then
     --  Capacity bound: the map never holds more than Max_Size entries.  With the
     --  strict Hash_Size > Map_Size guard this yields Size < Hash_Size, i.e. at
     --  least one free slot at all times (needed for Remove's backward shift to
     --  terminate at an empty slot rather than wrapping a full table).
     Hash_Map_Type.Size <= Size_Type (Max_Size) and then
     --  Pool free-list length bound: at least (Max_Size - Size) cells are free in
     --  the tuple pool.  Maintained by pure delta arithmetic (Store consumes one
     --  free cell while Size grows by one; Free is the mirror), with the empty
     --  pool as the base case (Make_Empty's Post).  This is what discharges the
     --  `not Is_Full (Pool)` precondition of Tup_Pools.Store in Include/Insert:
     --  Size < Max_Size  =>  free length > 0  =>  not Is_Full.
     Tup_Pools.Seqs.Length (Tup_Pools.Model (Tups).Free) >=
       Big_Ints.To_Big_Integer (Max_Size)
       - Big_Ints.To_Big_Integer (Integer (Hash_Map_Type.Size)) and then
     Keys_Consecutive (Hash_Map_Type);

   function Model_Rec
     (Map   : Hash_Map_Type;
      First : Index_Type'Base := Index_Type'First)
     return Models.Map
   with
     Ghost,
     Subprogram_Variant => (Increases => First),
     --  Total: needs only pool consistency, NOT Keys_Consecutive.  The guarded
     --  Add below keeps Models.Add's freshness precondition without a no-gap
     --  hypothesis, so Model_Rec can be evaluated on intermediate (mid-shift)
     --  arrays where the no-gap invariant is temporarily broken.
     Pre  => Tups_Ok (Map),
     Post => (for all K of Model_Rec'Result =>
              (for some I in First .. Index_Type'Last =>
                Map.Refs (I) /= Null_Reference and then
                Equal (Tup_Pools.Get (Map.Tups, Map.Refs (I)).Key, K))) ;

   function Model (Map : Hash_Map_Type) return Models.Map
   is (Model_Rec (Map));

   function Occupied (Map : Hash_Map_Type; Index : Index_Type) return Boolean
   is (Map.Refs (Index) /= Null_Reference);

   function Has_Reference (Map : Hash_Map_Type; Ref : Reference_Type) return Boolean
   is (Tup_Pools.Valid (Map.Tups) and then Tup_Pools.Is_Used (Map.Tups, Ref));

   function Tups_Ok (Map : Hash_Map_Type) return Boolean
   is (Tup_Pools.Valid (Map.Tups) and then
       (for all Ref of Map.Refs =>
         (if Ref /= Null_Reference
          then Tup_Pools.Is_Used (Map.Tups, Ref))));

   function Maps
     (Map : Hash_Map_Type;
      Idx : Index_Type;
      Key : Key_Type)
     return Boolean
   is (Occupied (Map, Idx) and then Equal (Tup_Pools.Get (Map.Tups, Map.Refs (Idx)).Key, Key));

   function Has_Value
     (Map : Hash_Map_Type;
      Idx : Index_Type;
      Value : Value_Type)
     return Boolean
   is (Occupied (Map, Idx) and then Tup_Pools.Get (Map.Tups, Map.Refs (Idx)).Value = Value)
   with Pre => Tups_Ok (Map);

   function Model_Rec
     (Map   : Hash_Map_Type;
      First : Index_Type'Base := Index_Type'First)
     return Models.Map
   is (if First in Index_Type
       then (declare
                Rest : constant Models.Map := Model_Rec (Map, First + 1);
             begin
                (if Occupied (Map, First)
                 then (if Models.Has_Key
                            (Rest, Tup_Pools.Get (Map.Tups, Map.Refs (First)).Key)
                       then Rest  -- duplicate key (never happens for a valid map)
                       else Models.Add
                         (Rest,
                          New_Key  =>
                            Tup_Pools.Get (Map.Tups, Map.Refs (First)).Key,
                          New_Item =>
                            Tup_Pools.Get (Map.Tups, Map.Refs (First)).Value))
                 else Rest))
       else Models.Empty_Map);

   function Key_Consecutive
     (Map  : Hash_Map_Type;
      Idx  : Index_Type;
      Key : Key_Type)
     return Boolean
   is (if Maps (Map, Idx, Key)
       then (for all J in Index_Type =>
              (if Between (J, Hash_Index (Key), Idx)
               then Occupied (Map, J) and not Maps (Map, J, Key))))
   with Ghost, Pre => Tups_Ok (Map), Annotate => (GNATprove, Inline_For_Proof);

   --  No-gap probe invariant, quantified directly over occupied SLOTS (each with
   --  its own key) rather than over a whole-key-universe set.  It is expressed
   --  over the finite `Index_Type`, so it needs no set-of-all-keys axiomatization
   --  and is directly maintainable as a loop invariant over slot indices.  Every
   --  lemma that re-establishes it does so by walking this slot domain.
   function Keys_Consecutive (Map : Hash_Map_Type) return Boolean
   is (for all Idx in Index_Type =>
        (if Occupied (Map, Idx)
         then Key_Consecutive
                (Map, Idx, Tup_Pools.Get (Map.Tups, Map.Refs (Idx)).Key)));

end Hash_Maps;
