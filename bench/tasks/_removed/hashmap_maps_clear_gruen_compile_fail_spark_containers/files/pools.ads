with SPARK.Containers.Functional.Vectors;
with SPARK.Containers.Functional.Maps;
with SPARK.Big_Integers;

-- Generic pool data type. Holds an `array (Index_Type) of Element_Type`, and
-- allows
-- - allocation of a free cell of the array to hold an element (`Store`),
-- - `Get`ting and `Set`ting the contents of a used cell,
-- - `Free`ing a used cell, making it free again.
-- Fully modeled and verified.

-- Based on the SPARK allocator example, see C. Dross & Y. Moy, "Abstract
-- Software Specifications and Automatic Proof of Refinement", 2016.

generic
   type Index_Type is range <>;
   type Element_Type is private;
package Pools
with
  SPARK_Mode,
  Initial_Condition => Valid (Empty_Pool)
is

   -- XXX try again with Type_Invariant!
   -- This may require external/internal facing defs

   subtype Opt_Index_Type is Index_Type'Base
     range Index_Type'First - 1 .. Index_Type'Last;
   subtype Seq_Index_Type is Opt_Index_Type'Base
     range Index_Type'First ..Opt_Index_Type'Base'Last;

   subtype Big_Integer is SPARK.Big_Integers.Big_Integer;
   use type Big_Integer;

   package Opt_Index_Conversions is new SPARK.Big_Integers.Signed_Conversions
     (Int => Opt_Index_Type'Base);

   package Maps is new SPARK.Containers.Functional.Maps
     (Key_Type => Index_Type,
      Element_Type => Element_Type);
   use all type Maps.Map;

   package Seqs is new SPARK.Containers.Functional.Vectors
     (Index_Type   => Seq_Index_Type,
      Element_Type => Index_Type);
   use all type Seqs.Sequence;

   function Big (I : Opt_Index_Type'Base) return Big_Integer renames
     Opt_Index_Conversions.To_Big_Integer;

   function Prepend (Seq : Seqs.Sequence; Elem : Index_Type) return Seqs.Sequence
   with
     Ghost,
     Annotate => (GNATprove, Inline_For_Proof),
     Pre => Seqs.Last (Seq) < Seq_Index_Type'Last;

   function Contains (Seq : Seqs.Sequence; Index : Index_Type) return Boolean
   with Annotate => (GNATprove, Inline_For_Proof);

   Capacity : constant Big_Integer := Big (Opt_Index_Type'Range_Length);

   -- Pool data type
   type Pool_Type is private;

   -- A pool where all cells are free
   Empty_Pool : constant Pool_Type;

   -- Model for the data structure.
   type Model_Type is record
      Used : Maps.Map;      -- Maps used cells to their contents
      Free : Seqs.Sequence; -- Holds contents of free list of pool
   end record
   with Ghost;

   -- True if free cells of `Pool` only have free successor cells (if any)
   function Welltyped (Pool : Pool_Type) return Boolean
   with Ghost;

   -- True if `Model` is indeed a model of `Pool`
   function Is_Model (Pool : Pool_Type; Model : Model_Type) return Boolean
   with Ghost;

   -- Obtain `Model` for `Pool`
   function Model (Pool : Pool_Type) return Model_Type
   with
     Ghost,
     Pre  => Welltyped (Pool),
     Post => Is_Model (Pool, Model'Result);

   -- True iff the cell at `Index` is still free
   function Is_Free (Pool : Pool_Type; Index : Index_Type) return Boolean
   with
     Pre  => Valid (Pool),
     Post => Is_Free'Result = Contains (Model (Pool).Free, Index);

   -- True iff the cell at `Index` is used
   function Is_Used (Pool : Pool_Type; Index : Index_Type) return Boolean
   with
     Pre  => Valid (Pool),
     Post => Is_Used'Result = not Is_Free (Pool, Index);

   -- True iff there is no more free cell
   function Is_Full (Pool : Pool_Type) return Boolean
   with
     Pre  => Valid (Pool),
     Post => Is_Full'Result = (Seqs.Length (Model (Pool).Free) = 0);

   -- Invariant of Pool_Type, preserved by all procedures
   function Valid (Pool : Pool_Type) return Boolean
   with Ghost;

   -- Store `Element` in `Pool`. The pool must not be full. The element is
   -- stored at `Index`.
   procedure Store
     (Pool    : in out Pool_Type;
      Element :        Element_Type;
      Index   :    out Index_Type)
   with
     Pre  => Valid (Pool) and then not Is_Full (Pool),
     Post => Valid (Pool) and then
       Seqs.Length (Model (Pool).Free) <= Capacity and then -- XXX can be removed?
       Model (Pool'Old).Free = Prepend (Model (Pool).Free, Index) and then
       not Maps.Has_Key (Model (Pool'Old).Used, Index) and then
       Model (Pool).Used = Maps.Add (Model (Pool'Old).Used, Index, Element);

   function Store_Spec
     (Old_Pool, New_Pool :  Pool_Type;
      Element :        Element_Type;
      Index   :    Index_Type)
     return Boolean
   is (Valid (Old_Pool) and then Valid (New_Pool) and then not Is_Full (Old_Pool) and then
       Model (Old_Pool).Free = Prepend (Model (New_Pool).Free, Index) and then
       not Maps.Has_Key (Model (Old_Pool).Used, Index) and then
     Model (New_Pool).Used = Maps.Add (Model (Old_Pool).Used, Index, Element))
   with Ghost;

   -- Get element of `Pool` at `Index`. The index must be used.
   function Get (Pool : Pool_Type; Index : Index_Type) return Element_Type
   with
     Pre  => Valid (Pool) and then Is_Used (Pool, Index),
     Post => Get'Result = Maps.Get (Model (Pool).Used, Index);

   -- Set element of `Pool` at `Index` to `Element`. The index must be used.
   procedure Set
     (Pool    : in out Pool_Type;
      Index   :        Index_Type;
      Element :        Element_Type)
   with
     Pre  => Valid (Pool) and then Is_Used (Pool, Index),
     Post => Valid (Pool) and then
       Model (Pool).Used
         = Maps.Set (Model (Pool'Old).Used, Index, Element) and then
       Model (Pool).Free = Model (Pool'Old).Free;

   -- Prove that the empty pool is valid; useful when assigning Empty_Pool.
   procedure Empty_Is_Valid
   with
     Ghost,
     Global => null,
     Post   => Valid (Empty_Pool) and then
       Seqs.Length (Model (Empty_Pool).Free) >= Big (Index_Type'Range_Length);

   -- Returns the empty pool, carrying its validity in the postcondition.  Unlike
   -- the deferred constant Empty_Pool (whose Valid-ness is only recoverable via
   -- the Empty_Is_Valid lemma), this function lets a *client* establish
   -- Valid (Tups) for a default-initialized aggregate that uses Make_Empty as the
   -- pool component's default expression -- which is how GNATprove discharges the
   -- type-invariant / Default_Initial_Condition check on the default value (cf.
   -- SPARK.Containers.Functional.Maps.Empty_Map, also a function with a Post).
   function Make_Empty return Pool_Type
   with Post => Valid (Make_Empty'Result) and then
     Seqs.Length (Model (Make_Empty'Result).Free) >= Big (Index_Type'Range_Length);


   -- Deallocate cell at `Index` from `Pool`. The index must be used, afterwards
   -- it's free again.
   procedure Free
     (Pool  : in out Pool_Type;
      Index :        Index_Type)
   with
     Pre  => Valid (Pool) and then Is_Used (Pool, Index),
     Post => Valid (Pool) and then
       Model (Pool).Used = Maps.Remove (Model (Pool'Old).Used, Index) and then
       Model (Pool).Free = Prepend (Model (Pool'Old).Free, Index) and then
       -- Preservation: all other indices keep their Is_Used status.
       (for all I in Index_Type =>
         (if I /= Index then Is_Used (Pool, I) = Is_Used (Pool'Old, I)));

private

   type Cell_Kind is (Used, Free);

   type Cell_Type (Kind : Cell_Kind := Free) is record
      case Kind is
        when Used =>
           Elem : Element_Type;
        when Free =>
           Next : Opt_Index_Type; -- Points to next free cell
      end case;
   end record;

   type Cell_Array is array (Index_Type) of Cell_Type;

   Fully_Linked_Array : constant Cell_Array
     := [for I in Index_Type => Cell_Type'
       (Kind => Free,
        Next => (if I < Index_Type'Last then I + 1 else Opt_Index_Type'First))];

   type Pool_Type is record
      First : Opt_Index_Type := Cell_Array'First; -- first free cell
      Cells : Cell_Array     := Fully_Linked_Array;
   end record;

   Empty_Pool : constant Pool_Type
     := (First => Index_Type'First,
         Cells => Fully_Linked_Array);

   -- Internal version of `Is_Free`. `Is_Free` leads to failed termination VCs.
   function Is_Free_Int (Pool : Pool_Type; Index : Index_Type) return Boolean
   with Annotate => (GNATprove, Inline_For_Proof);

   function Next (Pool : Pool_Type; Index : Index_Type) return Opt_Index_Type
   with Pre => Is_Free_Int (Pool, Index);

   -----------------------------------------------------------------------------

   function Is_Free_Int (Pool : Pool_Type; Index : Index_Type) return Boolean
   is (Pool.Cells (Index).Kind = Free);

   -----------------------------------------------------------------------------

   function Is_Free (Pool : Pool_Type; Index : Index_Type) return Boolean
   is (Is_Free_Int (Pool, Index));

   -----------------------------------------------------------------------------

   function Is_Used (Pool : Pool_Type; Index : Index_Type) return Boolean
   is (Pool.Cells (Index).Kind = Used);

   -----------------------------------------------------------------------------

   function Next (Pool : Pool_Type; Index : Index_Type) return Opt_Index_Type
   is (Pool.Cells (Index).Next);

   -----------------------------------------------------------------------------

   function Welltyped (Pool : Pool_Type) return Boolean
   is ((for all I in Pool.Cells'Range =>
       (if Is_Free_Int (Pool, I) and then Next (Pool, I) in Index_Type
        then Is_Free_Int (Pool, Next (Pool, I)))) and
       (if Pool.First in Index_Type then Is_Free_Int (Pool, Pool.First)));

   -----------------------------------------------------------------------------

   function Contains (Seq : Seqs.Sequence; Index : Index_Type) return Boolean
   is (for some I in Index_Type'First .. Seqs.Last (Seq) => Seqs.Get (Seq, I) = Index);

   -----------------------------------------------------------------------------

   function Prepend (Seq : Seqs.Sequence; Elem : Index_Type) return Seqs.Sequence
   is (Seqs.Add (Seq, Position => Index_Type'First, New_Item => Elem));

   -----------------------------------------------------------------------------

   function Is_Model (Pool : Pool_Type; Model : Model_Type) return Boolean
   is (Seqs.Length (Model.Free) <= Capacity and then
       (for all I in Index_Type =>
         Is_Free_Int (Pool, I) = not Maps.Has_Key (Model.Used, I)) and then
       (for all I in Index_Type =>
         (if not Is_Free_Int (Pool, I)
          then Maps.Get (Model.Used, I) = Pool.Cells (I).Elem)) and then
       (for all I in Index_Type =>
         (if Contains (Model.Free, I) then Is_Free_Int (Pool, I))) and then
       (for all I in Index_Type'First .. Seqs.Last (Model.Free) - 1 =>
         Pool.Cells (Seqs.Get (Model.Free, I)).Next
           = Seqs.Get (Model.Free, I + 1)) and then
       (for all I in Index_Type'First + 1 .. Seqs.Last (Model.Free) =>
         Pool.Cells (Seqs.Get (Model.Free, I - 1)).Next
           = Seqs.Get (Model.Free, I)) and then
       (for all J in Index_Type'First .. Seqs.Last (Model.Free) =>
         (for all K in Index_Type'First .. Seqs.Last (Model.Free) =>
           (if Seqs.Get (Model.Free, J) = Seqs.Get (Model.Free, K) then J = K))) and then
       (if Pool.First in Index_Type
        then Seqs.Length (Model.Free) > 0 and then
          Seqs.Get (Model.Free, Index_Type'First) = Pool.First
        else Seqs.Length (Model.Free) = 0) and then
       (if Seqs.Length (Model.Free) > 0 and then
         Pool.Cells (Seqs.Get (Model.Free, Seqs.Last (Model.Free))).Next in Index_Type
        then Contains
          (Model.Free,
           Pool.Cells (Seqs.Get (Model.Free, Seqs.Last (Model.Free))).Next)));

   -----------------------------------------------------------------------------

   function Valid (Pool : Pool_Type) return Boolean
   is (Welltyped (Pool) and then
       (declare
          F : constant Seqs.Sequence := Model (Pool).Free;
        begin
         (if Pool.First in Index_Type
          then Pool.Cells (Seqs.Get (F, Seqs.Last (F))).Next not in Index_Type) and then
         (for all I in Index_Type => (if Is_Free_Int (Pool, I) then Contains (F, I)))));

   -----------------------------------------------------------------------------

end Pools;
