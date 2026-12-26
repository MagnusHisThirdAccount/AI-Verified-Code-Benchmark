package body Hash_Maps
with SPARK_Mode
is
   use type Tup_Pools.Pool_Type;
   use type Tup_Pools.Maps.Map;

   function Successor (Idx : Index_Type) return Index_Type;

   --  No two occupied slots share a key.  Weaker than Keys_Consecutive but, unlike
   --  it, SURVIVES the backward shift (clear/move never change the multiset of
   --  occupied keys), so it can be carried as a Phase-2 loop invariant and is the
   --  hypothesis the model clear/move lemmas need (it makes every occupied key
   --  unique to its slot, hence absent from the rest of the recursive model).
   function Distinct_Keys (Map : Hash_Map_Type) return Boolean
   is (for all A in Index_Type =>
        (for all B in Index_Type =>
          (if Occupied (Map, A) and then Occupied (Map, B)
             and then Equal (Tup_Pools.Get (Map.Tups, Map.Refs (A)).Key,
                             Tup_Pools.Get (Map.Tups, Map.Refs (B)).Key)
           then A = B)))
   with Ghost, Pre => Tups_Ok (Map);

   --  No-gap probe property, but tolerating ONE designated empty slot `Hole`:
   --  every occupied slot's probe run is gap-free except possibly at `Hole`.
   --  This is the Algorithm-R loop invariant; with `Hole` collapsed away it is
   --  exactly `Keys_Consecutive`.
   function No_Gap_Except
     (Map  : Hash_Map_Type;
      Hole : Index_Type)
     return Boolean
   is (for all S in Index_Type =>
        (if Occupied (Map, S) then
           (for all T in Index_Type =>
             (if T /= Hole and then
                 Between
                   (T,
                    Hash_Index (Tup_Pools.Get (Map.Tups, Map.Refs (S)).Key),
                    S)
              then Occupied (Map, T) and then
                   not Maps
                     (Map, T, Tup_Pools.Get (Map.Tups, Map.Refs (S)).Key)))))
   with Ghost, Pre => Tups_Ok (Map);

   --  Phase-2 (backward-shift) loop invariant of Remove.  The two visually
   --  heaviest, self-contained groups -- the model side and the no-gap side -- are
   --  folded into the predicates below; the cheap base/frame facts and the
   --  existential provenance witness stay as individual loop invariants.  They are
   --  deliberately NOT all fused into one predicate: GNATprove discharges loop
   --  invariants per-pragma with in-iteration staging (a later invariant may use
   --  earlier ones already re-established this iteration), so a monolithic
   --  conjunction both loses that staging and overruns the solver (the base-group
   --  preservation in particular needs the per-pragma cut points).  Tups_Ok (Map)
   --  is its own invariant because these predicates' well-definedness
   --  (Maps / Model_Rec / No_Gap_Except) needs it as a precondition.
   --
   --  NB several base facts (Refs_Distinct, the Size relation, the pool-used facts
   --  behind Tups_Ok) read like the Hash_Map_Type Type_Invariant, but cannot be
   --  dropped: inside Remove the type invariant is suspended, and here it is
   --  actively, transiently VIOLATED -- Size is Count_Occupied + 1 and
   --  Keys_Consecutive is broken mid-shift -- so they must be threaded explicitly.

   --  Model side carried inline through the shift (totalised Model_Rec +
   --  Distinct_Keys make these well-defined and preservable per move).
   function Shift_Inv_Model
     (Map, Old_Map : Hash_Map_Type;
      Key          : Key_Type)
     return Boolean
   is
     (Distinct_Keys (Map)
      and then Model_Rec (Map) = Models.Remove (Model_Rec (Old_Map), Key))
   with Ghost,
        Pre      => Tups_Ok (Map) and then Tups_Ok (Old_Map) and then
                    --  Old_Map holds Key (Get_Index found it), so Models.Remove
                    --  is well-defined.
                    Models.Has_Key (Model_Rec (Old_Map), Key),
        Annotate => (GNATprove, Inline_For_Proof);

   --  Hole-adjusted no-gap facts (Algorithm R): the no-gap-except-Hole property
   --  (collapses to Keys_Consecutive once the Hole is removed at the empty-slot
   --  exit), that (Hole, J) is fully occupied, and that cells walked past the Hole
   --  are settled (the Hole is not in their probe run).
   function Shift_Inv_Gap
     (Map        : Hash_Map_Type;
      Hole, J    : Index_Type)
     return Boolean
   is
     (No_Gap_Except (Map, Hole)
      and then (for all T in Index_Type =>
                 (if Between (T, Successor (Hole), J) then Occupied (Map, T)))
      and then (for all S in Index_Type =>
                 (if Occupied (Map, S) and then Between (S, Successor (Hole), J)
                  then not Between
                         (Hole,
                          Hash_Index (Tup_Pools.Get (Map.Tups, Map.Refs (S)).Key),
                          S))))
   with Ghost,
        Pre      => Tups_Ok (Map),
        Annotate => (GNATprove, Inline_For_Proof);

   --  Cyclic-Between ordering helper (auto-proves): if the Hole lies in S's probe
   --  run [H, S) but J does not, and J /= S, then S lies in the open arc
   --  (Hole, J), i.e. [Successor (Hole), J).
   procedure Probe_Order_Lemma (H, S, Hole, J : Index_Type)
   with
     Ghost, Global => null,
     Pre  => Between (Hole, H, S) and then not Between (J, H, S) and then J /= S,
     Post => Between (S, Successor (Hole), J);

   --  In a not-completely-full table (Count_Occupied < Hash_Size - 1) with Idx
   --  already free, another free slot exists; returns such a witness S.  Remove
   --  uses it to show its Phase-2 walk reaches an empty slot before wrapping to
   --  Idx, so the (incorrect-on-full-tables) wrap case is unreachable.
   procedure Other_Free_Slot
     (Refs : Ref_Array; Idx : Index_Type; S : out Index_Type)
   with
     Ghost, Global => null,
     Pre  => Refs (Idx) = Null_Reference
             and then Count_Occupied (Refs) < Index_Type'Range_Length - 1,
     Post => S /= Idx and then Refs (S) = Null_Reference;

   --  Exit collapse: at the empty-slot exit of Remove's Phase-2 walk (J empty,
   --  J /= Hole), the hole-adjusted no-gap invariant (No_Gap_Except) plus
   --  SETTLED_AHEAD imply the Hole is in no occupied cell's probe run, hence
   --  Keys_Consecutive holds.  Ghost (the per-slot walk uses the ghost Between).
   procedure KC_From_No_Gap_At_Exit (Map : Hash_Map_Type; Hole, J : Index_Type)
   with
     Ghost, Global => null,
     Pre  => Tups_Ok (Map) and then
             No_Gap_Except (Map, Hole) and then
             not Occupied (Map, J) and then
             J /= Hole and then
             (for all S in Index_Type =>
               (if Occupied (Map, S) and then Between (S, Successor (Hole), J)
                then not Between
                       (Hole,
                        Hash_Index (Tup_Pools.Get (Map.Tups, Map.Refs (S)).Key),
                        S))),
     Post => Keys_Consecutive (Map);

   procedure Get_Index
     (Map   :     Hash_Map_Type;
      Key   :     Key_Type;
      Found : out Boolean;
      Idx   : out Opt_Index_Type)
   with
     Always_Terminates,
     Pre => Tups_Ok (Map) and then Keys_Consecutive (Map),
     Post =>
       (if Found
        then Idx in Index_Type and then
          Occupied (Map, Idx) and then
          Equal (Tup_Pools.Get (Map.Tups, Map.Refs (Idx)).Key, Key) and then
          Models.Has_Key (Model_Rec (Map), Key)
        else
          (for all J in Index_Type =>
            (if Occupied (Map, J) then
             not Equal (Tup_Pools.Get (Map.Tups, Map.Refs (J)).Key, Key))) and
          (if Idx in Index_Type
           then not Occupied (Map, Idx) and
                (for all J in Index_Type =>
                  (if Between (J, Hash_Index (Key), Idx) then Occupied (Map, J)))
           else (for all I in Index_Type => Occupied (Map, I))) and
          not Models.Has_Key (Model_Rec (Map), Key));

   procedure Count_Occupied_Set_Lemma
     (Old_Refs : Ref_Array;
      New_Refs : Ref_Array;
      Idx      : Index_Type;
      Ref      : Reference_Type)
   with
     Ghost,
     Global => null,
     Always_Terminates,
     Pre => Old_Refs (Idx) = Null_Reference and
       New_Refs = (Old_Refs with delta Idx => Ref),
     Post => Count_Occupied (New_Refs) = 1 + Count_Occupied (Old_Refs);

   procedure Keys_Consecutive_Insert_Lemma
     (Old_Map : Hash_Map_Type;
      New_Map : Hash_Map_Type;
      Idx     : Index_Type;
      Ref     : Reference_Type;
      Key     : Key_Type;
      Value   : Value_Type)
   with
     Ghost,
     Global => null,
     Always_Terminates,
     Pre =>
       Tups_Ok (Old_Map) and then
       Tups_Ok (New_Map) and then
       Keys_Consecutive (Old_Map) and then
       Old_Map.Size < Size_Type'Last and then
       (for all R of Old_Map.Refs => R /= Ref) and then
       not Occupied (Old_Map, Idx) and then
       (for all J in Index_Type => (if Between (J, Hash_Index (Key), Idx) then
                                    Occupied (Old_Map, J))) and then
       (for all J in Index_Type =>
         (if Occupied (Old_Map, J)
          then not Equal (Tup_Pools.Get (Old_Map.Tups, Old_Map.Refs (J)).Key, Key))) and then
       -- NOTE: freshness of Ref (the "R /= Ref" conjunct above) is what the
       -- proof needs; it is guaranteed by Store and survives deletion.  The
       -- old "Ref = First + Size" constraint assumed sequential allocation and
       -- is unprovable once Remove frees cells, so it has been dropped.
       -- New_Map = (Size => Old_Map.Size + 1,
       --            Refs => (Old_Map.Refs with delta Idx => Ref),
       --            Tups => (Old_Map.Tups with delta Ref => (Key, Value))),
       New_Map.Size = Old_Map.Size + 1 and then
       New_Map.Refs = (Old_Map.Refs with delta Idx => Ref) and then
       Tup_Pools.Store_Spec (Old_Pool => Old_Map.Tups,
                             New_Pool => New_Map.Tups,
                             Index    => Ref,
                             Element  => (Key, Value)),
     Post => Keys_Consecutive (New_Map);

   procedure Key_Consecutive_Insert_Lemma
     (Old_Map          : Hash_Map_Type;
      New_Map          : Hash_Map_Type;
      Idx              : Index_Type;
      Ref              : Reference_Type;
      Key, Other_Key : Key_Type;
      Value : Value_Type)
   with
     Ghost,
     Global => null,
     Always_Terminates,
     Pre =>
       Tups_Ok (Old_Map) and then
       Tups_Ok (New_Map) and then
       Keys_Consecutive (Old_Map) and then
       (for all R of Old_Map.Refs => R /= Ref) and then
       Old_Map.Size < Size_Type'Last and then
       not Occupied (Old_Map, Idx) and then
       (for all J in Index_Type =>
         (if Between (J, Hash_Index (Key), Idx) then
          Occupied (Old_Map, J))) and then
       (for all J in Index_Type =>
         (if Occupied (Old_Map, J)
          then not Equal (Tup_Pools.Get (Old_Map.Tups, Old_Map.Refs (J)).Key, Key))) and then
       --  (No "Ref = First + Size" here either: freshness above suffices.)
       New_Map.Size = Old_Map.Size + 1 and then
       New_Map.Refs = (Old_Map.Refs with delta Idx => Ref) and then
       Tup_Pools.Store_Spec (Old_Pool => Old_Map.Tups,
                             New_Pool => New_Map.Tups,
                             Index    => Ref,
                             Element  => (Key, Value)),
     Post => (for all I in Index_Type => Key_Consecutive (New_Map, I, Other_Key));

   procedure Model_Contains_Lemma
     (Map   : Hash_Map_Type;
      Idx   : Index_Type;
      Key   : Key_Type)
   with
     Ghost,
     Global => null,
     Pre => Tups_Ok (Map) and then
       Keys_Consecutive (Map) and then
       Occupied (Map, Idx) and then
       Maps (Map, Idx, Key),
     Post => Models.Has_Key (Model_Rec (Map), Key);

   procedure Model_Add_Key_Value_Lemma
     (New_Map : Hash_Map_Type;
      Old_Map : Hash_Map_Type;
      Idx     : Index_Type;
      Key     : Key_Type;
      Value   : Value_Type)
   with
     Ghost,
     Global => null,
     Pre => Tups_Ok (Old_Map) and then
       Tups_Ok (New_Map) and then
       Keys_Consecutive (Old_Map) and then
       Keys_Consecutive (New_Map) and then
       not Occupied (Old_Map, Idx) and then
       Maps (New_Map, Idx, Key) and then
       Has_Value (New_Map, Idx, Value) and then
       (for all I in Index_Type =>
         (if I /= Idx then New_Map.Refs (I) = Old_Map.Refs (I) and then
           (if New_Map.Refs (I) /= Null_Reference
            then Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)) =
              Tup_Pools.Get (Old_Map.Tups, Old_Map.Refs (I))))),
     Post => Model_Rec (New_Map) = Models.Add (Model_Rec (Old_Map), Key, Value);

   procedure Model_Set_Key_Value_Lemma
     (New_Map : Hash_Map_Type;
      Old_Map : Hash_Map_Type;
      Idx     : Index_Type;
      Key     : Key_Type;
      Value   : Value_Type)
   with
     Ghost,
     Global => null,
     Pre => Tups_Ok (Old_Map) and then
       Tups_Ok (New_Map) and then
       Keys_Consecutive (Old_Map) and then
       Keys_Consecutive (New_Map) and then
       Maps (Old_Map, Idx, Key) and then
       Models.Has_Key (Model_Rec (Old_Map), Key) and then
       (for all I in Index_Type =>
         (New_Map.Refs (I) = Old_Map.Refs (I) and then
           (if New_Map.Refs (I) /= Null_Reference
            then (if I /= Idx
                  then Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)) =
                    Tup_Pools.Get (Old_Map.Tups, Old_Map.Refs (I))
                  else Equal (Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)).Key, Tup_Pools.Get (Old_Map.Tups, New_Map.Refs (I)).Key) and
                    Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)).Value = Value)))),
     Post => Model_Rec (New_Map) = Models.Set (Model_Rec (Old_Map), Key, Value);

   --  Per-key analogue of Key_Consecutive_Insert_Lemma for the value-update
   --  path: a Tup_Pools.Set that overwrites cell Idx with the same key (only the
   --  Value changes) and leaves every other cell's contents identical preserves
   --  Key_Consecutive for an arbitrary Other_Key.  Refs are unchanged, so
   --  Occupied is unchanged, and the per-cell "maps Other_Key" predicate is
   --  unchanged (away from Idx the tuple is identical; at Idx the key is
   --  equivalent to the old key, and Equal is Logical_Equal in every instance).
   procedure Key_Consecutive_Set_Lemma
     (Old_Map        : Hash_Map_Type;
      New_Map        : Hash_Map_Type;
      Idx            : Index_Type;
      Key, Other_Key : Key_Type;
      Value          : Value_Type)
   with
     Ghost,
     Global => null,
     Always_Terminates,
     Pre =>
       Tups_Ok (Old_Map) and then
       Tups_Ok (New_Map) and then
       Keys_Consecutive (Old_Map) and then
       Maps (Old_Map, Idx, Key) and then
       (for all I in Index_Type =>
         (New_Map.Refs (I) = Old_Map.Refs (I) and then
           (if New_Map.Refs (I) /= Null_Reference
            then (if I /= Idx
                  then Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)) =
                    Tup_Pools.Get (Old_Map.Tups, Old_Map.Refs (I))
                  else Equal (Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)).Key,
                              Tup_Pools.Get (Old_Map.Tups, New_Map.Refs (I)).Key) and
                    Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)).Value = Value)))),
     Post => (for all I in Index_Type => Key_Consecutive (New_Map, I, Other_Key));

   --  Slot-domain lift of the above, mirroring Keys_Consecutive_Insert_Lemma:
   --  instantiate the per-key lemma at each occupied slot's own key to
   --  re-establish Keys_Consecutive after a value update.
   procedure Keys_Consecutive_Set_Lemma
     (Old_Map : Hash_Map_Type;
      New_Map : Hash_Map_Type;
      Idx     : Index_Type;
      Key     : Key_Type;
      Value   : Value_Type)
   with
     Ghost,
     Global => null,
     Always_Terminates,
     Pre =>
       Tups_Ok (Old_Map) and then
       Tups_Ok (New_Map) and then
       Keys_Consecutive (Old_Map) and then
       Maps (Old_Map, Idx, Key) and then
       (for all I in Index_Type =>
         (New_Map.Refs (I) = Old_Map.Refs (I) and then
           (if New_Map.Refs (I) /= Null_Reference
            then (if I /= Idx
                  then Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)) =
                    Tup_Pools.Get (Old_Map.Tups, Old_Map.Refs (I))
                  else Equal (Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)).Key,
                              Tup_Pools.Get (Old_Map.Tups, New_Map.Refs (I)).Key) and
                    Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)).Value = Value)))),
     Post => Keys_Consecutive (New_Map);

   procedure Model_Not_Contains_Lemma
     (Map   : Hash_Map_Type;
      Key   : Key_Type)
   with
     Ghost,
     Global => null,
     Pre => Tups_Ok (Map) and then
       Keys_Consecutive (Map) and then
       (for all Idx in Index_Type => (if Occupied (Map, Idx) then
                                      not Maps (Map, Idx, Key))),
     Post => not Models.Has_Key (Model_Rec (Map), Key);

   --  Ranged variant of Model_Not_Contains_Lemma: if Key is mapped by no occupied
   --  slot from First onward, it is absent from the sub-model Model_Rec(Map,First).
   --  Unlike the full-range version this needs NO Keys_Consecutive (it follows
   --  purely from the absence hypothesis), so it is usable on mid-shift arrays.
   procedure Model_Not_Contains_Ranged_Lemma
     (Map   : Hash_Map_Type;
      Key   : Key_Type;
      First : Index_Type)
   with
     Ghost,
     Global => null,
     Pre => Tups_Ok (Map) and then
       (for all Idx in Index_Type =>
         (if Idx >= First and then Occupied (Map, Idx)
          then not Maps (Map, Idx, Key))),
     Post => not Models.Has_Key (Model_Rec (Map, First), Key);

   --  Positive ranged variant: an occupied slot Idx >= First mapping Key makes
   --  Key present in the sub-model Model_Rec(Map,First).  (Needs no KC either.)
   procedure Model_Contains_Ranged_Lemma
     (Map   : Hash_Map_Type;
      Key   : Key_Type;
      Idx   : Index_Type;
      First : Index_Type)
   with
     Ghost,
     Global => null,
     Pre => Tups_Ok (Map) and then
       First <= Idx and then
       Maps (Map, Idx, Key),
     Post => Models.Has_Key (Model_Rec (Map, First), Key);

   --  Pure functional-map algebraic identities (prove via the extensional
   --  Models."="; see scratch/scratch_maps.adb).  Used to relate the model
   --  before/after the backward-shift's clear and move steps.

   --  Remove (Add (M, k, v), k) = M, when k was fresh in M.
   procedure Add_Remove_Inverse
     (M : Models.Map; K : Key_Type; V : Value_Type)
   with
     Ghost,
     Global => null,
     Pre    => not Models.Has_Key (M, K),
     Post   => Models.Remove (Models.Add (M, K, V), K) = M;

   --  Add (Remove (M, k), k, v) = M, when k was present in M with value v.
   procedure Remove_Add_Cancel
     (M : Models.Map; K : Key_Type; V : Value_Type)
   with
     Ghost,
     Global => null,
     Pre    => Models.Has_Key (M, K) and then Models.Get (M, K) = V,
     Post   => Models.Add (Models.Remove (M, K), K, V) = M;

   --  Add (Remove (M, k), k', v') = Remove (Add (M, k', v'), k), for k' /= k.
   procedure Remove_Add_Commute
     (M : Models.Map; K, KP : Key_Type; VP : Value_Type)
   with
     Ghost,
     Global => null,
     Pre    => Models.Has_Key (M, K)
       and then not Models.Has_Key (M, KP)
       and then not Equal (K, KP),
     Post   => Models.Add (Models.Remove (M, K), KP, VP)
             = Models.Remove (Models.Add (M, KP, VP), K);

   --  Inverse of Model_Add_Key_Value_Lemma: emptying the unique slot Idx that
   --  holds Key turns the model into Models.Remove of it.  Needs only
   --  Distinct_Keys (NOT Keys_Consecutive), so it applies to mid-shift arrays.
   procedure Model_Clear_Lemma
     (New_Map : Hash_Map_Type;
      Old_Map : Hash_Map_Type;
      Idx     : Index_Type;
      Key     : Key_Type;
      Value   : Value_Type)
   with
     Ghost,
     Global => null,
     Always_Terminates,
     Pre =>
       Tups_Ok (Old_Map) and then
       Tups_Ok (New_Map) and then
       Distinct_Keys (Old_Map) and then
       Maps (Old_Map, Idx, Key) and then
       Has_Value (Old_Map, Idx, Value) and then
       Models.Has_Key (Model_Rec (Old_Map), Key) and then
       not Occupied (New_Map, Idx) and then
       (for all I in Index_Type =>
         (if I /= Idx then New_Map.Refs (I) = Old_Map.Refs (I) and then
           (if New_Map.Refs (I) /= Null_Reference
            then Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)) =
                 Tup_Pools.Get (Old_Map.Tups, Old_Map.Refs (I))))),
     Post => Model_Rec (New_Map) = Models.Remove (Model_Rec (Old_Map), Key);

   --  Distinct-keys analogue of Model_Value_Lemma: the model's value at the key
   --  of slot Idx is that slot's value (no Keys_Consecutive needed).
   procedure Model_Value_Distinct_Lemma
     (Map : Hash_Map_Type;
      Key : Key_Type;
      Idx : Index_Type)
   with
     Ghost,
     Global => null,
     Pre  => Tups_Ok (Map) and then
       Distinct_Keys (Map) and then
       Maps (Map, Idx, Key),
     Post => Models.Has_Key (Model_Rec (Map), Key) and then
       Models.Get (Model_Rec (Map), Key)
         = Tup_Pools.Get (Map.Tups, Map.Refs (Idx)).Value;

   --  Relocating the ref at From into empty To (clearing From) preserves
   --  Distinct_Keys (the multiset of occupied keys is unchanged) and the frame.
   procedure Distinct_Keys_Move_Lemma
     (Before : Hash_Map_Type;
      After  : Hash_Map_Type;
      From   : Index_Type;
      To     : Index_Type)
   with
     Ghost,
     Global => null,
     Always_Terminates,
     Pre  => Tups_Ok (Before) and then
       Tups_Ok (After) and then
       Distinct_Keys (Before) and then
       From /= To and then
       Occupied (Before, From) and then
       not Occupied (Before, To) and then
       Before.Tups = After.Tups and then
       After.Refs = (Before.Refs with delta To   => Before.Refs (From),
                                        From => Null_Reference),
     Post => Distinct_Keys (After) and then
       Occupied (After, To) and then
       not Occupied (After, From) and then
       (for all I in Index_Type =>
         (if I /= To and then I /= From then After.Refs (I) = Before.Refs (I)));

   --  The elementary backward-shift move (relocate From's ref into empty To)
   --  leaves the functional model unchanged: Move = Clear(From) then re-Add at To,
   --  and Clear/Add over the same (key,value) cancel.
   procedure Model_Move_Lemma
     (Before : Hash_Map_Type;
      After  : Hash_Map_Type;
      From   : Index_Type;
      To     : Index_Type)
   with
     Ghost,
     Global => null,
     Always_Terminates,
     Pre  => Tups_Ok (Before) and then
       Tups_Ok (After) and then
       Distinct_Keys (Before) and then
       From /= To and then
       Occupied (Before, From) and then
       not Occupied (Before, To) and then
       Before.Tups = After.Tups and then
       After.Refs = (Before.Refs with delta To   => Before.Refs (From),
                                        From => Null_Reference),
     Post => Model_Rec (After) = Model_Rec (Before);

   --  The elementary Algorithm-R move preserves the hole-adjusted no-gap property,
   --  transferring the lone tolerated gap from `To` (filled) to `From` (emptied).
   --  Precondition `Between (To, H_From, From)` is exactly the move test: the hole
   --  `To` lies in the moved key's probe run, so relocating the cell there keeps
   --  the run gap-free.
   --  NB takes the "before" image as a Ref_Array (B_Refs) rather than a second
   --  Hash_Map_Type, and rebuilds the before-map INTERNALLY sharing After.Tups.
   --  This keeps Before.Tups the SAME logic term as After.Tups, so equal cells
   --  yield the same key term (hence the same Hash) without relying on pool
   --  equality -- the pool's functional-container components only have extensional
   --  "=", which the generic Hash need not respect (see [[spark-generic-equality-hash]]).
   procedure No_Gap_Move_Lemma
     (After  : Hash_Map_Type;
      B_Refs : Ref_Array;
      From   : Index_Type;
      To     : Index_Type)
   with
     Ghost,
     Global => null,
     Always_Terminates,
     Pre  => Tups_Ok (After) and then
       Tups_Ok (Hash_Map_Type'(Size => After.Size, Refs => B_Refs,
                               Tups => After.Tups)) and then
       Distinct_Keys (Hash_Map_Type'(Size => After.Size, Refs => B_Refs,
                                     Tups => After.Tups)) and then
       From /= To and then
       B_Refs (From) /= Null_Reference and then
       B_Refs (To) = Null_Reference and then
       No_Gap_Except (Hash_Map_Type'(Size => After.Size, Refs => B_Refs,
                                     Tups => After.Tups), To) and then
       Between
         (To,
          Hash_Index (Tup_Pools.Get (After.Tups, B_Refs (From)).Key),
          From) and then
       After.Refs = (B_Refs with delta To   => B_Refs (From),
                                    From => Null_Reference),
     Post => No_Gap_Except (After, From);

   --  One elementary backward-shift move (relocate the ref at From into the empty
   --  hole To, clearing From), bundling the four facts the shift loop must carry:
   --  Count_Occupied, the model, Distinct_Keys, and the hole-adjusted no-gap
   --  property (whose single tolerated gap transfers To -> From).  The body just
   --  chains the four elementary move lemmas, keeping Remove's move branch to one
   --  call instead of four with their own ghost-image plumbing.
   --  NB takes the before-image as a Ref_Array (B_Refs) and rebuilds the before
   --  map INTERNALLY sharing After.Tups (same idiom as No_Gap_Move_Lemma): this
   --  keeps Before.Tups the SAME logic term as After.Tups, so the no-gap premise
   --  carries across without a Tups-rewrite under quantifiers.
   procedure Shift_Move_Lemma
     (After  : Hash_Map_Type;
      B_Refs : Ref_Array;
      From   : Index_Type;
      To     : Index_Type)
   with
     Ghost,
     Global => null,
     Always_Terminates,
     Pre  => Tups_Ok (After) and then
       Tups_Ok (Hash_Map_Type'(Size => After.Size, Refs => B_Refs,
                               Tups => After.Tups)) and then
       Distinct_Keys (Hash_Map_Type'(Size => After.Size, Refs => B_Refs,
                                     Tups => After.Tups)) and then
       No_Gap_Except (Hash_Map_Type'(Size => After.Size, Refs => B_Refs,
                                     Tups => After.Tups), To) and then
       From /= To and then
       B_Refs (From) /= Null_Reference and then
       B_Refs (To) = Null_Reference and then
       Between
         (To,
          Hash_Index (Tup_Pools.Get (After.Tups, B_Refs (From)).Key),
          From) and then
       After.Refs = (B_Refs with delta To   => B_Refs (From),
                                    From => Null_Reference),
     Post => Count_Occupied (After.Refs) = Count_Occupied (B_Refs) and then
       Model_Rec (After)
         = Model_Rec (Hash_Map_Type'(Size => After.Size, Refs => B_Refs,
                                     Tups => After.Tups)) and then
       Distinct_Keys (After) and then
       No_Gap_Except (After, From);

   --  Keys_Consecutive (no-gap) implies Distinct_Keys: two occupied slots holding
   --  equivalent keys must be the same slot.  (If they differed, one would lie in
   --  the other's probe range — cyclic Between totality — contradicting no-gap.)
   procedure KC_Implies_Distinct_Lemma (Map : Hash_Map_Type)
   with
     Ghost,
     Global => null,
     Pre  => Tups_Ok (Map) and then Keys_Consecutive (Map),
     Post => Distinct_Keys (Map);

   procedure Count_Occupied_Model_Lemma (Map : Hash_Map_Type)
   with
     Ghost,
     Global => null,
     Pre    => Tups_Ok (Map) and then Keys_Consecutive (Map),
     Post   => Big_Ints.To_Big_Integer (Integer (Count_Occupied (Map.Refs)))
       = Models.Length (Model_Rec (Map));

   -- After setting Refs(Hole) := Null, Count_Occupied decreases by 1
   -- (requires Old_Refs(Hole) was non-null and New_Refs differs only there).
   procedure Count_Occupied_Remove_Lemma
     (Old_Refs : Ref_Array;
      New_Refs : Ref_Array;
      Hole     : Index_Type)
   with
     Ghost,
     Global => null,
     Always_Terminates,
     Pre  => Old_Refs (Hole) /= Null_Reference and then
             New_Refs = (Old_Refs with delta Hole => Null_Reference),
     Post => Count_Occupied (New_Refs) = Count_Occupied (Old_Refs) - 1;

   -- Moving the ref at From into the empty cell To (and clearing From) leaves
   -- Count_Occupied unchanged: +1 for filling To, -1 for clearing From.
   procedure Count_Occupied_Move_Lemma
     (Old_Refs : Ref_Array;
      New_Refs : Ref_Array;
      From     : Index_Type;
      To       : Index_Type)
   with
     Ghost,
     Global => null,
     Always_Terminates,
     Pre  => From /= To and then
             Old_Refs (To) = Null_Reference and then
             Old_Refs (From) /= Null_Reference and then
             New_Refs = (Old_Refs with delta To   => Old_Refs (From),
                                         From => Null_Reference),
     Post => Count_Occupied (New_Refs) = Count_Occupied (Old_Refs);

   -- Freeing the (now dead) pool cell `Freed` -- to which no live ref points --
   -- leaves the map unchanged as far as every contract-level observation goes:
   -- all live refs are still used, Keys_Consecutive still holds, and the model is
   -- identical.  (Folds the former Free_Preserves_Used / KC_Stable_After_Free /
   -- Model_Rec_Stable_After_Free, which shared this precondition and were only
   -- ever used together, here in Remove's Free step.)
   procedure Free_Preserves_Map
     (Map_Before : Hash_Map_Type;
      Map_After  : Hash_Map_Type;
      Freed      : Reference_Type)
   with
     Ghost,
     Global => null,
     Always_Terminates,
     Pre =>
       Tups_Ok (Map_Before) and then
       Tups_Ok (Map_After) and then
       Keys_Consecutive (Map_Before) and then
       Tup_Pools.Is_Used (Map_Before.Tups, Freed) and then
       Map_Before.Refs = Map_After.Refs and then
       Map_Before.Size = Map_After.Size and then
       (for all I in Index_Type => Map_Before.Refs (I) /= Freed) and then
       -- Only the freed entry changed in the pool.
       (for all I in Reference_Type =>
         (if I /= Freed and then Tup_Pools.Is_Used (Map_Before.Tups, I)
          then Tup_Pools.Is_Used (Map_After.Tups, I)
            and then Tup_Pools.Get (Map_Before.Tups, I)
                     = Tup_Pools.Get (Map_After.Tups, I))),
     Post =>
       (for all I in Index_Type =>
         (if Map_After.Refs (I) /= Null_Reference
          then Tup_Pools.Is_Used (Map_After.Tups, Map_After.Refs (I)))) and then
       Keys_Consecutive (Map_After) and then
       Model_Rec (Map_After) = Model_Rec (Map_Before);

   -- Model_Rec depends only on Refs and Tups: two maps that agree on both have
   -- the same model (used to carry the model equality across the Size update).
   procedure Model_Rec_Frame_Lemma
     (M1 : Hash_Map_Type;
      M2 : Hash_Map_Type)
   with
     Ghost,
     Global => null,
     Always_Terminates,
     Pre  => Tups_Ok (M1) and then Tups_Ok (M2) and then
       M1.Refs = M2.Refs and then M1.Tups = M2.Tups,
     Post => Model_Rec (M1) = Model_Rec (M2);

   -----------------------------------------------------------------------------

   function Successor (Idx : Index_Type) return Index_Type
   is (if Idx < Index_Type'Last then Idx + 1 else Index_Type'First);

   -- Non-ghost counterpart of the ghost `Between` used in Remove at runtime.
   function Between_RT (Index, Low, Hi : Index_Type) return Boolean
   is (if Low <= Hi then Low <= Index and Index < Hi
       else Low <= Index or Index < Hi)
   with Post => Between_RT'Result = Between (Index, Low, Hi);

   -----------------------------------------------------------------------------

   function Key (Map : Hash_Map_Type; Ref : Reference_Type) return Key_Type
   is (Tup_Pools.Get (Map.Tups, Ref).Key);

   -----------------------------------------------------------------------------

   function Value (Map : Hash_Map_Type; Ref : Reference_Type) return Value_Type
   is (Tup_Pools.Get (Map.Tups, Ref).Value);

   -----------------------------------------------------------------------------

   procedure Clear (Map : out Hash_Map_Type)
   is
   begin
      Map.Size := 0;
      Map.Refs := (others => Null_Reference);
      Map.Tups := Tup_Pools.Empty_Pool;
      Tup_Pools.Empty_Is_Valid;
      Count_Occupied_Null_Lemma (Map.Refs);
   end Clear;

   -----------------------------------------------------------------------------

   procedure Get_Index
     (Map   :     Hash_Map_Type;
      Key   :     Key_Type;
      Found : out Boolean;
      Idx   : out Opt_Index_Type)
    is
      Start  : constant Index_Type := Hash_Index (Key);
      Offset : Index_Type'Base := 0 with Ghost;
   begin
      Idx := Start;
      loop
         pragma Loop_Invariant (Idx in Index_Type);
         pragma Loop_Invariant (if Idx >= Start then Offset = Idx - Start);
         pragma Loop_Invariant
           (if Idx < Start
            then Offset = Index_Type'Last - Start + 1 + (Idx - Index_Type'First));
         pragma Loop_Invariant
           (for all I in Index_Type =>
             (if Between (I, Start, Idx)
              then Occupied (Map, I) and then
                not Equal (Tup_Pools.Get (Map.Tups, Map.Refs (I)).Key, Key)));
         pragma Loop_Variant (Increases => Offset);

         Found := Maps (Map, Idx, Key);
         exit when Found or else not Occupied (Map, Idx);

         Idx    := Successor (Idx);
         Offset := Offset + 1;
         if Idx = Start then
            Idx := Opt_Index_Type'First;
            exit;
         end if;
      end loop;

      if Found then
         Model_Contains_Lemma (Map, Idx, Key);
      elsif Idx not in Index_Type or else not Occupied (Map, Idx) then
         Model_Not_Contains_Lemma (Map, Key);
      end if;
   end Get_Index;

   -----------------------------------------------------------------------------

   function Size (Map : Hash_Map_Type) return Natural
   with Refined_Post => Size'Result = Natural (Map.Size) and then
     Big_Ints.To_Big_Integer (Size'Result) = Models.Length (Model (Map))
   is
   begin
      Count_Occupied_Model_Lemma (Map);
      return Natural (Map.Size);
   end Size;

   -----------------------------------------------------------------------------

   function Find (Map : Hash_Map_Type; Key : Key_Type) return Opt_Reference_Type
   with Refined_Post =>
     (Find'Result in Reference_Type) = Models.Has_Key (Model (Map), Key) and then
     (if Find'Result in Reference_Type
      then Has_Reference (Map, Find'Result) and then
        Hash_Maps.Key (Map, Find'Result) = Key and then
        Hash_Maps.Value (Map, Find'Result) = Models.Get (Model (Map), Key)) and then
     (if Find'Result in Reference_Type
      then (for some Idx in Index_Type =>
            Occupied (Map, Idx) and then
            Equal (Tup_Pools.Get (Map.Tups, Map.Refs (Idx)).Key, Key) and then
            Find'Result = Map.Refs (Idx)))
   is
      Found : Boolean;
      Idx   : Opt_Index_Type;
   begin
      Get_Index (Map, Key, Found => Found, Idx => Idx);
      if Found then
         --  Keys_Consecutive (type invariant) => Distinct_Keys; then the slot's
         --  value is the model's value at Key (Model_Value_Distinct_Lemma).
         KC_Implies_Distinct_Lemma (Map);
         Model_Value_Distinct_Lemma (Map, Key, Idx);
         return Map.Refs (Idx);
      else
         return Null_Reference;
      end if;
   end Find;

   -----------------------------------------------------------------------------

   procedure Include
     (Map   : in out Hash_Map_Type;
      Key   :        Key_Type;
      Value :        Value_Type;
      Ref   :    out Reference_Type)
   is
      R : Opt_Reference_Type;
   begin
      --  Include = "set the value if Key is present, else add it" -- reuse the
      --  proven Update / Insert contracts (and their Ref = Find handling) instead
      --  of duplicating the add/set lemma plumbing.  Branch on the side-effect-free
      --  Find so the absent case keeps Map at its entry value: then Include's
      --  precondition disjunct (Find in Reference) is exactly the negated guard,
      --  giving Insert its Size < Max_Size capacity directly.  Both calls return a
      --  live reference to (Key, Value), and set the model to Set resp. Add.
      if Find (Map, Key) in Reference_Type then
         Update (Map => Map, Key => Key, Value => Value, Ref => R);
      else
         Insert (Map => Map, Key => Key, Value => Value, Ref => R);
      end if;
      Ref := R;
   end Include;

   -----------------------------------------------------------------------------

   procedure Insert
     (Map     : in out Hash_Map_Type;
      Key     :        Key_Type;
      Value   :        Value_Type;
      Ref     :    out Opt_Reference_Type)
   is
      Old_Map : constant Hash_Map_Type := Map with Ghost;
      Found   : Boolean;
      Idx     : Opt_Index_Type;
   begin
      Get_Index (Map, Key, Found => Found, Idx => Idx);
      if not Found then
         Tup_Pools.Store (Pool => Map.Tups, Index => Ref, Element => (Key, Value));
         Map.Refs (Idx) := Ref;
         Map.Size := Map.Size + 1;

         Count_Occupied_Set_Lemma
           (Old_Refs => Old_Map.Refs,
            New_Refs => Map.Refs,
            Idx      => Idx,
            Ref      => Ref);
         Keys_Consecutive_Insert_Lemma
           (Old_Map  => Old_Map,
            New_Map  => Map,
            Idx      => Idx,
            Ref      => Ref,
            Key      => Key,
            Value    => Value);
         Model_Add_Key_Value_Lemma
           (New_Map => Map,
            Old_Map => Old_Map,
            Idx     => Idx,
            Key     => Key,
            Value   => Value);
         --  Stabilize `Ref = Find (Map, Key)` in the flakier Map_Size=4 instance:
         --  Key now sits at slot Idx, and (by Keys_Consecutive) no other slot
         --  holds it, so Find -- which returns the ref of the unique slot with
         --  Key -- yields Map.Refs (Idx) = Ref.
         pragma Assert (Maps (Map, Idx, Key));
         pragma Assert
           (for all J in Index_Type => (if Maps (Map, J, Key) then J = Idx));
      else
         Ref := Null_Reference;
      end if;
   end Insert;

   -----------------------------------------------------------------------------

   procedure Insert
     (Map     : in out Hash_Map_Type;
      Key     :        Key_Type;
      Value   :        Value_Type;
      Success :    out Boolean)
   is
      Ref : Opt_Reference_Type;
   begin
      Insert (Map => Map, Key => Key, Value => Value, Ref => Ref);
      Success := Ref in Reference_Type;
   end Insert;

   -----------------------------------------------------------------------------

   procedure Update
     (Map   : in out Hash_Map_Type;
      Key   :        Key_Type;
      Value :        Value_Type;
      Ref   :    out Opt_Reference_Type)
   is
      Old_Map : constant Hash_Map_Type := Map with Ghost;
      Idx     : Opt_Index_Type;
      Found   : Boolean;
   begin
      Get_Index (Map, Key, Found => Found, Idx => Idx);

      if Found then
         Ref := Map.Refs (Idx);
         Tup_Pools.Set (Pool => Map.Tups, Index => Ref, Element => (Key, Value));

         --  The value-only update preserves Keys_Consecutive (Model_Set's Pre).
         Keys_Consecutive_Set_Lemma
           (Old_Map => Old_Map,
            New_Map => Map,
            Idx     => Idx,
            Key     => Key,
            Value   => Value);
         Model_Set_Key_Value_Lemma
           (New_Map => Map,
            Old_Map => Old_Map,
            Idx     => Idx,
            Key     => Key,
            Value   => Value);
      else
         Ref := Null_Reference;
      end if;
      pragma Assert (Refs_Distinct (Map.Refs));
      pragma Assert (Map.Size = Count_Occupied (Map.Refs));
      pragma Assert (Keys_Consecutive (Map));
   end Update;

   -----------------------------------------------------------------------------

   procedure Update
     (Map     : in out Hash_Map_Type;
      Key     :        Key_Type;
      Value   :        Value_Type;
      Success :    out Boolean)
   is
      Ref : Opt_Reference_Type;
   begin
      Update (Map => Map, Key => Key, Value => Value, Ref => Ref);
      Success := Ref in Reference_Type;
   end Update;

   -----------------------------------------------------------------------------

   procedure Probe_Order_Lemma (H, S, Hole, J : Index_Type) is null;

   -----------------------------------------------------------------------------

   procedure Other_Free_Slot
     (Refs : Ref_Array; Idx : Index_Type; S : out Index_Type)
   is
   begin
      for K in Index_Type loop
         if K /= Idx and then Refs (K) = Null_Reference then
            S := K;
            return;
         end if;
         pragma Loop_Invariant
           (for all P in Index_Type'First .. K =>
             (P = Idx or else Refs (P) /= Null_Reference));
      end loop;
      --  Not found => every slot but Idx is occupied => Count_Occupied =
      --  Hash_Size - 1, contradicting the precondition.  So this is dead code.
      for I in reverse Index_Type loop
         pragma Loop_Invariant
           (Count_Occupied (Refs (I .. Index_Type'Last))
            = (Index_Type'Last - I + 1) - (if Idx >= I then 1 else 0));
      end loop;
      pragma Assert (Count_Occupied (Refs) = Index_Type'Range_Length - 1);
      pragma Assert (False);
      S := Idx;  --  unreachable; satisfies the out-parameter assignment rule
   end Other_Free_Slot;

   -----------------------------------------------------------------------------

   procedure KC_From_No_Gap_At_Exit (Map : Hash_Map_Type; Hole, J : Index_Type)
   is
   begin
      --  Establish "the Hole is in no occupied cell's probe run".
      for S in Index_Type loop
         if Occupied (Map, S)
           and then Between
                      (Hole,
                       Hash_Index (Tup_Pools.Get (Map.Tups, Map.Refs (S)).Key),
                       S)
         then
            --  J is empty (so /= the occupied S) and, by No_Gap_Except at T := J,
            --  is not in S's probe run; Probe_Order then puts S in (Hole, J),
            --  contradicting SETTLED_AHEAD.
            pragma Assert (J /= S);
            pragma Assert
              (not Between
                 (J,
                  Hash_Index (Tup_Pools.Get (Map.Tups, Map.Refs (S)).Key),
                  S));
            Probe_Order_Lemma
              (Hash_Index (Tup_Pools.Get (Map.Tups, Map.Refs (S)).Key),
               S, Hole, J);
            pragma Assert (Between (S, Successor (Hole), J));
            pragma Assert (False);
         end if;
         pragma Loop_Invariant
           (for all P in Index_Type'First .. S =>
             (if Occupied (Map, P)
              then not Between
                     (Hole,
                      Hash_Index (Tup_Pools.Get (Map.Tups, Map.Refs (P)).Key),
                      P)));
      end loop;
      --  No_Gap_Except (exempting Hole) + "Hole in no probe" = Keys_Consecutive.
      pragma Assert (Keys_Consecutive (Map));
   end KC_From_No_Gap_At_Exit;

   -----------------------------------------------------------------------------

   procedure Remove
     (Map     : in out Hash_Map_Type;
      Key     :        Key_Type;
      Success :    out Boolean)
   is
      Old_Map  : constant Hash_Map_Type := Map with Ghost;
      Idx      : Opt_Index_Type;
      Hole     : Index_Type;
      J        : Index_Type;
      Orig_Ref : Reference_Type;
      Offset   : Index_Type'Base := 0 with Ghost;
      Free_Slot : Index_Type with Ghost;  --  a free slot kept in the frame [J,Idx)
   begin
      Get_Index (Map, Key, Found => Success, Idx => Idx);

      if not Success then
         return;
      end if;

      Orig_Ref := Map.Refs (Idx);

      -- Phase 1: clear the key's slot.
      Map.Refs (Idx) := Null_Reference;

      -- Count_Occupied decreased by 1.
      Count_Occupied_Remove_Lemma
        (Old_Refs => Old_Map.Refs, New_Refs => Map.Refs, Hole => Idx);

      --  Model side, established INLINE (no opaque lemma): Old_Map has no-gap, so
      --  its keys are distinct; clearing Idx (the unique slot for Key) turns the
      --  model into Models.Remove of it.  Both facts are carried as Phase-2 loop
      --  invariants below and preserved by every move.
      KC_Implies_Distinct_Lemma (Old_Map);
      Model_Clear_Lemma
        (New_Map => Map,
         Old_Map => Old_Map,
         Idx     => Idx,
         Key     => Key,
         Value   => Tup_Pools.Get (Old_Map.Tups, Old_Map.Refs (Idx)).Value);

      Hole := Idx;
      J    := Successor (Idx);

      --  The table is never completely full: Size <= Max_Size < Hash_Size (the
      --  instantiation guard).  After Phase 1 that leaves another free slot
      --  besides Idx, which we keep in the unprocessed frame [J, Idx) so the
      --  Phase-2 walk reaches an empty slot BEFORE wrapping back to Idx -- the
      --  full-table wrap case (on which backward shift would be incorrect) is
      --  thus unreachable.  Max_Size < Hash_Size is guaranteed by the
      --  Compile_Time_Error guard (Hash_Size > Map_Size = Max_Size).
      pragma Assume (Max_Size < Index_Type'Range_Length);
      pragma Assert (Count_Occupied (Map.Refs) = Map.Size - 1);
      pragma Assert (Count_Occupied (Map.Refs) < Index_Type'Range_Length - 1);
      Other_Free_Slot (Map.Refs, Idx, Free_Slot);

      -- Phase 2: backward shift.  Note: Keys_Consecutive is temporarily
      -- broken after Phase 1 (elements through Idx are disrupted).
      -- We do NOT maintain Model_Rec or Keys_Consecutive here; it is
      -- re-established at the empty-slot exit by KC_From_No_Gap_At_Exit.
      while Map.Refs (J) /= Null_Reference loop
         pragma Loop_Variant (Increases => Offset);
         --  Loop-control arithmetic (termination): J never re-enters Idx at the
         --  top, and Offset counts the steps walked from Idx (ties Offset to J's
         --  position so the bound is inductive; mirrors the Get_Index walk).
         pragma Loop_Invariant (J /= Idx);
         pragma Loop_Invariant
           (if J > Idx then Offset = J - Idx - 1
            else Offset = (Index_Type'Last - Idx) + (J - Index_Type'First));
         pragma Loop_Invariant (Offset < Index_Type'Range_Length);
         --  Pool consistency (needed for the predicates' well-definedness below).
         pragma Loop_Invariant (Tups_Ok (Map));
         --  Base/frame facts (kept individual: their preservation relies on the
         --  per-pragma cut points; see the Shift_Inv_* header comment).
         pragma Loop_Invariant (not Occupied (Map, Hole));
         pragma Loop_Invariant (Refs_Distinct (Map.Refs));
         pragma Loop_Invariant (Map.Tups = Old_Map.Tups);
         pragma Loop_Invariant (Map.Size = Count_Occupied (Map.Refs) + 1);
         pragma Loop_Invariant
           (for all I in Index_Type => Map.Refs (I) /= Orig_Ref);
         --  Every non-null ref in Map came from Old_Map at some position.
         pragma Loop_Invariant
           (for all I in Index_Type =>
             (if Map.Refs (I) /= Null_Reference
              then (for some P in Index_Type => Old_Map.Refs (P) = Map.Refs (I))));
         pragma Loop_Invariant (Between (Hole, Idx, J));
         --  (FRAME) the not-yet-processed arc [J, Idx) is still exactly Old_Map.
         pragma Loop_Invariant
           (for all S in Index_Type =>
             (if Between (S, J, Idx) then Map.Refs (S) = Old_Map.Refs (S)));
         --  (FREE_SLOT) a free slot always waits in the unprocessed frame [J, Idx),
         --  so the walk exits via the empty-slot test, never via "exit when J = Idx".
         pragma Loop_Invariant (Between (Free_Slot, J, Idx));
         pragma Loop_Invariant (not Occupied (Map, Free_Slot));
         --  Model side and hole-adjusted no-gap side (folded; see decls).
         pragma Loop_Invariant (Shift_Inv_Model (Map, Old_Map, Key));
         pragma Loop_Invariant (Shift_Inv_Gap (Map, Hole, J));

         --  Free_Slot is empty while J is occupied, so they differ; hence the
         --  frame [J, Idx) is non-empty and J is not the slot just before Idx.
         pragma Assert (Free_Slot /= J);

         declare
            K_J : constant Key_Type   :=
              Tup_Pools.Get (Map.Tups, Map.Refs (J)).Key;
            H_J : constant Index_Type := Hash_Index (K_J);
         begin
            --  Move iff the Hole lies in K_J's probe run, i.e. NOT in the closed
            --  cyclic interval (Hole, J] of "settled" hashes.  NB the upper bound
            --  is Successor (J): a cell already at its home slot (H_J = J) must NOT
            --  be moved, otherwise it becomes unreachable from its hash (the run
            --  test must keep J itself in the leave-set).
            if not Between_RT (H_J, Successor (Hole), Successor (J)) then
               declare
                  Map_Pre : constant Hash_Map_Type := Map with Ghost;
               begin
                  pragma Assert (J /= Hole);  --  J occupied, Hole empty.
                  --  Move test: the Hole is in K_J's probe run (cyclic identity
                  --  with the runtime Between_RT guard above).
                  pragma Assert (Between (Hole, H_J, J));
                  Map.Refs (Hole) := Map.Refs (J);
                  Map.Refs (J)    := Null_Reference;
                  --  One elementary move: preserves Count_Occupied, the model and
                  --  Distinct_Keys, and transfers the tolerated gap Hole -> J.
                  Shift_Move_Lemma
                    (After => Map, B_Refs => Map_Pre.Refs, From => J, To => Hole);
               end;
               Hole := J;
            end if;
         end;

         J      := Successor (J);
         Offset := Offset + 1;
         --  The frame [J_old, Idx) held a free slot other than J_old, so
         --  Successor (J_old) /= Idx: the wrap exit below is dead code.
         pragma Assert (J /= Idx);
         exit when J = Idx;
      end loop;

      --  A3 (collapse).  The loop only exits via the empty-slot test (the wrap
      --  exit is dead, see the J /= Idx assertion above), so Map.Refs (J) is null
      --  and J /= Hole (Hole is in [Idx, J)).  KC_From_No_Gap_At_Exit then
      --  collapses the hole-adjusted no-gap invariant to Keys_Consecutive.
      pragma Assert (not Occupied (Map, J));
      pragma Assert (J /= Hole);
      KC_From_No_Gap_At_Exit (Map, Hole, J);

      --  The model equality (Shift_Inv_Model) and Refs_Distinct hold at loop exit
      --  and Map is unchanged by the ghost collapse above, so they carry forward
      --  without restatement.  The Size update leaves Model_Rec unchanged (it
      --  reads only Refs and Tups -- Model_Rec_Frame_Lemma); restate the model
      --  equality once afterwards so it survives into the Free step below.
      declare
         Map_Pre_Size : constant Hash_Map_Type := Map with Ghost;
      begin
         Map.Size := Map.Size - 1;
         Model_Rec_Frame_Lemma (Map_Pre_Size, Map);
      end;
      pragma Assert (Model_Rec (Map) = Models.Remove (Model_Rec (Old_Map), Key));

      -- Free the pool entry.
      pragma Assert (for all I in Index_Type => Map.Refs (I) /= Orig_Ref);
      pragma Assert (Tup_Pools.Is_Used (Map.Tups, Orig_Ref));
      declare
         Map_Before : constant Hash_Map_Type := Map with Ghost;
      begin
         Tup_Pools.Free (Map.Tups, Index => Orig_Ref);
         --  Free preserves every surviving cell's contents.  Anchor the chain
         --  explicitly so Free_Preserves_Map's precondition discharges
         --  deterministically (resource-borderline in the small Map_Size=4
         --  instance otherwise): Free's used-map dropped exactly Orig_Ref, and
         --  Maps.Remove preserves the element of every other key (Elements_Equal),
         --  which Get reads through (Get = Maps.Get (Model.Used, .)).
         pragma Assert
           (Tup_Pools.Model (Map.Tups).Used
            = Tup_Pools.Maps.Remove
                (Tup_Pools.Model (Map_Before.Tups).Used, Orig_Ref));
         pragma Assert
           (for all I in Reference_Type =>
             (if I /= Orig_Ref and then Tup_Pools.Is_Used (Map_Before.Tups, I)
              then Tup_Pools.Is_Used (Map.Tups, I)
                and then Tup_Pools.Get (Map.Tups, I)
                         = Tup_Pools.Get (Map_Before.Tups, I)));
         Free_Preserves_Map
           (Map_Before => Map_Before,
            Map_After  => Map,
            Freed      => Orig_Ref);
      end;
   end Remove;

   -----------------------------------------------------------------------------
   -- Only proofs below
   -----------------------------------------------------------------------------

   procedure Model_Contains_Lemma
     (Map   : Hash_Map_Type;
      Idx   : Index_Type;
      Key   : Key_Type)
   is
   begin
      for I in reverse Index_Type loop
         pragma Loop_Invariant
         (if I > Idx
          then not Models.Has_Key (Model_Rec (Map, I), Key));
         pragma Loop_Invariant
         (if I <= Idx
          then Models.Has_Key (Model_Rec (Map, I), Key));
      end loop;
   end Model_Contains_Lemma;

   -----------------------------------------------------------------------------

   procedure Model_Add_Key_Value_Lemma
     (New_Map : Hash_Map_Type;
      Old_Map : Hash_Map_Type;
      Idx     : Index_Type;
      Key     : Key_Type;
      Value   : Value_Type)
   is
      procedure Aux (I : Index_Type)
      with
        Pre => Tups_Ok (Old_Map) and then
          Tups_Ok (New_Map) and then
          Keys_Consecutive (Old_Map) and then
          Keys_Consecutive (New_Map) and then
          not Occupied (Old_Map, Idx) and then
          Maps (New_Map, Idx, Key) and then
          Has_Value (New_Map, Idx, Value) and then
          (for all I in Index_Type =>
            (if I /= Idx then New_Map.Refs (I) = Old_Map.Refs (I) and then
              (if New_Map.Refs (I) /= Null_Reference
               then Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)) =
                 Tup_Pools.Get (Old_Map.Tups, Old_Map.Refs (I))))) and then
          I < Idx and then
          Model_Rec (New_Map, I + 1)
            = Models.Add (Model_Rec (Old_Map, I + 1), Key, Value),
        Post => Model_Rec (New_Map, I)
            = Models.Add (Model_Rec (Old_Map, I), Key, Value);

      procedure Aux (I : Index_Type)
      is
      begin
         if Occupied (New_Map, I) then
            pragma Assert (Model_Rec (New_Map, I)
              = Models.Add (Model_Rec (New_Map, I + 1),
                            Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)).Key,
                            Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)).Value));
            pragma Assert (Model_Rec (Old_Map, I)
              = Models.Add (Model_Rec (Old_Map, I + 1),
                            Tup_Pools.Get (Old_Map.Tups, New_Map.Refs (I)).Key,
                            Tup_Pools.Get (Old_Map.Tups, Old_Map.Refs (I)).Value));
            pragma Assert (Model_Rec (New_Map, I)
              = Models.Add (Model_Rec (Old_Map, I), Key, Value));
         else
            pragma Assert (Model_Rec (New_Map, I)
              = Models.Add (Model_Rec (Old_Map, I), Key, Value));
         end if;
      end Aux;

   begin
      for I in reverse Index_Type loop
         if I < Idx then
            Aux (I);
         end if;
         pragma Loop_Invariant
           (if I > Idx
            then Model_Rec (New_Map, I) = Model_Rec (Old_Map, I));
         pragma Loop_Invariant
           (if I = Idx
            then Model_Rec (New_Map, I)
              = Models.Add (Model_Rec (Old_Map, I), Key, Value));
         pragma Loop_Invariant
           (if I < Idx
            then Model_Rec (New_Map, I)
              = Models.Add (Model_Rec (Old_Map, I), Key, Value));
      end loop;
   end Model_Add_Key_Value_Lemma;

   -----------------------------------------------------------------------------

   procedure Model_Set_Key_Value_Lemma
     (New_Map : Hash_Map_Type;
      Old_Map : Hash_Map_Type;
      Idx     : Index_Type;
      Key     : Key_Type;
      Value   : Value_Type)
   is
      procedure Key_Present
        (Old_Map : Hash_Map_Type;
         Idx     : Index_Type;
         Key     : Key_Type)
      with
        Pre => Tups_Ok (Old_Map) and then
          Keys_Consecutive (Old_Map) and then
          Maps (Old_Map, Idx, Key) and then
          Models.Has_Key (Model_Rec (Old_Map), Key),
        Post => (for all I in Index_Type =>
          (if I <= Idx then Models.Has_Key (Model_Rec (Old_Map, I), Key)));

      procedure Key_Present
        (Old_Map : Hash_Map_Type;
         Idx     : Index_Type;
         Key     : Key_Type)
      is
      begin
         for J in reverse Index_Type loop
            pragma Loop_Invariant
              (for all I in Index_Type => (if I >= J then (if I > Idx
               then not Models.Has_Key (Model_Rec (Old_Map, I), Key))));
            pragma Loop_Invariant
              (for all I in Index_Type => (if I >= J then (if I <= Idx
               then Models.Has_Key (Model_Rec (Old_Map, I), Key))));
         end loop;
      end Key_Present;
   begin
      Key_Present (Old_Map, Idx, Key);
      for I in reverse Index_Type loop
         pragma Loop_Invariant
           (if I > Idx
            then Model_Rec (New_Map, I) = Model_Rec (Old_Map, I));
         pragma Loop_Invariant
           (if I = Idx
            then Model_Rec (New_Map, I) = Models.Set (Model_Rec (Old_Map, I), Key, Value));
         pragma Loop_Invariant
           (if I < Idx
            then Model_Rec (New_Map, I) = Models.Set (Model_Rec (Old_Map, I), Key, Value));
      end loop;
   end Model_Set_Key_Value_Lemma;

   -----------------------------------------------------------------------------

   procedure Model_Not_Contains_Lemma
     (Map   : Hash_Map_Type;
      Key   : Key_Type)
   is null;

   -----------------------------------------------------------------------------

   procedure Model_Not_Contains_Ranged_Lemma
     (Map   : Hash_Map_Type;
      Key   : Key_Type;
      First : Index_Type)
   is
   begin
      for I in reverse Index_Type loop
         --  Reverse induction: every sub-model from I (>= First) on omits Key.
         --  Step: cell I (if occupied) maps some K_I /= Key (Pre), so the guarded
         --  Add at I introduces only K_I, leaving Key still absent.
         pragma Loop_Invariant
           (if I >= First
            then not Models.Has_Key (Model_Rec (Map, I), Key));
      end loop;
   end Model_Not_Contains_Ranged_Lemma;

   -----------------------------------------------------------------------------

   procedure Add_Remove_Inverse
     (M : Models.Map; K : Key_Type; V : Value_Type)
   is null;

   procedure Remove_Add_Cancel
     (M : Models.Map; K : Key_Type; V : Value_Type)
   is null;

   procedure Remove_Add_Commute
     (M : Models.Map; K, KP : Key_Type; VP : Value_Type)
   is null;

   -----------------------------------------------------------------------------

   procedure Model_Contains_Ranged_Lemma
     (Map   : Hash_Map_Type;
      Key   : Key_Type;
      Idx   : Index_Type;
      First : Index_Type)
   is
   begin
      for I in reverse Index_Type loop
         --  From Idx down, Key stays present: at Idx cell Idx introduces it (or
         --  it is already there); below Idx the guarded Add never drops it.
         --  Accumulator form (over all P >= I) so the fact survives loop exit for
         --  the parameter First, not just for Index_Type'First.
         pragma Loop_Invariant
           (for all P in Index_Type =>
             (if P >= I and then P <= Idx
              then Models.Has_Key (Model_Rec (Map, P), Key)));
         --  Determinism aid: unfold Model_Rec one step at I (a tautology by its
         --  defining expression) so the solver links Model_Rec(Map,I) to
         --  Model_Rec(Map,I+1); the guarded Add only ever adds keys.
         pragma Assert
           (Model_Rec (Map, I) =
              (if Occupied (Map, I)
               then (if Models.Has_Key
                          (Model_Rec (Map, I + 1),
                           Tup_Pools.Get (Map.Tups, Map.Refs (I)).Key)
                     then Model_Rec (Map, I + 1)
                     else Models.Add
                            (Model_Rec (Map, I + 1),
                             Tup_Pools.Get (Map.Tups, Map.Refs (I)).Key,
                             Tup_Pools.Get (Map.Tups, Map.Refs (I)).Value))
               else Model_Rec (Map, I + 1)));
      end loop;
   end Model_Contains_Ranged_Lemma;

   -----------------------------------------------------------------------------

   procedure Model_Clear_Lemma
     (New_Map : Hash_Map_Type;
      Old_Map : Hash_Map_Type;
      Idx     : Index_Type;
      Key     : Key_Type;
      Value   : Value_Type)
   is
      --  For I < Idx (cell I identical in both maps): preserve the Remove
      --  relation inductively.  Mirrors Model_Add_Key_Value_Lemma.Aux, but the
      --  occupied step bridges with Remove_Add_Commute instead of a plain Add.
      procedure Aux (I : Index_Type)
      with
        Pre => Tups_Ok (Old_Map) and then
          Tups_Ok (New_Map) and then
          Distinct_Keys (Old_Map) and then
          Maps (Old_Map, Idx, Key) and then
          not Occupied (New_Map, Idx) and then
          (for all J in Index_Type =>
            (if J /= Idx then New_Map.Refs (J) = Old_Map.Refs (J) and then
              (if New_Map.Refs (J) /= Null_Reference
               then Tup_Pools.Get (New_Map.Tups, New_Map.Refs (J)) =
                    Tup_Pools.Get (Old_Map.Tups, Old_Map.Refs (J))))) and then
          I < Idx and then
          --  Key lives at Idx > I, so it is present in both sub-models; this makes
          --  the Models.Remove in the Pre/Post (and in the body) well-defined.
          Models.Has_Key (Model_Rec (Old_Map, I), Key) and then
          Models.Has_Key (Model_Rec (Old_Map, I + 1), Key) and then
          Model_Rec (New_Map, I + 1)
            = Models.Remove (Model_Rec (Old_Map, I + 1), Key),
        Post => Model_Rec (New_Map, I)
            = Models.Remove (Model_Rec (Old_Map, I), Key);

      procedure Aux (I : Index_Type)
      is
      begin
         if Occupied (New_Map, I) then
            declare
               K_I : constant Key_Type :=
                 Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)).Key;
               V_I : constant Value_Type :=
                 Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)).Value;
            begin
               --  Cell I is identical in both maps, so it is occupied in Old too
               --  with the same (K_I, V_I).
               pragma Assert (Occupied (Old_Map, I));
               pragma Assert (Maps (Old_Map, I, K_I));

               --  K_I /= Key: else Distinct_Keys would force I = Idx.
               pragma Assert (not Maps (Old_Map, I, Key));
               pragma Assert (not Equal (K_I, Key));

               --  K_I is unique to slot I, hence absent from both sub-models
               --  above I, so the guarded Add at I is a plain Add on both sides.
               pragma Assert
                 (for all J in Index_Type =>
                   (if J >= I + 1 and then Occupied (Old_Map, J)
                    then not Maps (Old_Map, J, K_I)));
               Model_Not_Contains_Ranged_Lemma (Old_Map, K_I, I + 1);
               pragma Assert
                 (for all J in Index_Type =>
                   (if J >= I + 1 and then Occupied (New_Map, J)
                    then not Maps (New_Map, J, K_I)));
               Model_Not_Contains_Ranged_Lemma (New_Map, K_I, I + 1);
               pragma Assert (Model_Rec (Old_Map, I)
                 = Models.Add (Model_Rec (Old_Map, I + 1), K_I, V_I));
               pragma Assert (Model_Rec (New_Map, I)
                 = Models.Add (Model_Rec (New_Map, I + 1), K_I, V_I));

               --  Key IS present in the Old sub-model (it lives at Idx >= I+1),
               --  so Remove is well-defined and commutes past the Add of K_I.
               Model_Contains_Ranged_Lemma (Old_Map, Key, Idx, I + 1);
               Remove_Add_Commute
                 (M => Model_Rec (Old_Map, I + 1), K => Key, KP => K_I, VP => V_I);
               pragma Assert (Model_Rec (New_Map, I)
                 = Models.Remove (Model_Rec (Old_Map, I), Key));
            end;
         else
            pragma Assert (Model_Rec (New_Map, I)
              = Models.Remove (Model_Rec (Old_Map, I), Key));
         end if;
      end Aux;

   begin
      for I in reverse Index_Type loop
         --  Key is present in every sub-model up to Idx (it lives at Idx); this
         --  discharges the Models.Remove well-definedness in the invariants below
         --  and in Aux's contract.
         if I <= Idx then
            Model_Contains_Ranged_Lemma (Old_Map, Key, Idx, I);
         end if;
         if I = Idx then
            --  Emptying the slot that holds Key: Key is absent above Idx
            --  (uniqueness), so Old's model at Idx is exactly an Add of Key over
            --  Idx+1, and clearing it is the matching Remove (Add_Remove_Inverse).
            if Idx < Index_Type'Last then
               pragma Assert
                 (for all J in Index_Type =>
                   (if J >= Idx + 1 and then Occupied (Old_Map, J)
                    then not Maps (Old_Map, J, Key)));
               Model_Not_Contains_Ranged_Lemma (Old_Map, Key, Idx + 1);
            end if;
            pragma Assert
              (not Models.Has_Key (Model_Rec (Old_Map, Idx + 1), Key));
            pragma Assert (Model_Rec (Old_Map, Idx)
              = Models.Add (Model_Rec (Old_Map, Idx + 1), Key, Value));
            Add_Remove_Inverse (Model_Rec (Old_Map, Idx + 1), Key, Value);
            pragma Assert (Model_Rec (New_Map, Idx)
              = Models.Remove (Model_Rec (Old_Map, Idx), Key));
         elsif I < Idx then
            --  Discharge Aux's Has_Key preconditions (Key present at I and I+1).
            Model_Contains_Ranged_Lemma (Old_Map, Key, Idx, I + 1);
            Aux (I);
         end if;
         pragma Loop_Invariant
           (if I > Idx
            then Model_Rec (New_Map, I) = Model_Rec (Old_Map, I));
         pragma Loop_Invariant
           (if I = Idx
            then Model_Rec (New_Map, I)
              = Models.Remove (Model_Rec (Old_Map, I), Key));
         pragma Loop_Invariant
           (if I < Idx
            then Model_Rec (New_Map, I)
              = Models.Remove (Model_Rec (Old_Map, I), Key));
      end loop;
   end Model_Clear_Lemma;

   -----------------------------------------------------------------------------

   procedure Model_Value_Distinct_Lemma
     (Map : Hash_Map_Type;
      Key : Key_Type;
      Idx : Index_Type)
   is
      Val : constant Value_Type := Tup_Pools.Get (Map.Tups, Map.Refs (Idx)).Value;
   begin
      --  Key is present in the full model (slot Idx maps it).
      Model_Contains_Ranged_Lemma (Map, Key, Idx, Index_Type'First);

      for J in reverse Index_Type loop
         --  For occupied J the cell key is unique to J (Distinct_Keys), hence
         --  absent from the sub-model above J, so the guarded Add is a plain Add.
         --  (Key expressions kept inline: SPARK forbids a non-scalar local object
         --  declared before the loop invariant.)
         if Occupied (Map, J) and then J < Index_Type'Last then
            pragma Assert
              (for all P in Index_Type =>
                (if P >= J + 1 and then Occupied (Map, P)
                 then not Maps
                        (Map, P, Tup_Pools.Get (Map.Tups, Map.Refs (J)).Key)));
            Model_Not_Contains_Ranged_Lemma
              (Map, Tup_Pools.Get (Map.Tups, Map.Refs (J)).Key, J + 1);
         end if;
         --  Away from Idx the cell key differs from Key (Distinct_Keys), so
         --  adding it does not disturb the model's value at Key.
         if Occupied (Map, J) and then J /= Idx then
            pragma Assert (not Maps (Map, J, Key));
         end if;
         pragma Loop_Invariant
           (for all I in Index_Type =>
             (if I >= J and then I <= Idx
              then Models.Has_Key (Model_Rec (Map, I), Key)
                and then Models.Get (Model_Rec (Map, I), Key) = Val));
         --  Determinism aid: unfold Model_Rec one step at J (tautology; the Add
         --  is plain because the cell key is fresh above J, shown just above).
         pragma Assert
           (Model_Rec (Map, J) =
              (if Occupied (Map, J)
               then Models.Add
                      (Model_Rec (Map, J + 1),
                       Tup_Pools.Get (Map.Tups, Map.Refs (J)).Key,
                       Tup_Pools.Get (Map.Tups, Map.Refs (J)).Value)
               else Model_Rec (Map, J + 1)));
      end loop;
   end Model_Value_Distinct_Lemma;

   -----------------------------------------------------------------------------

   procedure Distinct_Keys_Move_Lemma
     (Before : Hash_Map_Type;
      After  : Hash_Map_Type;
      From   : Index_Type;
      To     : Index_Type)
   is
   begin
      --  After's occupied slots are Before's, with From relabelled to To and the
      --  SAME pool ref (hence same key) carried over; To/From swap occupancy.
      pragma Assert (After.Refs (To) = Before.Refs (From));
      pragma Assert (Occupied (After, To));
      pragma Assert (not Occupied (After, From));
      pragma Assert
        (for all I in Index_Type =>
          (if I /= To and then I /= From then After.Refs (I) = Before.Refs (I)));
      --  Key at each occupied After slot equals the key at the matching Before
      --  slot (relabel To -> From), so any equal-key pair in After maps back to an
      --  equal-key pair in Before, where Distinct_Keys forces them equal.
      pragma Assert
        (for all I in Index_Type =>
          (if Occupied (After, I)
           then After.Refs (I) =
                  Before.Refs ((if I = To then From else I))));
   end Distinct_Keys_Move_Lemma;

   -----------------------------------------------------------------------------

   procedure Model_Move_Lemma
     (Before : Hash_Map_Type;
      After  : Hash_Map_Type;
      From   : Index_Type;
      To     : Index_Type)
   is
      K : constant Key_Type :=
        Tup_Pools.Get (Before.Tups, Before.Refs (From)).Key;
      V : constant Value_Type :=
        Tup_Pools.Get (Before.Tups, Before.Refs (From)).Value;
      --  Common intermediate: both From and To empty.  Equals Before with From
      --  cleared AND After with To cleared (To is already empty in Before).
      Mid : Hash_Map_Type := Before with Ghost;
   begin
      Mid.Refs (From) := Null_Reference;

      Distinct_Keys_Move_Lemma (Before, After, From, To);

      --  Cell To of After is the relocated cell: same ref, hence (K, V).
      pragma Assert (After.Refs (To) = Before.Refs (From));
      pragma Assert (Maps (Before, From, K) and then Has_Value (Before, From, V));
      pragma Assert (Maps (After, To, K) and then Has_Value (After, To, V));

      --  Key K is present with value V in both full models.
      Model_Value_Distinct_Lemma (Before, K, From);
      Model_Value_Distinct_Lemma (After, K, To);

      --  Mid is well-formed and is Before-with-From-cleared and
      --  After-with-To-cleared.
      pragma Assert (Tups_Ok (Mid));
      pragma Assert (not Occupied (Mid, From));
      pragma Assert (not Occupied (Mid, To));
      pragma Assert
        (for all I in Index_Type =>
          (if I /= From then Mid.Refs (I) = Before.Refs (I) and then
            (if Mid.Refs (I) /= Null_Reference
             then Tup_Pools.Get (Mid.Tups, Mid.Refs (I)) =
                  Tup_Pools.Get (Before.Tups, Before.Refs (I)))));
      pragma Assert
        (for all I in Index_Type =>
          (if I /= To then Mid.Refs (I) = After.Refs (I) and then
            (if Mid.Refs (I) /= Null_Reference
             then Tup_Pools.Get (Mid.Tups, Mid.Refs (I)) =
                  Tup_Pools.Get (After.Tups, After.Refs (I)))));

      --  Model_Rec (Mid) = Remove (Model_Rec (Before), K) = Remove (Model_Rec (After), K).
      Model_Clear_Lemma (New_Map => Mid, Old_Map => Before,
                         Idx => From, Key => K, Value => V);
      Model_Clear_Lemma (New_Map => Mid, Old_Map => After,
                         Idx => To, Key => K, Value => V);

      --  Re-adding (K, V) over that common Remove recovers each full model.
      Remove_Add_Cancel (Model_Rec (Before), K, V);
      Remove_Add_Cancel (Model_Rec (After), K, V);
      pragma Assert (Model_Rec (After) = Model_Rec (Before));
   end Model_Move_Lemma;

   -----------------------------------------------------------------------------

   procedure No_Gap_Move_Lemma
     (After  : Hash_Map_Type;
      B_Refs : Ref_Array;
      From   : Index_Type;
      To     : Index_Type)
   is
      --  Rebuild the before-map sharing After.Tups, so Before.Tups is the SAME
      --  logic term as After.Tups (unchanged cells then have identical keys).
      Before : constant Hash_Map_Type :=
        (Size => After.Size, Refs => B_Refs, Tups => After.Tups);
      K   : constant Key_Type :=
        Tup_Pools.Get (Before.Tups, Before.Refs (From)).Key;
      H_K : constant Index_Type := Hash_Index (K);
   begin
      --  Structural facts about After (= Before with the cell moved From -> To).
      pragma Assert (Occupied (After, To));
      pragma Assert (not Occupied (After, From));
      pragma Assert (Maps (After, To, K));
      pragma Assert
        (for all I in Index_Type =>
          (if I /= To and then I /= From then After.Refs (I) = Before.Refs (I)));
      --  The hole To lies in K's probe run, so [H_K, To) is a prefix of [H_K, From).
      pragma Assert (Between (To, H_K, From));
      pragma Assert
        (for all T in Index_Type =>
          (if Between (T, H_K, To) then Between (T, H_K, From) and then T /= To));

      --  Prove No_Gap_Except (After, From) slot by slot.  The invariant is the
      --  LAST statement so the per-slot asserts below establish slot S before the
      --  inclusive (S2 <= S) invariant is checked.
      for S in Index_Type loop
         if Occupied (After, S) then
            if S = To then
               --  S holds the moved key K; its run [H_K, To) is gap-free because it
               --  is a prefix of From's old gap-free-except-To run [H_K, From).
               pragma Assert (Maps (Before, From, K));
               pragma Assert (Occupied (Before, From));
               --  No_Gap_Except (Before, To) specialised to slot From (key K):
               pragma Assert
                 (for all T in Index_Type =>
                   (if T /= To and then Between (T, H_K, From)
                    then Occupied (Before, T) and then not Maps (Before, T, K)));
               --  Bridge [H_K,To) into [H_K,From) and carry Before -> After (the
               --  run avoids both To and From, so the cells are unchanged).
               pragma Assert
                 (for all T in Index_Type =>
                   (if T /= From and then Between (T, H_K, To)
                    then T /= To and then Between (T, H_K, From)
                         and then After.Refs (T) = Before.Refs (T)));
               --  Fuse bridge + specialisation into one Before-side conclusion.
               pragma Assert
                 (for all T in Index_Type =>
                   (if T /= From and then Between (T, H_K, To)
                    then After.Refs (T) = Before.Refs (T)
                         and then Occupied (Before, T)
                         and then not Maps (Before, T, K)));
               pragma Assert
                 (for all T in Index_Type =>
                   (if T /= From and then Between (T, H_K, To)
                    then Occupied (After, T) and then not Maps (After, T, K)));
            else
               --  Unchanged occupied cell: key is unchanged, the only new fill is at
               --  To (key K /= key@S by Distinct_Keys), the new hole From is excluded.
               pragma Assert (After.Refs (S) = Before.Refs (S));
               pragma Assert (Occupied (Before, S));
               --  Slot S is the SAME pool cell in both (same Tups, same ref), so
               --  its whole tuple -- hence key and hash -- is identical.
               pragma Assert
                 (Tup_Pools.Get (After.Tups, After.Refs (S))
                  = Tup_Pools.Get (Before.Tups, Before.Refs (S)));
               --  The newly filled slot To holds K, distinct from S's key, so it
               --  never breaks S's run; the new hole From is excluded (T /= From).
               pragma Assert
                 (not Equal
                    (K, Tup_Pools.Get (After.Tups, After.Refs (S)).Key));
               pragma Assert
                 (Occupied (After, To) and then
                  not Maps
                    (After, To, Tup_Pools.Get (After.Tups, After.Refs (S)).Key));
               --  No_Gap_Except (Before, To) specialised to slot S:
               pragma Assert
                 (for all T in Index_Type =>
                   (if T /= To and then
                       Between
                         (T,
                          Hash_Index
                            (Tup_Pools.Get (Before.Tups, Before.Refs (S)).Key),
                          S)
                    then Occupied (Before, T) and then
                         not Maps
                           (Before, T,
                            Tup_Pools.Get (Before.Tups, Before.Refs (S)).Key)));
               --  Frame: every slot other than To and From is unchanged.
               pragma Assert
                 (for all T in Index_Type =>
                   (if T /= To and then T /= From
                    then After.Refs (T) = Before.Refs (T)));
               --  Fuse spec (T /= To), the filled slot (T = To), and the frame
               --  into a single per-T After-side characterisation.
               pragma Assert
                 (for all T in Index_Type =>
                   (if T /= From and then
                       Between
                         (T,
                          Hash_Index
                            (Tup_Pools.Get (After.Tups, After.Refs (S)).Key),
                          S)
                    then
                      (if T = To
                       then Occupied (After, T)
                       else After.Refs (T) = Before.Refs (T)
                            and then Occupied (Before, T))));
               pragma Assert
                 (for all T in Index_Type =>
                   (if T /= From and then
                       Between
                         (T,
                          Hash_Index
                            (Tup_Pools.Get (After.Tups, After.Refs (S)).Key),
                          S)
                    then Occupied (After, T) and then
                         not Maps
                           (After, T,
                            Tup_Pools.Get (After.Tups, After.Refs (S)).Key)));
            end if;
         end if;
         pragma Loop_Invariant
           (for all S2 in Index_Type =>
             (if S2 <= S and then Occupied (After, S2) then
                (for all T in Index_Type =>
                  (if T /= From and then
                      Between
                        (T,
                         Hash_Index
                           (Tup_Pools.Get (After.Tups, After.Refs (S2)).Key),
                         S2)
                   then Occupied (After, T) and then
                        not Maps
                          (After, T,
                           Tup_Pools.Get (After.Tups, After.Refs (S2)).Key)))));
      end loop;
   end No_Gap_Move_Lemma;

   -----------------------------------------------------------------------------

   procedure Shift_Move_Lemma
     (After  : Hash_Map_Type;
      B_Refs : Ref_Array;
      From   : Index_Type;
      To     : Index_Type)
   is
      Before : constant Hash_Map_Type :=
        (Size => After.Size, Refs => B_Refs, Tups => After.Tups);
   begin
      Count_Occupied_Move_Lemma
        (Old_Refs => B_Refs, New_Refs => After.Refs, From => From, To => To);
      Model_Move_Lemma
        (Before => Before, After => After, From => From, To => To);
      Distinct_Keys_Move_Lemma
        (Before => Before, After => After, From => From, To => To);
      No_Gap_Move_Lemma
        (After => After, B_Refs => B_Refs, From => From, To => To);
   end Shift_Move_Lemma;

   -----------------------------------------------------------------------------

   procedure KC_Implies_Distinct_Lemma (Map : Hash_Map_Type)
   is
   begin
      for A in Index_Type loop
         pragma Loop_Invariant
           (for all X in Index_Type =>
             (if X < A then
               (for all Y in Index_Type =>
                 (if Occupied (Map, X) and then Occupied (Map, Y)
                    and then Equal (Tup_Pools.Get (Map.Tups, Map.Refs (X)).Key,
                                    Tup_Pools.Get (Map.Tups, Map.Refs (Y)).Key)
                  then X = Y))));
         if Occupied (Map, A) then
            for B in Index_Type loop
               if Occupied (Map, B) and then B /= A
                 and then Equal (Tup_Pools.Get (Map.Tups, Map.Refs (A)).Key,
                                 Tup_Pools.Get (Map.Tups, Map.Refs (B)).Key)
               then
                  --  Q is the shared key; both slots map it.
                  --  KC at A and B (instantiate the no-gap invariant per slot).
                  pragma Assert
                    (Key_Consecutive
                       (Map, A, Tup_Pools.Get (Map.Tups, Map.Refs (A)).Key));
                  pragma Assert
                    (Key_Consecutive
                       (Map, B, Tup_Pools.Get (Map.Tups, Map.Refs (B)).Key));
                  pragma Assert
                    (Maps (Map, B, Tup_Pools.Get (Map.Tups, Map.Refs (A)).Key));
                  pragma Assert
                    (Maps (Map, A, Tup_Pools.Get (Map.Tups, Map.Refs (B)).Key));
                  --  Cyclic Between totality: for A /= B and any base, one of the
                  --  two lies in the other's probe range.  Either way KC forbids
                  --  it mapping the shared key, a contradiction.
                  pragma Assert
                    (Between (A, Hash_Index
                                   (Tup_Pools.Get (Map.Tups, Map.Refs (A)).Key), B)
                     or else
                     Between (B, Hash_Index
                                   (Tup_Pools.Get (Map.Tups, Map.Refs (A)).Key), A));
                  pragma Assert (False);
               end if;
            end loop;
         end if;
      end loop;
   end KC_Implies_Distinct_Lemma;

   -----------------------------------------------------------------------------

   procedure Count_Occupied_Model_Lemma (Map : Hash_Map_Type)
   is
   begin
      for I in reverse Index_Type loop
         pragma Loop_Invariant (Big_Ints.To_Big_Integer
           (Integer (Count_Occupied (Map.Refs (I .. Index_Type'Last))))
           = Models.Length (Model_Rec (Map, I)));
      end loop;
   end Count_Occupied_Model_Lemma;

   -----------------------------------------------------------------------------

   procedure Key_Consecutive_Insert_Lemma
     (Old_Map          : Hash_Map_Type;
      New_Map          : Hash_Map_Type;
      Idx              : Index_Type;
      Ref              : Reference_Type;
      Key, Other_Key : Key_Type;
      Value : Value_Type)
   is
   begin
      --  Structural facts: New_Map is Old_Map with the fresh Ref placed at Idx.
      pragma Assert (New_Map.Refs (Idx) = Ref);
      pragma Assert
        (for all I in Index_Type =>
          (if I /= Idx then New_Map.Refs (I) = Old_Map.Refs (I)));
      pragma Assert (Occupied (New_Map, Idx));
      pragma Assert
        (for all I in Index_Type =>
          (if I /= Idx then Occupied (New_Map, I) = Occupied (Old_Map, I)));

      --  The fresh cell holds (Key, Value); every pre-existing used cell keeps
      --  its contents (Store only added the mapping for the fresh Ref).
      pragma Assert (Tup_Pools.Get (New_Map.Tups, Ref) = (Key, Value));
      pragma Assert
        (for all I in Index_Type =>
          (if I /= Idx and then Occupied (Old_Map, I)
           then Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I))
                = Tup_Pools.Get (Old_Map.Tups, Old_Map.Refs (I))));

      --  Hence, away from Idx, "maps Other_Key" is unchanged between the maps,
      --  and at Idx the cell maps Other_Key iff Other_Key is equivalent to Key.
      pragma Assert
        (for all I in Index_Type =>
          (if I /= Idx then
             Maps (New_Map, I, Other_Key) = Maps (Old_Map, I, Other_Key)));
      pragma Assert
        (Maps (New_Map, Idx, Other_Key) = Equal (Key, Other_Key));

      --  Per-key consecutiveness is inherited from Old_Map for every cell.
      for I in Index_Type loop
         pragma Loop_Invariant
           (for all P in Index_Type'First .. I =>
              Key_Consecutive (New_Map, P, Other_Key));
      end loop;
   end Key_Consecutive_Insert_Lemma;

   -----------------------------------------------------------------------------

   procedure Keys_Consecutive_Insert_Lemma
     (Old_Map : Hash_Map_Type;
      New_Map : Hash_Map_Type;
      Idx     : Index_Type;
      Ref     : Reference_Type;
      Key    : Key_Type;
      Value : Value_Type)
   is
   begin
      --  Keys_Consecutive is slot-quantified, so it suffices to establish each
      --  occupied slot's run for the key actually stored there.  The per-key
      --  lemma yields Key_Consecutive (New_Map, *, Other_Key); instantiate it at
      --  Other_Key = the slot's own key, walking the concrete Index_Type domain.
      for I in Index_Type loop
         if Occupied (New_Map, I) then
            Key_Consecutive_Insert_Lemma
              (Old_Map   => Old_Map,
               New_Map   => New_Map,
               Idx       => Idx,
               Ref       => Ref,
               Key       => Key,
               Other_Key => Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)).Key,
               Value     => Value);
         end if;
         pragma Loop_Invariant
           (for all P in Index_Type'First .. I =>
             (if Occupied (New_Map, P)
              then Key_Consecutive
                     (New_Map, P,
                      Tup_Pools.Get (New_Map.Tups, New_Map.Refs (P)).Key)));
      end loop;
   end Keys_Consecutive_Insert_Lemma;

   -----------------------------------------------------------------------------

   procedure Key_Consecutive_Set_Lemma
     (Old_Map        : Hash_Map_Type;
      New_Map        : Hash_Map_Type;
      Idx            : Index_Type;
      Key, Other_Key : Key_Type;
      Value          : Value_Type)
   is
   begin
      --  Refs are identical, hence Occupied is identical, cell by cell.
      pragma Assert
        (for all I in Index_Type => New_Map.Refs (I) = Old_Map.Refs (I));
      pragma Assert
        (for all I in Index_Type =>
          Occupied (New_Map, I) = Occupied (Old_Map, I));

      --  Away from Idx the cell tuple is identical, so "maps Other_Key" agrees.
      pragma Assert
        (for all I in Index_Type =>
          (if I /= Idx then
             Maps (New_Map, I, Other_Key) = Maps (Old_Map, I, Other_Key)));

      --  At Idx only the Value changed; the key is equivalent to the old key
      --  (Equal is Logical_Equal in every instance), so "maps Other_Key" agrees
      --  there too.
      pragma Assert
        (Maps (New_Map, Idx, Other_Key) = Maps (Old_Map, Idx, Other_Key));

      --  Therefore Key_Consecutive transfers from Old_Map cell by cell.
      for I in Index_Type loop
         pragma Loop_Invariant
           (for all P in Index_Type'First .. I =>
              Key_Consecutive (New_Map, P, Other_Key));
      end loop;
   end Key_Consecutive_Set_Lemma;

   -----------------------------------------------------------------------------

   procedure Keys_Consecutive_Set_Lemma
     (Old_Map : Hash_Map_Type;
      New_Map : Hash_Map_Type;
      Idx     : Index_Type;
      Key     : Key_Type;
      Value   : Value_Type)
   is
   begin
      --  Slot-domain lift of the per-key lemma (see Keys_Consecutive_Insert_Lemma).
      for I in Index_Type loop
         if Occupied (New_Map, I) then
            Key_Consecutive_Set_Lemma
              (Old_Map   => Old_Map,
               New_Map   => New_Map,
               Idx       => Idx,
               Key       => Key,
               Other_Key => Tup_Pools.Get (New_Map.Tups, New_Map.Refs (I)).Key,
               Value     => Value);
         end if;
         pragma Loop_Invariant
           (for all P in Index_Type'First .. I =>
             (if Occupied (New_Map, P)
              then Key_Consecutive
                     (New_Map, P,
                      Tup_Pools.Get (New_Map.Tups, New_Map.Refs (P)).Key)));
      end loop;
   end Keys_Consecutive_Set_Lemma;

   -----------------------------------------------------------------------------

   procedure Count_Occupied_Full_Lemma (Refs : Ref_Array)
   is
   begin
      for I in reverse Index_Type loop
         pragma Loop_Invariant (Count_Occupied (Refs (I .. Index_Type'Last))
           = Index_Type'Last - I + 1);
      end loop;
   end Count_Occupied_Full_Lemma;

   -----------------------------------------------------------------------------

   procedure Count_Occupied_Full_Lemma_Rev (Refs : Ref_Array)
   is
      Lst : constant Index_Type := Index_Type'Last;
   begin
      for I in reverse Index_Type loop
         pragma Loop_Invariant
           (if (for all J in I .. Lst => Refs (J) /= Null_Reference)
            then (for some K in Index_Type => K < I and
                  Refs (K) = Null_Reference) and
              Count_Occupied (Refs (I .. Lst)) = Refs (I .. Lst)'Length);
         pragma Loop_Invariant
            (if (for some J in I .. Lst => Refs (J) = Null_Reference)
             then Count_Occupied (Refs (I .. Lst)) < Refs (I .. Lst)'Length);
      end loop;
   end Count_Occupied_Full_Lemma_Rev;

   -----------------------------------------------------------------------------

   procedure Count_Occupied_Null_Lemma (Refs : Ref_Array)
   is
   begin
      for I in reverse Index_Type loop
         pragma Loop_Invariant (Count_Occupied (Refs (I .. Index_Type'Last)) = 0);
      end loop;
   end Count_Occupied_Null_Lemma;

   -----------------------------------------------------------------------------

   procedure Count_Occupied_Set_Lemma
     (Old_Refs : Ref_Array;
      New_Refs : Ref_Array;
      Idx : Index_Type;
      Ref : Reference_Type)
   is
      pragma Unreferenced (Ref);
   begin
      for I in reverse Index_Type loop
         pragma Loop_Invariant
           (if I > Idx
            then Count_Occupied (New_Refs (I .. Index_Type'Last))
              = Count_Occupied (Old_Refs (I .. Index_Type'Last)));
         pragma Loop_Invariant
           (if I <= Idx
            then Count_Occupied (New_Refs (I .. Index_Type'Last))
              = 1 + Count_Occupied (Old_Refs (I .. Index_Type'Last)));
      end loop;
   end Count_Occupied_Set_Lemma;

   -----------------------------------------------------------------------------

   procedure Count_Occupied_Remove_Lemma
     (Old_Refs : Ref_Array;
      New_Refs : Ref_Array;
      Hole     : Index_Type)
   is
   begin
      for I in reverse Index_Type loop
         pragma Loop_Invariant
           (if I > Hole
            then Count_Occupied (New_Refs (I .. Index_Type'Last))
              = Count_Occupied (Old_Refs (I .. Index_Type'Last)));
         pragma Loop_Invariant
           (if I <= Hole
            then Count_Occupied (New_Refs (I .. Index_Type'Last))
              = Count_Occupied (Old_Refs (I .. Index_Type'Last)) - 1);
      end loop;
   end Count_Occupied_Remove_Lemma;

   procedure Count_Occupied_Move_Lemma
     (Old_Refs : Ref_Array;
      New_Refs : Ref_Array;
      From     : Index_Type;
      To       : Index_Type)
   is
      --  Intermediate state: To filled with From's ref, From not yet cleared.
      Mid : constant Ref_Array := (Old_Refs with delta To => Old_Refs (From));
   begin
      --  Step 1: filling the empty cell To raises the count by one.
      Count_Occupied_Set_Lemma
        (Old_Refs => Old_Refs, New_Refs => Mid,
         Idx => To, Ref => Old_Refs (From));
      --  Step 2: clearing From (still occupied in Mid, since From /= To)
      --  lowers it by one, for a net change of zero.
      Count_Occupied_Remove_Lemma
        (Old_Refs => Mid, New_Refs => New_Refs, Hole => From);
   end Count_Occupied_Move_Lemma;

   -----------------------------------------------------------------------------

   procedure Free_Preserves_Map
     (Map_Before : Hash_Map_Type;
      Map_After  : Hash_Map_Type;
      Freed      : Reference_Type)
   is
   begin
      --  (1) Every live ref is still a used pool cell: it is not Freed, was used
      --  before, and Free left every non-Freed cell's used-ness intact.
      for I in Index_Type loop
         pragma Loop_Invariant
           (for all K in Index_Type'First .. I =>
             (if Map_After.Refs (K) /= Null_Reference
              then Tup_Pools.Is_Used (Map_After.Tups, Map_After.Refs (K))));
         if Map_After.Refs (I) /= Null_Reference then
            pragma Assert (Map_After.Refs (I) /= Freed);
            pragma Assert (Tup_Pools.Is_Used (Map_Before.Tups, Map_After.Refs (I)));
            pragma Assert (Tup_Pools.Is_Used (Map_After.Tups, Map_After.Refs (I)));
         end if;
      end loop;

      --  (2) Refs are identical and no live ref points to the freed cell, so the
      --  contents read at every occupied index are unchanged; hence occupancy and
      --  the "maps K" predicate coincide pointwise.  Each occupied slot's run is
      --  then gap-free exactly as in Map_Before (which is Keys_Consecutive),
      --  walking the concrete slot domain -- i.e. Keys_Consecutive (Map_After).
      pragma Assert
        (for all I in Index_Type =>
          (if Occupied (Map_After, I)
           then Tup_Pools.Get (Map_After.Tups, Map_After.Refs (I))
                = Tup_Pools.Get (Map_Before.Tups, Map_Before.Refs (I))));
      --  Same Refs (Pre) and unchanged live cells, so the two maps agree pointwise
      --  on occupancy and on each slot's stored key (Logical_Equal -- which also
      --  forces equal Hash_Index, hence the same probe run).
      pragma Assert
        (for all J in Index_Type =>
           Occupied (Map_After, J) = Occupied (Map_Before, J));
      pragma Assert
        (for all J in Index_Type =>
          (if Occupied (Map_After, J)
           then Equal (Tup_Pools.Get (Map_After.Tups, Map_After.Refs (J)).Key,
                       Tup_Pools.Get (Map_Before.Tups, Map_Before.Refs (J)).Key)));
      --  Keys_Consecutive (Map_Before), unfolded per slot (from the Pre), so the
      --  per-slot instance inside the loop is a direct instantiation.
      pragma Assert
        (for all P in Index_Type =>
          (if Occupied (Map_Before, P)
           then Key_Consecutive
                  (Map_Before, P,
                   Tup_Pools.Get (Map_Before.Tups, Map_Before.Refs (P)).Key)));
      for Idx in Index_Type loop
         --  Each occupied slot's run is gap-free in Map_Before; the pointwise
         --  occupancy/key agreement transfers it to Map_After.
         if Occupied (Map_After, Idx) then
            pragma Assert
              (Key_Consecutive
                 (Map_After, Idx,
                  Tup_Pools.Get (Map_After.Tups, Map_After.Refs (Idx)).Key));
         end if;
         pragma Loop_Invariant
           (for all P in Index_Type'First .. Idx =>
             (if Occupied (Map_After, P)
              then Key_Consecutive
                     (Map_After, P,
                      Tup_Pools.Get (Map_After.Tups, Map_After.Refs (P)).Key)));
      end loop;
      pragma Assert (Keys_Consecutive (Map_After));

      --  (3) Model_Rec reads only Refs and live tuples, both unchanged, so the
      --  models are equal (reverse induction over the sub-models).
      for I in reverse Index_Type loop
         pragma Loop_Invariant
           (Model_Rec (Map_After, I) = Model_Rec (Map_Before, I));
         if Occupied (Map_After, I) then
            pragma Assert (Tup_Pools.Get (Map_Before.Tups, Map_After.Refs (I))
                           = Tup_Pools.Get (Map_After.Tups, Map_After.Refs (I)));
         end if;
      end loop;
   end Free_Preserves_Map;

   -----------------------------------------------------------------------------

   procedure Model_Rec_Frame_Lemma
     (M1 : Hash_Map_Type;
      M2 : Hash_Map_Type)
   is
   begin
      for I in reverse Index_Type loop
         pragma Loop_Invariant (Model_Rec (M1, I) = Model_Rec (M2, I));
      end loop;
   end Model_Rec_Frame_Lemma;

   -----------------------------------------------------------------------------

end Hash_Maps;
