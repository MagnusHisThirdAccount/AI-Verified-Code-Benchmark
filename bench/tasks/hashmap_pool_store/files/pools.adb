with SPARK.Containers.Functional.Sets;

package body Pools
with SPARK_Mode
is

   package Sets is new SPARK.Containers.Functional.Sets
     (Element_Type => Index_Type);

   procedure Store_Lemma
     (Old_Pool : Pool_Type;
      New_Pool : Pool_Type;
      Element  : Element_Type;
      Index    : Index_Type)
   with
     Ghost,
     Pre  => Valid (Old_Pool) and then
       not Is_Full (Old_Pool) and then
       Index = Old_Pool.First and then
       New_Pool.First = Old_Pool.Cells (Index).Next and then
       New_Pool.Cells = (Old_Pool.Cells with delta Index => Cell_Type'(Kind => Used, Elem => Element)),
     Post => Valid (New_Pool) and then
       Seqs.Length (Model (New_Pool).Free) <= Capacity and then
       Model (Old_Pool).Free = Prepend (Model (New_Pool).Free, Index);

   procedure Set_Lemma
     (Old_Pool : Pool_Type;
      New_Pool : Pool_Type;
      Element  : Element_Type;
      Index    : Index_Type)
   with
     Ghost,
     Pre  => Valid (Old_Pool) and then
       not Is_Free_Int (Old_Pool, Index) and then
       Old_Pool.First = New_Pool.First and then
       New_Pool.Cells = (Old_Pool.Cells with delta
                          Index => Cell_Type'(Kind => Used, Elem => Element)),
     Post => Valid (New_Pool) and then
       Model (New_Pool).Free = Model (Old_Pool).Free and then
       Model (New_Pool).Used
         = Maps.Set (Model (Old_Pool).Used, Index, Element);

   procedure Free_Lemma
     (Old_Pool : Pool_Type;
      New_Pool : Pool_Type;
      Index    : Index_Type)
   with
     Ghost,
     Pre  => Valid (Old_Pool) and then
       not Is_Free_Int (Old_Pool, Index) and then
       New_Pool.First = Index and then
       New_Pool.Cells = (Old_Pool.Cells with delta Index => Cell_Type'(Kind => Free, Next => Old_Pool.First)),
     Post => Valid (New_Pool) and then
       Model (New_Pool).Free = Prepend (Model (Old_Pool).Free, Index) and then
       (for all I in Index_Type =>
         (if I /= Index then Is_Used (New_Pool, I) = Is_Used (Old_Pool, I)));

   procedure Empty_Valid_Lemma (Pool : Pool_Type)
   with
     Ghost,
     Pre  => Pool = Empty_Pool,
     Post => Valid (Pool) and then
       Seqs.Length (Model (Pool).Free) >= Big (Index_Type'Range_Length);

   procedure Empty_Is_Valid
   is
   begin
      Empty_Valid_Lemma (Empty_Pool);
   end Empty_Is_Valid;

   function Make_Empty return Pool_Type
   is
   begin
      Empty_Valid_Lemma (Empty_Pool);
      return Empty_Pool;
   end Make_Empty;

   -----------------------------------------------------------------------------

   function Is_Full (Pool : Pool_Type) return Boolean
   is (Pool.First not in Index_Type);

   -----------------------------------------------------------------------------

   procedure Store
     (Pool    : in out Pool_Type;
      Element :        Element_Type;
      Index   :    out Index_Type)
   is
      Old_Pool : constant Pool_Type := Pool with Ghost;
   begin
      --  TODO: implementieren (3 Zeilen im Original:)
      --  1. Index := erste freie Zelle (Pool.First)
      --  2. Pool.First auf Naechstfreie weiterschalten
      --  3. Zelle als Used mit Element belegen
      --  Hinweis: Store_Lemma verbindet danach konkret <-> Modell (nicht aendern!)
      Index := Index_Type'First;  --  Stub: damit der out-Parameter definiert ist

      Store_Lemma (Old_Pool, Pool, Element, Index);
   end Store;

   -----------------------------------------------------------------------------

   procedure Set
     (Pool    : in out Pool_Type;
      Index   :        Index_Type;
      Element :        Element_Type)
   is
      Old_Pool : constant Pool_Type := Pool with Ghost;
   begin
      Pool.Cells (Index).Elem := Element;

      Set_Lemma (Old_Pool, Pool, Element, Index);
   end Set;

   -----------------------------------------------------------------------------

   function Get
     (Pool  : Pool_Type;
      Index : Index_Type)
     return Element_Type
   is (Pool.Cells (Index).Elem);

   -----------------------------------------------------------------------------

   procedure Free
     (Pool  : in out Pool_Type;
      Index :        Index_Type)
   is
      Old_Pool : constant Pool_Type := Pool with Ghost;
   begin
      Pool.Cells (Index) := (Kind => Free, Next => Pool.First);
      Pool.First         := Index;

      Free_Lemma
        (Old_Pool => Old_Pool,
         New_Pool => Pool,
         Index     => Index);
   end Free;

   -----------------------------------------------------------------------------

   function Model (Pool : Pool_Type) return Model_Type
   is
      M      : Model_Type;
      Cur    : Opt_Index_Type := Pool.First;
      Unseen : Sets.Set;
   begin
      for I in Index_Type loop
         pragma Loop_Invariant
           (for all J in Index_Type => (if J < I then
             Maps.Has_Key (M.Used, J) = not Is_Free_Int (Pool, J)));
         pragma Loop_Invariant
           (for all J in Index_Type => (if J < I then
             (if not Is_Free_Int (Pool, J)
              then Maps.Get (M.Used, J) = Pool.Cells (J).Elem)));
         pragma Loop_Invariant (for all J of M.Used => J < I);
         pragma Loop_Invariant (for all J of Unseen => J < I);
         pragma Loop_Invariant
           (Sets.Length (Unseen) <= Big (I - Index_Type'First));
         pragma Loop_Invariant
           (for all J in Index_Type => (if J < I then
             (if Is_Free_Int (Pool, J) then Sets.Contains (Unseen, J))));

         if not Is_Free_Int (Pool, I) then
            M.Used := Maps.Add (@, New_Key => I, New_Item => Pool.Cells (I).Elem);
         else
            Unseen := Sets.Add (@, I);
         end if;
      end loop;

      while Cur in Index_Type and then not Contains (M.Free, Cur) loop
         Unseen := Sets.Remove (@, Cur);
         M.Free := Seqs.Add (@, Cur);
         Cur    := Next (Pool, Cur);

         pragma Loop_Invariant
           (Pool.Cells (Seqs.Get (M.Free, Seqs.Last (M.Free))).Next = Cur);
         pragma Loop_Variant (Decreases => Sets.Length (Unseen));
         pragma Loop_Invariant (if Cur in Index_Type then Is_Free_Int (Pool, Cur));
         pragma Loop_Invariant (Sets.Length (Unseen) <= Capacity);
         pragma Loop_Invariant
           (Seqs.Length (M.Free) <= Capacity - Sets.Length (Unseen));
         pragma Loop_Invariant
           (for all I in Index_Type =>
             (if Is_Free_Int (Pool, I) and then not Contains (M.Free, I)
              then Sets.Contains (Unseen, I)));
         pragma Loop_Invariant (for all I in Index_Type =>
           (if Contains (M.Free, I) then Is_Free_Int (Pool, I)));
         pragma Loop_Invariant (for all I in Index_Type'First .. Seqs.Last (M.Free) - 1 =>
           Pool.Cells (Seqs.Get (M.Free, I)).Next = Seqs.Get (M.Free, I + 1));
         pragma Loop_Invariant
           (Seqs.Length (M.Free) > 0 and then Seqs.Get (M.Free, Index_Type'First) = Pool.First);
         pragma Loop_Invariant (for all J in Index_Type'First .. Seqs.Last (M.Free) =>
           (for all K in Index_Type'First .. Seqs.Last (M.Free) =>
             (if Seqs.Get (M.Free, J) = Seqs.Get (M.Free, K) then J = K)));
      end loop;

      return M;
   end Model;

   -----------------------------------------------------------------------------

   procedure Empty_Valid_Lemma (Pool : Pool_Type)
   is
      procedure Aux (S : Seqs.Sequence)
      with
        Pre => Seqs.Length (S) >= Big (Index_Type'Range_Length) and then
          (for all J in Index_Type => Seqs.Get (S, J) = J),
        Post => (for all I in Index_Type => Contains (S, I));

      procedure Aux (S : Seqs.Sequence)
      is null;

      F : constant Seqs.Sequence := Model (Pool).Free;
   begin
      pragma Assert (Welltyped (Pool));
      pragma Assert (for all I in Index_Type =>
        I = Index_Type'Last or else Pool.Cells (I).Next = I + 1);
      for I in Index_Type loop
         pragma Loop_Invariant (for all J in Index_Type =>
           (if J <= I then Seqs.Get (F, J) = J));
      end loop;

      Aux (F);
      --  The free list of the empty pool enumerates every cell, so its length is
      --  at least the number of cells (already needed for Aux's precondition).
      pragma Assert
        (Seqs.Length (Model (Pool).Free) >= Big (Index_Type'Range_Length));
   end Empty_Valid_Lemma;

   -----------------------------------------------------------------------------

   procedure Free_Lemma
     (Old_Pool : Pool_Type;
      New_Pool : Pool_Type;
      Index    : Index_Type)
   is
      pragma Unreferenced (Index);
      S1 : constant Seqs.Sequence := Model (Old_Pool).Free;
      S2 : constant Seqs.Sequence := Model (New_Pool).Free;
   begin
      for I in Index_Type'First .. Seqs.Last (S1) loop
         pragma Loop_Invariant (Seqs.Last (S2) >= I + 1);
         pragma Loop_Invariant (for all J in Index_Type'First .. I => J + 1 <= Seqs.Last (S2));
         pragma Loop_Invariant
           (for all J in Index_Type'First .. I =>
             Seqs.Get (S1, J) = Seqs.Get (S2, J + 1));
         pragma Loop_Invariant
         (for all J in Index_Type'First + 1 .. I + 1 =>
           Seqs.Get (S1, J - 1) = Seqs.Get (S2, J));
      end loop;
   end Free_Lemma;

   -----------------------------------------------------------------------------

   procedure Store_Lemma
     (Old_Pool : Pool_Type;
      New_Pool : Pool_Type;
      Element  : Element_Type;
      Index    : Index_Type)
   is
      pragma Unreferenced (Element, Index);

      procedure Aux (Pool : Pool_Type; S : Seqs.Sequence)
      with
        Pre =>
          Welltyped (Pool) and then
          S = Model (Pool).Free and then
          (if Pool.First in Index_Type
           then Pool.Cells (Seqs.Get (S, Seqs.Last (S))).Next not in Index_Type) and then
          (for all I in Index_Type => (if Is_Free_Int (Pool, I) then Contains (S, I))),
        Post => Valid (Pool);

      procedure Aux (Pool : Pool_Type; S : Seqs.Sequence) is null;

      U : constant Seqs.Sequence := Model (Old_Pool).Free;
      V : constant Seqs.Sequence := Model (New_Pool).Free;
   begin
      for I in Index_Type'First .. Seqs.Last (V) loop
         pragma Loop_Invariant (Seqs.Last (U) >= I + 1);
         pragma Loop_Invariant (for all J in Index_Type'First .. I => J + 1 <= Seqs.Last (U));
         pragma Loop_Invariant
           (for all J in Index_Type'First .. I => Seqs.Get (V, J) = Seqs.Get (U, J + 1));
         pragma Loop_Invariant
           (for all J in Index_Type'First + 1 .. I + 1 => Seqs.Get (V, J - 1) = Seqs.Get (U, J));
      end loop;

      Aux (New_Pool, V);
   end Store_Lemma;

   -----------------------------------------------------------------------------

   procedure Set_Lemma
     (Old_Pool : Pool_Type;
      New_Pool : Pool_Type;
      Element  : Element_Type;
      Index    : Index_Type)
   is
      Old_Model : constant Model_Type    := Model (Old_Pool);
      New_Model : constant Model_Type    := Model (New_Pool);
      U         : constant Seqs.Sequence := Old_Model.Free;
      V         : constant Seqs.Sequence := New_Model.Free;
   begin
      for I in Index_Type'First .. Seqs.Last (V) loop
         pragma Loop_Invariant (Seqs.Last (U) >= I);
         pragma Loop_Invariant
           (for all J in Index_Type'First .. I => Seqs.Get (V, J) = Seqs.Get (U, J));
      end loop;
      for I in Index_Type loop
         pragma Loop_Invariant (for all J in Index_Type'First .. I =>
           (Is_Free_Int (Old_Pool, J) = Is_Free_Int (New_Pool, J)));
         pragma Loop_Invariant (for all J in Index_Type'First .. I =>
           (if not Is_Free_Int (Old_Pool, J) and J /= Index
            then Maps.Get (Old_Model.Used, J)
              = Maps.Get (New_Model.Used, J)));
         pragma Loop_Invariant (for all J in Index_Type'First .. I =>
           (if not Is_Free_Int (Old_Pool, J) and J = Index
            then Maps.Get (New_Model.Used, J) = Element));
      end loop;
   end Set_Lemma;

   -----------------------------------------------------------------------------

begin
   Empty_Valid_Lemma (Empty_Pool);
end Pools;
