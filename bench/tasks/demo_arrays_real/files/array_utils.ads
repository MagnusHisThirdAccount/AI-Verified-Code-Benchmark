package Array_Utils with SPARK_Mode is

   subtype Index_T is Natural range 0 .. 256;
   type Int_Array is array (1 .. 256) of Integer;

   --  Gibt den Index des ersten Auftretens von Target zurueck,
   --  oder 0 wenn nicht gefunden.
   function Find_First (Arr : Int_Array; Target : Integer) return Index_T
     with Post => (if Find_First'Result > 0
                   then Arr (Find_First'Result) = Target
                   else (for all I in Arr'Range => Arr (I) /= Target));

   --  Rotiert das Array nach links um eine Position:
   --  Arr(I) erhaelt den alten Wert von Arr(I+1) fuer I in 1..255,
   --  Arr(256) erhaelt den alten Wert von Arr(1).
   procedure Rotate_Left (Arr : in out Int_Array)
     with Post => (for all I in Int_Array'First .. Int_Array'Last - 1 =>
                     Arr (I) = Arr'Old (I + 1))
                and then Arr (Int_Array'Last) = Arr'Old (Int_Array'First);

   --  Prueft, ob das Array aufsteigend sortiert ist (keine Sortierung!).
   function Is_Sorted (Arr : Int_Array) return Boolean
     with Post => Is_Sorted'Result =
                    (for all I in Int_Array'First .. Int_Array'Last - 1 =>
                       Arr (I) <= Arr (I + 1));

end Array_Utils;
