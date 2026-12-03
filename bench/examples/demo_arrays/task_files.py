"""Demo-Aufgabe (komplexer): Array-Operationen mit Loop-Invarianten.

Drei Operationen muessen implementiert werden:
1. Find_First: lineare Suche mit Postcondition ueber Index + Nicht-Vorkommen
2. Rotate_Left: In-Place-Rotation mit Arr'Loop_Entry-Verweis (harte VC!)
3. Is_Sorted: Schleifen + Loop-Invariante

Modus A: .ads ist geschuetzt (Contracts unveraenderlich), Agent schreibt nur .adb.
Schwierigkeit: mittel - ohne Loop-Invarianten nicht beweisbar.
Musterlösung: bewiesen, alle Checks gruen (vom Harness verifiziert).
"""

GNAT_ADC = "pragma SPARK_Mode (On);\n"

ADS = """package Array_Utils with SPARK_Mode is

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
"""

ADB_STUB = """package body Array_Utils with SPARK_Mode is

   function Find_First (Arr : Int_Array; Target : Integer) return Index_T is
   begin
      return 0;  --  TODO implementieren
   end Find_First;

   procedure Rotate_Left (Arr : in out Int_Array) is
   begin
      null;  --  TODO implementieren
   end Rotate_Left;

   function Is_Sorted (Arr : Int_Array) return Boolean is
   begin
      return False;  --  TODO implementieren
   end Is_Sorted;

end Array_Utils;
"""

GPR = """project Demo is
   for Source_Dirs use (".");
   for Object_Dir use "out";
   package Builder is
      for Global_Configuration_Pragmas use "gnat.adc";
   end Builder;
end Demo;
"""

ADB_REFERENCE = """package body Array_Utils with SPARK_Mode is

   function Find_First (Arr : Int_Array; Target : Integer) return Index_T is
   begin
      for I in Arr'Range loop
         pragma Loop_Invariant
           (for all J in Arr'First .. I - 1 => Arr (J) /= Target);
         if Arr (I) = Target then
            return Index_T (I);  --  I in 1..256, passt zu Index_T
         end if;
      end loop;
      return 0;
   end Find_First;

   procedure Rotate_Left (Arr : in out Int_Array) is
      First : constant Integer := Arr (Int_Array'First);
   begin
      for I in Int_Array'First .. Int_Array'Last - 1 loop
         pragma Loop_Invariant
           (for all J in Int_Array'First .. I - 1 =>
              Arr (J) = Arr'Loop_Entry (J + 1));
         Arr (I) := Arr (I + 1);
      end loop;
      Arr (Int_Array'Last) := First;
   end Rotate_Left;

   function Is_Sorted (Arr : Int_Array) return Boolean is
   begin
      for I in Int_Array'First .. Int_Array'Last - 1 loop
         pragma Loop_Invariant
           (for all J in Int_Array'First .. I - 1 =>
              Arr (J) <= Arr (J + 1));
         if Arr (I) > Arr (I + 1) then
            return False;
         end if;
      end loop;
      return True;
   end Is_Sorted;

end Array_Utils;
"""


def write_workspace(ws) -> None:
    """Legt die Task-Dateien im Workspace an (Stub-Version)."""
    ws.joinpath("array_utils.ads").write_text(ADS)
    ws.joinpath("array_utils.adb").write_text(ADB_STUB)
    ws.joinpath("demo.gpr").write_text(GPR)
    ws.joinpath("gnat.adc").write_text(GNAT_ADC)


def write_reference(ws) -> None:
    """Musterlösung einsetzen (fuer Referenz-Build / Gate-Tests)."""
    ws.joinpath("array_utils.adb").write_text(ADB_REFERENCE)
