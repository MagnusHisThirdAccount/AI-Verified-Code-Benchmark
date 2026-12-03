"""Toy-SPARK-Beispiel: beweist in Sekunden (keine SPARKlib, kein Generic).

Zieloperation: procedure Increment (Post-Contract, AoRTE) - Minimal-Loop-Beispiel.
Der Agent soll sie implementieren, bis GNATprove alles grün meldet.
Wichtig: SPARK_Mode muss aktiv sein, sonst generiert GNATprove keine Checks.
"""

GNAT_ADC = "pragma SPARK_Mode (On);\n"

ADS = '''package Toy is

   --  Erhoehe X um 1 (Post-Contract) - nur fuer X < Natural'Last aufrufbar.
   procedure Increment (X : in out Natural)
     with Pre  => X < Natural'Last,
          Post => X = X'Old + 1;

end Toy;
'''

ADB_BODY_STUB = '''package body Toy is

   procedure Increment (X : in out Natural)
   is
   begin
      null;  --  TODO: implementieren
   end Increment;

end Toy;
'''

GPR = '''project Toy is
   for Source_Dirs use (".");
   for Object_Dir use "out";

   package Builder is
      for Global_Configuration_Pragmas use "gnat.adc";
   end Builder;
end Toy;
'''

ADB_BODY_SOLVED = '''package body Toy is

   procedure Increment (X : in out Natural)
   is
   begin
      X := X + 1;
   end Increment;

end Toy;
'''


def write_workspace(ws) -> None:
    ws.joinpath("toy.ads").write_text(ADS)
    ws.joinpath("toy.adb").write_text(ADB_BODY_STUB)
    ws.joinpath("toy.gpr").write_text(GPR)
    ws.joinpath("gnat.adc").write_text(GNAT_ADC)
