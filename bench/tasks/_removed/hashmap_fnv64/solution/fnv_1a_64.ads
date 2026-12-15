with Interfaces;

package FNV_1A_64
with SPARK_Mode
is

   type Hash_Type is new Interfaces.Unsigned_64;

   --  Benchmark-Erweiterung ggü. Upstream (siehe extraction.md): Der
   --  Original-Spec hat keine Contracts auf Hash; ohne funktionale Post
   --  wäre der Task nicht benchmarkbar (jeder Body wäre formal gleichwertig).
   --  Zudem: Byte_Array mit eigenem Index-Typ (nicht Storage_Array), damit
   --  die Bounds-Arithmetik der Rekursion beweisbar bleibt.

   type Byte_Index is range 1 .. 2**12;
   type Byte_Array is array (Byte_Index range <>) of Interfaces.Unsigned_8;

   FNV64_Prime : constant Hash_Type := 16#00000100000001B3#;
   FNV64_Basis : constant Hash_Type := 16#CBF29CE484222325#;

   --  Funktionale Spezifikation: FNV_1a (S, J) = FNV-1a über S'First .. J.
   --  Ghost-Funktion, vorwärts rekursiv; J < S'First => Basis.
   function FNV_1a (S : Byte_Array; J : Byte_Index'Base) return Hash_Type is
     (if J < S'First then FNV64_Basis
      else FNV64_Prime * (FNV_1a (S, J - 1) xor Hash_Type (S (J))))
   with Pre => J in S'First - 1 .. S'Last;

   --  Totale Spezifikation inklusive Leerfall:
   function FNV_1a_Total (S : Byte_Array) return Hash_Type is
     (if S'Length = 0 then FNV64_Basis else FNV_1a (S, S'Last));

   function Hash (Bytes : Byte_Array) return Hash_Type
   with Post => Hash'Result = FNV_1a_Total (Bytes);

end FNV_1A_64;
