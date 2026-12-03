with Pools;

--  Mini-Instanziierung (Benchmark-Abweichung s. extraction.md): Der Pool
--  wird mit 16 Zellen und Integer-Elementen instanziiert, damit GNATprove
--  die generischen Bodies in Sekunden statt Minuten beweist.
package Pool_Instance is

   type Cell_Index is range 1 .. 16;

   package P is new Pools
     (Index_Type   => Cell_Index,
      Element_Type => Integer);

end Pool_Instance;
