package Basic
  with SPARK_Mode => On
is
   --  A counter that increases by one and wraps back to zero once it
   --  reaches its upper limit.  The caller must confirm whether a wrap
   --  occurred, which is the interesting property for the proof.
   Modulus : constant := 128;

   procedure Tick (Count : in out Natural; Wrapped : out Boolean)
     with Pre  => Count < Modulus,
          Post => Count = (if Wrapped then 0 else Count'Old + 1)
                  and then Wrapped = (Count'Old + 1 = Modulus);
end Basic;
