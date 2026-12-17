--  File persistence for the tamper-evident audit log (SPARK_Mode => Off: this
--  is the only part that touches the filesystem).  The hash-chain arithmetic is
--  the proven SPARK.Certificates.Audit; this shell appends records to <dir>/audit.log
--  and re-verifies the whole chain.  Each line is
--      <seq>|<time>|<event>|<subject>|<hex H(n)>
--  where H(n) = SHA-512 (H(n-1) || "<seq>|<time>|<event>|<subject>").

package SPARK.Certificates.Audit.Store
  with SPARK_Mode => Off
is
   --  Append one event, chaining onto the current tail hash.  Ok = False on IO
   --  failure.
   procedure Append
     (Dir     : String;
      Time    : String;
      Event   : String;
      Subject : String;
      Ok      : out Boolean);

   --  Recompute the chain over <dir>/audit.log.  Good = True iff every stored
   --  hash matches; on tamper, Bad_Line is the 1-based line that first fails
   --  (0 when Good).  Count is the number of records read.
   procedure Verify
     (Dir      : String;
      Good     : out Boolean;
      Bad_Line : out Natural;
      Count    : out Natural);

end SPARK.Certificates.Audit.Store;
