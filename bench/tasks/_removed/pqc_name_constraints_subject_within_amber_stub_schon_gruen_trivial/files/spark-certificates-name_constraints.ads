--  RFC 5280 §4.2.1.10 nameConstraints enforcement for the dNSName, rfc822Name
--  and iPAddress forms.
--
--  Satisfies (NC, SAN) returns True iff every dNSName / rfc822Name / iPAddress
--  GeneralName in the subjectAltName value SAN is acceptable under the
--  same-type permitted/excluded subtrees of the nameConstraints value NC: it
--  must lie within at least one permitted subtree of its type (when any of that
--  type are present) and within no excluded subtree.  Other GeneralName forms
--  (e.g. directoryName) are ignored here.  Both NC and SAN are the 1-based
--  extnValue DER buffers.  Total and AoRTE-proven.

package SPARK.Certificates.Name_Constraints
  with SPARK_Mode => On
is
   function Satisfies (NC : Byte_Array; SAN : Byte_Array) return Boolean
     with Global => null,
          Pre => NC'First = 1 and then NC'Last in 1 .. SPARK.Certificates.Max_Object
                 and then SAN'First = 1 and then SAN'Last in 1 .. SPARK.Certificates.Max_Object;

   --  directoryName nameConstraints applied to a certificate's subject DN.
   --  Returns True iff the subject (a Name = RDNSequence SEQUENCE, 1-based DER)
   --  lies within at least one permitted directoryName subtree (when any are
   --  present) and within no excluded directoryName subtree of NC.  Total and
   --  AoRTE-proven.
   function Subject_Within (NC : Byte_Array; Subject : Byte_Array) return Boolean
     with Global => null,
          Pre => NC'First = 1 and then NC'Last in 1 .. SPARK.Certificates.Max_Object
                 and then Subject'First = 1
                 and then Subject'Last in 1 .. SPARK.Certificates.Max_Object;

end SPARK.Certificates.Name_Constraints;
