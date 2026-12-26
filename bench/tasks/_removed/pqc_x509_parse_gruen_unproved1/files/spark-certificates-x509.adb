with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.OID;

package body SPARK.Certificates.X509
  with SPARK_Mode => On
is
   use type D.Element;

   --  Span over the whole element E that began at offset Start.
   function Full_Span (Start : D.Buf_Pos; E : D.Element) return Span is
     (First => Start, Length => E.Next - Start)
     with Pre => D.Is_OK (E) and then E.Next >= Start;

   --  Span over the content (value) octets of E.
   procedure Parse (Buf : Byte_Array; Info : out Cert_Info) is

   begin
      null;
   end Parse;

end SPARK.Certificates.X509;
