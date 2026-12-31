--  Issued-certificate database: the PROVEN, IO-free core.
--
--  Holds an in-memory model of issued certificates (serial, validity, subject
--  CN, revocation status) with total, AoRTE-proven operations, plus a
--  fixed-width line codec so a thin non-proven IO shell
--  (SPARK.Certificates.Cert_DB.Store) can persist the model to a flat index file with
--  zero logic of its own.  This package performs NO input/output.

with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.X509;

package SPARK.Certificates.Cert_DB
  with SPARK_Mode => On
is
   Max_Ser     : constant := 32;     --  serialNumber value octets
   Max_CN      : constant := 64;     --  subject commonName characters
   Max_Records : constant := 4096;   --  certificates per database
   Line_Len    : constant := 175;    --  fixed width of one index line

   subtype Time_Str is String (1 .. 13);   --  UTCTime "YYMMDDHHMMSSZ"
   type Cert_Status is (Active, Revoked);

   type Serial_T is record
      Len  : Natural range 0 .. Max_Ser := 0;
      Data : Byte_Array (1 .. Max_Ser) := (others => 0);
   end record;

   type CN_T is record
      Len  : Natural range 0 .. Max_CN := 0;
      Data : String (1 .. Max_CN) := (others => ' ');
   end record;

   type Cert_Record is record
      Serial     : Serial_T;
      Status     : Cert_Status := Active;
      Not_Before : Time_Str := (others => '0');
      Not_After  : Time_Str := (others => '0');
      Revoked_At : Time_Str := (others => '-');
      Reason     : Natural range 0 .. 255 := 0;   --  CRL reason code
      CN         : CN_T;
   end record;

   type Record_Array is array (1 .. Max_Records) of Cert_Record;
   type DB is record
      Count   : Natural range 0 .. Max_Records := 0;
      Records : Record_Array;
   end record;

   Empty_DB : constant DB := (Count => 0, others => <>);

   --  True iff two serials are byte-for-byte equal.
   function Same_Serial (A, B : Serial_T) return Boolean is
     (A.Len = B.Len
      and then (for all K in 1 .. A.Len => A.Data (K) = B.Data (K)))
     with Global => null;

   --  Build a Serial_T from value octets (clamped to Max_Ser).
   function Make_Serial (B : Byte_Array) return Serial_T
     with Global => null;

   --  Extract a record (serial, validity, subject CN, status = Active) from a
   --  parsed certificate.  Ok = False if the certificate does not parse.
   procedure From_Cert (Cert : Byte_Array; R : out Cert_Record; Ok : out Boolean)
     with Global => null,
          Pre => Valid_Buffer (Cert);

   --  Index of the record with this serial, or 0 if absent.  SOUND: a non-zero
   --  result really names a record whose serial matches (the lookup never points
   --  at the wrong certificate).
   function Find (D : DB; Serial : Serial_T) return Natural
     with Global => null,
          Post => Find'Result <= D.Count
                  and then (if Find'Result /= 0 then
                              Same_Serial (D.Records (Find'Result).Serial, Serial));

   --  Insert R.  Ok = False if the serial already exists or the DB is full.
   --  On success the record is appended verbatim at the new last index.
   procedure Insert (D : in out DB; R : Cert_Record; Ok : out Boolean)
     with Global => null,
          Post => D.Count >= D'Old.Count and then D.Count <= D'Old.Count + 1
                  and then (if Ok then D.Count = D'Old.Count + 1
                                      and then D.Records (D.Count) = R);

   --  Mark the certificate with this serial revoked.  Ok = False if not found.
   procedure Revoke
     (D : in out DB; Serial : Serial_T; At_Time : Time_Str;
      Reason : Natural; Ok : out Boolean)
     with Global => null, Pre => Reason <= 255,
          Post => D.Count = D'Old.Count;

   --  SOUND: a "revoked" verdict really corresponds to a matching record whose
   --  status is Revoked.
   function Is_Revoked (D : DB; Serial : Serial_T) return Boolean
     with Global => null,
          Post => (if Is_Revoked'Result then
                     Find (D, Serial) /= 0
                     and then D.Records (Find (D, Serial)).Status = Revoked);

   --  Fixed-width line codec (exactly Line_Len characters, no delimiters).
   procedure Format (R : Cert_Record; Line : out String; Last : out Natural)
     with Global => null,
          Pre  => Line'First = 1 and then Line'Length >= Line_Len,
          Post => Last = Line_Len;

   procedure Parse_Line (Line : String; R : out Cert_Record; Ok : out Boolean)
     with Global => null,
          Pre => Line'First = 1 and then Line'Length <= 8192;

end SPARK.Certificates.Cert_DB;
