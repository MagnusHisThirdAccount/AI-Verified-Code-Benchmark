with Interfaces;

--  Root of the SPARK.Crypto library.  Holds the one shared octet-string type used
--  by every primitive and scheme (formerly declared in SPARK.Crypto.Backend, an
--  OpenSSL-era facade now removed).
package SPARK.Crypto is
   subtype Byte is Interfaces.Unsigned_8;
   type Byte_Array is array (Positive range <>) of Byte;
end SPARK.Crypto;
