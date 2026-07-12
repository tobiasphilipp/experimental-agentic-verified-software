--  Issued-certificate database: the thin, NON-proven IO shell.
--
--  This is the ONLY part of the database that performs input/output.  It maps
--  the proven SPARK.Certificates.Cert_DB model onto a directory:
--      <dir>/index            one fixed-width Cert_DB line per certificate
--      <dir>/certs/<hex>.der  the issued certificate DER, named by serial
--  Every parse/format/lookup decision is delegated to the proven core; this
--  layer only reads and writes bytes.  Bodies are SPARK_Mode => Off.

package SPARK.Certificates.Cert_DB.Store
  with SPARK_Mode => Off
is

   --  Load the index file into D (empty + Ok if the database does not exist yet).
   procedure Open (Dir : String; D : out DB; Ok : out Boolean);

   --  Write D back to <dir>/index (creating <dir> if needed).
   procedure Flush (Dir : String; D : DB; Ok : out Boolean);

   --  Write the certificate DER to <dir>/certs/<serial-hex>.der.
   procedure Put_Cert
     (Dir : String; Serial : Serial_T; DER : Byte_Array; Ok : out Boolean);

   --  High-level: record a freshly-issued certificate — extract its record,
   --  store its DER, add it to the index (rejecting a duplicate serial), flush.
   procedure Record_Issued (Dir : String; Cert : Byte_Array; Ok : out Boolean);

   --  High-level: mark a serial revoked in the index and flush.
   procedure Mark_Revoked
     (Dir : String; Serial : Serial_T; At_Time : Time_Str;
      Reason : Natural; Ok : out Boolean);

   --  Read, increment and persist the CA's monotonic CRL number
   --  (<dir>/crlnumber); returns the new value (>= 1).  Each generated CRL must
   --  carry a strictly greater crlNumber than the previous one.
   function Next_CRL_Number (Dir : String) return Natural;

end SPARK.Certificates.Cert_DB.Store;
