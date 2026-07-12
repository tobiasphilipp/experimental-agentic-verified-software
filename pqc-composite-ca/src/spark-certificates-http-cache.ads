--  Shared, concurrent revocation-database cache for the HTTP server's worker
--  pool.  The cached DB is the ONE piece of state the workers share, so it is
--  the one piece that must be race-free.  It is a protected object -- mutual
--  exclusion is structural -- and, unlike the IO shell around it, it is
--  SPARK_Mode => On and proved free of run-time errors: the workers cannot
--  race, corrupt, or out-of-bounds the cache by construction.
--
--  To stay inside SPARK it holds NO Unbounded_String and NO Ada.Calendar.Time
--  (neither is analysable): the directory is a bounded String and the index
--  file's modification time a plain Unix epoch.  The surrounding SPARK_Mode=>Off
--  server (SPARK.Certificates.HTTP.Server) does the file IO and reloads OUTSIDE the
--  lock, then Installs the result here.

with Interfaces;
with SPARK.Certificates.Cert_DB;

package SPARK.Certificates.HTTP.Cache
  with SPARK_Mode => On
is
   package CDB renames SPARK.Certificates.Cert_DB;

   Max_Dir : constant := 4096;   --  longest DB directory path we cache

   protected type Shared_DB is

      --  True if the cache does not already hold (Dir, MT); the caller must
      --  then reload the database from disk and Install it.
      function Stale (Dir : String; MT : Interfaces.Unsigned_64) return Boolean
        with Pre => Dir'Length <= Max_Dir;

      --  Replace the cached database (called after a reload done outside any
      --  lock -- file IO must never run inside a protected action).
      procedure Install (Dir : String; D : CDB.DB; MT : Interfaces.Unsigned_64)
        with Pre => Dir'Length <= Max_Dir;

      --  Look a serial up in the cached database.
      procedure Lookup
        (Serial  : CDB.Serial_T;
         Found   : out Boolean;
         Revoked : out Boolean;
         Rev_At  : out CDB.Time_Str);

   private
      Loaded     : Boolean := False;
      Dir_Len    : Natural range 0 .. Max_Dir := 0;
      Cached_Dir : String (1 .. Max_Dir) := (others => ' ');
      Cached     : CDB.DB;
      Last_MTime : Interfaces.Unsigned_64 := 0;
   end Shared_DB;

end SPARK.Certificates.HTTP.Cache;
