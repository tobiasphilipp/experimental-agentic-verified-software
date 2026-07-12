package body SPARK.Certificates.HTTP.Cache
  with SPARK_Mode => On
is
   use type CDB.Cert_Status;
   use type Interfaces.Unsigned_64;

   protected body Shared_DB is

      function Stale (Dir : String; MT : Interfaces.Unsigned_64) return Boolean is
        (not Loaded
         or else MT /= Last_MTime
         or else Dir'Length /= Dir_Len
         or else Dir /= Cached_Dir (1 .. Dir_Len));

      procedure Install
        (Dir : String; D : CDB.DB; MT : Interfaces.Unsigned_64) is
      begin
         Cached                       := D;
         Dir_Len                      := Dir'Length;
         Cached_Dir (1 .. Dir'Length) := Dir;
         Last_MTime                   := MT;
         Loaded                       := True;
      end Install;

      procedure Lookup
        (Serial  : CDB.Serial_T;
         Found   : out Boolean;
         Revoked : out Boolean;
         Rev_At  : out CDB.Time_Str)
      is
         Idx : constant Natural := CDB.Find (Cached, Serial);
      begin
         Found   := False;
         Revoked := False;
         Rev_At  := (others => '0');
         if Idx /= 0 then
            Found   := True;
            Revoked := Cached.Records (Idx).Status = CDB.Revoked;
            Rev_At  := Cached.Records (Idx).Revoked_At;
         end if;
      end Lookup;

   end Shared_DB;

end SPARK.Certificates.HTTP.Cache;
