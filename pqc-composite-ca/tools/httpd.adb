--  CRL/OCSP distribution server runner (non-proven driver around the proven
--  SPARK.Certificates.HTTP parser + the SPARK.Certificates.HTTP.Server socket shell).
--
--    httpd <port> --crl <file.crl> [--ocsp <file.ocsp>]
--                 [--db <dir> --responder-seed <64hex> [--responder-cn <name>]]
--    With --db + --responder-seed, POST /ocsp is answered dynamically: the
--    request's serial is looked up in the database and a fresh response signed.

with Ada.Command_Line;  use Ada.Command_Line;
with Ada.Text_IO;       use Ada.Text_IO;
with SPARK.Certificates.HTTP.Server;

procedure Httpd is
   function Opt (Name : String; Default : String := "") return String is
   begin
      for I in 1 .. Argument_Count - 1 loop
         if Argument (I) = "--" & Name then
            return Argument (I + 1);
         end if;
      end loop;
      return Default;
   end Opt;

   Port : Positive := 8080;
begin
   if Argument_Count < 1 then
      Put_Line ("usage: httpd <port> --crl <file.crl> [--ocsp <file.ocsp>]");
      Set_Exit_Status (Failure);
      return;
   end if;
   begin
      Port := Positive'Value (Argument (1));
   exception
      when others =>
         Put_Line ("error: invalid port"); Set_Exit_Status (Failure); return;
   end;
   SPARK.Certificates.HTTP.Server.Run
     (Port, Opt ("crl"), Opt ("ocsp"),
      DB_Dir => Opt ("db"),
      Responder_Seed_Hex => Opt ("responder-seed"),
      Responder_CN => Opt ("responder-cn", "PQC Root CA"),
      EST_CA_Cert => Opt ("est-ca-cert"));
end Httpd;
