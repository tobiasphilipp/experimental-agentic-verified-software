--  CRL/OCSP distribution HTTP server: the NON-proven IO shell.
--
--  This is the only part with sockets.  It accepts connections one at a time,
--  reads a bounded request (with a receive timeout to blunt slow-read DoS),
--  hands the raw bytes to the AoRTE-proven SPARK.Certificates.HTTP parser, routes the
--  result against a FIXED set of paths (so no request byte ever forms a file
--  path), and sends a proven-built response with Connection: close.  Routes:
--      GET  /crl     -> CRL_File   (application/pkix-crl)
--      GET|POST /ocsp -> OCSP_File (application/ocsp-response)   [if non-empty]
--      GET  /health  -> "ok"
--      anything else -> 404 / 405 / 400 / 413
--  Bodies are SPARK_Mode => Off.

package SPARK.Certificates.HTTP.Server
  with SPARK_Mode => Off
is
   --  Serve until the process is terminated.
   --    CRL_File           -> served at GET /crl.
   --    OCSP_File          -> served verbatim at /ocsp (static pre-signed response).
   --    DB_Dir + Responder_Seed_Hex (64 hex) -> DYNAMIC OCSP: each POST /ocsp is
   --       parsed for its serial, looked up in the database, and answered with a
   --       freshly composite-signed response (overrides OCSP_File).
   --  EST_CA_Cert (optional): a CA certificate DER served at the EST endpoint
   --  GET /.well-known/est/cacerts; with a responder seed, POST
   --  /.well-known/est/simpleenroll verifies a PKCS#10 and issues a leaf.
   procedure Run
     (Port               : Positive;
      CRL_File           : String;
      OCSP_File          : String := "";
      DB_Dir             : String := "";
      Responder_Seed_Hex : String := "";
      Responder_CN       : String := "PQC Root CA";
      EST_CA_Cert        : String := "");

end SPARK.Certificates.HTTP.Server;
