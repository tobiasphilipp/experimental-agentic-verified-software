--  Human-readable description of a composite X.509 certificate (for the certtool
--  utility and tests).  NOT part of the proven library.

with SPARK.Certificates;

package Cert_View is
   function Describe (Cert : SPARK.Certificates.Byte_Array) return String;
end Cert_View;
