with Ada.Streams;            use Ada.Streams;
with Interfaces;             use type Interfaces.Unsigned_8;
with Interfaces.C;          use type Interfaces.C.long;
with Ada.Directories;
with Ada.Text_IO;
with Ada.Calendar;
with Ada.Calendar.Formatting;
with Ada.Calendar.Conversions;
with Ada.Strings.Unbounded;
with Ada.Streams.Stream_IO;
with GNAT.Sockets;           use GNAT.Sockets;
with SPARK.Certificates.OCSP;
with SPARK.Certificates.Cert_DB;
with SPARK.Certificates.Cert_DB.Store;
with SPARK.Certificates.HTTP.Cache;
with SPARK.Certificates.Base64;
with SPARK.Certificates.CMS;
with SPARK.Certificates.CSR;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Writer;

package body SPARK.Certificates.HTTP.Server
  with SPARK_Mode => Off
is
   package SIO renames Ada.Streams.Stream_IO;
   package CDB renames SPARK.Certificates.Cert_DB;
   package CS  renames SPARK.Certificates.Composite_Sig;
   package US  renames Ada.Strings.Unbounded;
   use type CDB.Cert_Status;

   Max_Payload : constant := Max_Response - 1024;

   type OCSP_Cfg is record
      Enabled : Boolean := False;
      SK      : Byte_Array (1 .. CS.MLDSA_SK_Len) := (others => 0);
      ES      : Byte_Array (1 .. CS.Ed_Seed_Len)  := (others => 0);
   end record;

   --  Shared, read-only server configuration (set once before workers start).
   G_CRL, G_OCSP, G_DB, G_CN : US.Unbounded_String;
   G_EST_Cert : US.Unbounded_String;   --  CA cert DER served at EST /cacerts
   G_Cfg      : OCSP_Cfg;
   G_Listener : Socket_Type;

   --  The one piece of MUTABLE state the workers share: the cached revocation
   --  database.  It is a SPARK-proved protected object (SPARK.Certificates.HTTP.Cache)
   --  -- race-free and AoRTE by construction -- so concurrent lookups cannot
   --  corrupt it.  File IO happens OUTSIDE the lock (see Refresh_DB).
   Cache : SPARK.Certificates.HTTP.Cache.Shared_DB;

   ------------------------------------------------------------ time formatting

   function Now_GT (Plus_Days : Natural) return SPARK.Certificates.OCSP.Gen_Time_String is
      use Ada.Calendar;
      T  : constant Time := Clock + Duration (Plus_Days) * 86_400.0;
      Y  : Year_Number;
      Mo : Month_Number;
      Dy : Day_Number;
      Hh : Ada.Calendar.Formatting.Hour_Number;
      Mm : Ada.Calendar.Formatting.Minute_Number;
      Ss : Ada.Calendar.Formatting.Second_Number;
      Sd : Ada.Calendar.Formatting.Second_Duration;
      Lp : Boolean;
      function P2 (N : Natural) return String is
         S : constant String := Natural'Image (N + 100);
      begin
         return S (S'Last - 1 .. S'Last);
      end P2;
      function P4 (N : Natural) return String is
         S : constant String := Natural'Image (N + 10_000);
      begin
         return S (S'Last - 3 .. S'Last);
      end P4;
   begin
      Ada.Calendar.Formatting.Split (T, Y, Mo, Dy, Hh, Mm, Ss, Sd, Lp);
      return P4 (Y) & P2 (Mo) & P2 (Dy) & P2 (Natural (Hh)) & P2 (Natural (Mm))
             & P2 (Natural (Ss)) & "Z";
   end Now_GT;

   ------------------------------------------------------ cached DB lookup (safe)

   --  Ensure the cache reflects the current <dir>/index.  The staleness check
   --  and lookup run inside the proved protected object Cache; the (possibly
   --  blocking) file IO runs OUTSIDE the lock and the result is Installed.  The
   --  index's modification time is reduced to a plain Unix epoch so the cache
   --  stays free of Ada.Calendar.Time (un-analysable in SPARK).
   procedure Refresh_DB (Dir : String) is
      Path : constant String := Dir & "/index";
      MT   : Interfaces.Unsigned_64 := 0;
   begin
      if Ada.Directories.Exists (Path) then
         declare
            pragma Warnings (Off, "*obsolescent*");
            L : constant Interfaces.C.long :=
              Ada.Calendar.Conversions.To_Unix_Time
                (Ada.Directories.Modification_Time (Path));
            pragma Warnings (On, "*obsolescent*");
         begin
            if L > 0 then
               MT := Interfaces.Unsigned_64 (L);
            end if;
         end;
      end if;
      if Dir'Length <= SPARK.Certificates.HTTP.Cache.Max_Dir
        and then Cache.Stale (Dir, MT)
      then
         declare
            D  : CDB.DB;
            Ok : Boolean;
         begin
            CDB.Store.Open (Dir, D, Ok);
            Cache.Install (Dir, D, MT);
         end;
      end if;
   end Refresh_DB;

   ----------------------------------------------------------------- socket IO

   function Recv_Request (Sock : Socket_Type; Buf : out Byte_Array) return Natural is
      Total : Natural := 0;
   begin
      Buf := (others => 0);
      loop
         declare
            Chunk : Stream_Element_Array (1 .. 2048);
            Last  : Stream_Element_Offset;
         begin
            Receive_Socket (Sock, Chunk, Last);
            exit when Last < Chunk'First;
            for I in Chunk'First .. Last loop
               exit when Total >= Buf'Last;
               Total := Total + 1;
               Buf (Total) := Byte (Chunk (I));
            end loop;
            exit when Total >= Buf'Last;
            declare
               Hdr_End : Natural := 0;
            begin
               for I in 1 .. Total - 3 loop
                  if Buf (I) = 13 and then Buf (I + 1) = 10
                    and then Buf (I + 2) = 13 and then Buf (I + 3) = 10
                  then
                     Hdr_End := I + 3; exit;
                  end if;
               end loop;
               if Hdr_End > 0 then
                  declare
                     R : Request;
                  begin
                     Parse (Buf (1 .. Total), R);
                     exit when R.Result /= PR_OK or else R.Method /= M_POST
                       or else R.Content_Len = 0
                       or else (R.Body_First > 0
                                and then Total >= R.Body_First + R.Content_Len - 1);
                  end;
               end if;
            end;
         end;
      end loop;
      return Total;
   end Recv_Request;

   function Slurp (Path : String; Buf : out Byte_Array; Len : out Natural) return Boolean is
      F : SIO.File_Type;
   begin
      Len := 0;
      Buf := (others => 0);
      if not Ada.Directories.Exists (Path) then
         return False;
      end if;
      declare
         Size : constant Natural := Natural (Ada.Directories.Size (Path));
      begin
         if Size > Buf'Length then
            return False;
         end if;
         SIO.Open (F, SIO.In_File, Path);
         declare
            SEA  : Stream_Element_Array (1 .. Stream_Element_Offset (Size));
            Last : Stream_Element_Offset;
         begin
            SIO.Read (F, SEA, Last);
            for I in 1 .. Natural (Last) loop
               Buf (Buf'First + I - 1) := Byte (SEA (Stream_Element_Offset (I)));
            end loop;
            Len := Natural (Last);
         end;
         SIO.Close (F);
         return True;
      end;
   exception
      when others =>
         if SIO.Is_Open (F) then SIO.Close (F); end if;
         return False;
   end Slurp;

   procedure Send_All (Sock : Socket_Type; Data : Byte_Array; Len : Natural) is
      SEA  : Stream_Element_Array (1 .. Stream_Element_Offset (Len));
      Last : Stream_Element_Offset;
   begin
      for I in 1 .. Len loop
         SEA (Stream_Element_Offset (I)) := Stream_Element (Data (Data'First + I - 1));
      end loop;
      Send_Socket (Sock, SEA, Last);
   end Send_All;

   ------------------------------------------------------ dynamic OCSP response

   procedure Make_OCSP
     (DB_Dir : String; Cfg : OCSP_Cfg; CN : String; Body_Bytes : Byte_Array;
      Resp : out Byte_Array; Resp_Len : out Natural; Ok : out Boolean)
   is
      Ser    : Byte_Array (1 .. 32);
      SLen   : Natural;
      Pok    : Boolean;
      NBuf   : Byte_Array (1 .. 128);
      NLen   : Natural;
      Has_N  : Boolean;
      This_U : constant SPARK.Certificates.OCSP.Gen_Time_String := Now_GT (0);
      Next_U : constant SPARK.Certificates.OCSP.Gen_Time_String := Now_GT (1);
   begin
      Resp := (others => 0);
      Resp_Len := 0;
      Ok := False;
      if Body_Bytes'Length = 0 then
         return;
      end if;
      declare
         B1 : Byte_Array (1 .. Body_Bytes'Length) := Body_Bytes;
      begin
         SPARK.Certificates.OCSP.Request_Serial (B1, Ser, SLen, Pok);
         SPARK.Certificates.OCSP.Request_Nonce (B1, NBuf, NLen, Has_N);
      end;
      if not Pok or else SLen = 0 then
         return;
      end if;
      declare
         S_T    : constant CDB.Serial_T := CDB.Make_Serial (Ser (1 .. SLen));
         Found  : Boolean;
         Revd   : Boolean;
         Rev_DB : CDB.Time_Str;
         Rev_At : SPARK.Certificates.OCSP.Gen_Time_String := "20000101000000Z";
         RB     : SPARK.Certificates.Writer.Builder;
         Bok    : Boolean;
      begin
         Refresh_DB (DB_Dir);
         Cache.Lookup (S_T, Found, Revd, Rev_DB);
         if Revd then
            Rev_At := "20" & Rev_DB;          --  UTCTime -> GeneralizedTime
         end if;
         SPARK.Certificates.OCSP.Build_Response
           (Cfg.SK, Cfg.ES, CN, Ser (1 .. SLen), Revd, This_U, Next_U, Rev_At,
            NBuf (1 .. NLen), Has_N, RB, Bok);
         if not Bok then
            return;
         end if;
         declare
            RB_Buf : Byte_Array (1 .. SPARK.Certificates.Writer.Max_Len) :=
              (others => 0);
            RB_Len : SPARK.Certificates.Writer.Count;
         begin
            SPARK.Certificates.Writer.To_Bytes (RB, RB_Buf, RB_Len);
          declare
            Bytes : constant Byte_Array := RB_Buf (1 .. RB_Len);
          begin
            if Bytes'Length > Resp'Length then
               return;
            end if;
            Resp (Resp'First .. Resp'First + Bytes'Length - 1) := Bytes;
            Resp_Len := Bytes'Length;
            Ok := True;
          end;
         end;
      end;
   end Make_OCSP;

   ------------------------------------------------------------- request handler

   procedure Handle (Sock : Socket_Type) is
      CRL_File  : constant String := US.To_String (G_CRL);
      OCSP_File : constant String := US.To_String (G_OCSP);
      DB_Dir    : constant String := US.To_String (G_DB);
      CN        : constant String := US.To_String (G_CN);
      Cfg       : OCSP_Cfg renames G_Cfg;
      Buf  : Byte_Array (1 .. Max_Request);
      Got  : Natural;
      Req  : Request;
      Resp : Byte_Array (1 .. Max_Response);
      Last : Natural;
      Ok   : Boolean;
      Empty : constant Byte_Array (1 .. 0) := (others => 0);

      procedure Respond (Code : Status_Code; Kind : Content_Kind; Payload : Byte_Array) is
      begin
         Build_Response (Code, Kind, Payload, Resp, Last, Ok);
         if Ok then
            Send_All (Sock, Resp, Last);
         end if;
      end Respond;

      procedure Serve_File (Path : String; Kind : Content_Kind) is
         FBuf : Byte_Array (1 .. Max_Payload);
         FLen : Natural;
      begin
         if Slurp (Path, FBuf, FLen) then
            Respond (OK_200, Kind, FBuf (1 .. FLen));
         else
            Respond (Not_Found_404, CT_Text, Empty);
         end if;
      end Serve_File;

      --  Build + send a dynamic OCSP response for a DER OCSPRequest body.
      procedure Respond_OCSP (Body_Bytes : Byte_Array) is
         OResp : Byte_Array (1 .. Max_Payload);
         OLen  : Natural;
         OOk   : Boolean;
      begin
         Make_OCSP (DB_Dir, Cfg, CN, Body_Bytes, OResp, OLen, OOk);
         if OOk then
            Respond (OK_200, CT_OCSP, OResp (1 .. OLen));
         else
            Respond (Bad_400, CT_Text, Empty);
         end if;
      end Respond_OCSP;

      --  Percent-decode a URL path segment (for OCSP-over-GET, RFC 6960 A.1).
      procedure URL_Decode
        (S : String; Out_B : out Byte_Array; Out_Len : out Natural; Ok : out Boolean)
      is
         J : Natural := 0;
         I : Natural := S'First;
         function Hex (C : Character) return Integer is
           (case C is
              when '0' .. '9' => Character'Pos (C) - Character'Pos ('0'),
              when 'a' .. 'f' => Character'Pos (C) - Character'Pos ('a') + 10,
              when 'A' .. 'F' => Character'Pos (C) - Character'Pos ('A') + 10,
              when others     => -1);
      begin
         Out_B := (others => 0);
         Out_Len := 0;
         Ok := True;
         while I <= S'Last loop
            if S (I) = '%' and then I + 2 <= S'Last then
               declare
                  H1 : constant Integer := Hex (S (I + 1));
                  H2 : constant Integer := Hex (S (I + 2));
               begin
                  if H1 < 0 or else H2 < 0 or else J >= Out_B'Length then
                     Ok := False; return;
                  end if;
                  J := J + 1;
                  Out_B (Out_B'First + J - 1) := Byte (16 * H1 + H2);
                  I := I + 3;
               end;
            elsif S (I) = '%' then
               Ok := False; return;             --  truncated escape
            else
               if J >= Out_B'Length then Ok := False; return; end if;
               J := J + 1;
               Out_B (Out_B'First + J - 1) := Byte (Character'Pos (S (I)));
               I := I + 1;
            end if;
         end loop;
         Out_Len := J;
      end URL_Decode;

      --  Send a cert (or cert chain) as a base64 EST certs-only PKCS#7 response.
      procedure Respond_Certs_Only (Cert_DER : Byte_Array) is
         P7B : constant SPARK.Certificates.Writer.Builder :=
           SPARK.Certificates.CMS.Certs_Only (Cert_DER);
      begin
         if not SPARK.Certificates.Writer.Ok (P7B) then
            Respond (Server_Err_500, CT_Text, Empty); return;
         end if;
         declare
            P7_Buf : Byte_Array (1 .. SPARK.Certificates.Writer.Max_Len) :=
              (others => 0);
            P7_Len : SPARK.Certificates.Writer.Count;
         begin
            SPARK.Certificates.Writer.To_Bytes (P7B, P7_Buf, P7_Len);
          declare
            P7   : constant Byte_Array := P7_Buf (1 .. P7_Len);
            B64  : Byte_Array (1 .. SPARK.Certificates.Base64.Encoded_Length (P7'Length));
            BLen : Natural;
            BOk  : Boolean;
          begin
            SPARK.Certificates.Base64.Encode (P7, B64, BLen, BOk);
            if BOk and then BLen in 1 .. Max_Payload then
               Respond (OK_200, CT_PKCS7, B64 (1 .. BLen));
            else
               Respond (Server_Err_500, CT_Text, Empty);
            end if;
          end;
         end;
      end Respond_Certs_Only;

      --  EST /cacerts (RFC 7030 §4.1): the configured CA cert, certs-only.
      procedure Respond_EST_CACerts is
         CA_Path : constant String := US.To_String (G_EST_Cert);
         FBuf    : Byte_Array (1 .. Max_Payload);
         FLen    : Natural;
      begin
         if CA_Path = "" or else not Slurp (CA_Path, FBuf, FLen) or else FLen = 0 then
            Respond (Not_Found_404, CT_Text, Empty);
         else
            Respond_Certs_Only (FBuf (1 .. FLen));
         end if;
      end Respond_EST_CACerts;

      --  EST /simpleenroll (RFC 7030 §4.2): base64 PKCS#10 in, verify the
      --  proof-of-possession, issue a leaf, return it certs-only.
      procedure Respond_EST_Enroll (Body_Bytes : Byte_Array) is
         In1   : Byte_Array (1 .. Body_Bytes'Length) := Body_Bytes;
         DERB  : Byte_Array (1 .. Body_Bytes'Length);
         DLen  : Natural;
         DOk   : Boolean;
      begin
         SPARK.Certificates.Base64.Decode (In1, DERB, DLen, DOk);
         if not DOk or else DLen = 0 then
            Respond (Bad_400, CT_Text, Empty); return;
         end if;
         declare
            Cert_B : SPARK.Certificates.Writer.Builder;
            IOk    : Boolean;
            Spec   : constant SPARK.Certificates.Issue.Cert_Spec :=
              (Has_Key_Usage => True,
               Usage         => (Digital_Signature => True, others => False),
               Has_EKU       => True,
               EKU           => (Client_Auth => True, others => False),
               others        => <>);
         begin
            SPARK.Certificates.CSR.Issue_From_CSR
              (DERB (1 .. DLen), Cfg.SK, Cfg.ES, CN,
               "250101000000Z", "270101000000Z", Spec, Cert_B, IOk);
            if not IOk or else not SPARK.Certificates.Writer.Ok (Cert_B) then
               Respond (Bad_400, CT_Text, Empty);
            else
               declare
                  CB_Buf : Byte_Array (1 .. SPARK.Certificates.Writer.Max_Len) :=
                    (others => 0);
                  CB_Len : SPARK.Certificates.Writer.Count;
               begin
                  SPARK.Certificates.Writer.To_Bytes (Cert_B, CB_Buf, CB_Len);
                  Respond_Certs_Only (CB_Buf (1 .. CB_Len));
               end;
            end if;
         end;
      end Respond_EST_Enroll;
   begin
      Got := Recv_Request (Sock, Buf);
      if Got = 0 then
         Respond (Bad_400, CT_Text, Empty);
         return;
      end if;
      Parse (Buf (1 .. Got), Req);
      case Req.Result is
         when PR_Too_Large  => Respond (Too_Large_413, CT_Text, Empty);
         when PR_Bad_Method => Respond (Method_405, CT_Text, Empty);
         when PR_Bad        => Respond (Bad_400, CT_Text, Empty);
         when PR_OK =>
            if Req.Method = M_GET and then Path_Is (Req, "/crl") then
               Serve_File (CRL_File, CT_CRL);
            elsif Path_Is (Req, "/ocsp") then
               if Cfg.Enabled and then Req.Method = M_POST
                 and then Req.Content_Len > 0 and then Req.Body_First > 0
                 and then Req.Body_First + Req.Content_Len - 1 <= Got
               then
                  Respond_OCSP
                    (Buf (Req.Body_First .. Req.Body_First + Req.Content_Len - 1));
               elsif OCSP_File /= "" then
                  Serve_File (OCSP_File, CT_OCSP);
               else
                  Respond (Bad_400, CT_Text, Empty);
               end if;
            elsif Cfg.Enabled and then Req.Method = M_GET
              and then Req.Path_Len > 6 and then Req.Path (1 .. 6) = "/ocsp/"
            then
               --  OCSP-over-GET (RFC 6960 A.1): the path tail is the URL-encoded
               --  base64 of the DER OCSPRequest.  The tail is ONLY ever decoded
               --  and parsed -- never used to build a file path.
               declare
                  Enc   : constant String := Req.Path (7 .. Req.Path_Len);
                  URL   : Byte_Array (1 .. Enc'Length);
                  ULen  : Natural;
                  UOk   : Boolean;
                  DERB  : Byte_Array (1 .. Enc'Length);
                  DLen  : Natural;
                  DOk   : Boolean;
               begin
                  URL_Decode (Enc, URL, ULen, UOk);
                  if UOk and then ULen > 0 then
                     SPARK.Certificates.Base64.Decode (URL (1 .. ULen), DERB, DLen, DOk);
                     if DOk and then DLen > 0 then
                        Respond_OCSP (DERB (1 .. DLen));
                     else
                        Respond (Bad_400, CT_Text, Empty);
                     end if;
                  else
                     Respond (Bad_400, CT_Text, Empty);
                  end if;
               end;
            elsif Req.Method = M_GET
              and then Path_Is (Req, "/.well-known/est/cacerts")
            then
               Respond_EST_CACerts;
            elsif Cfg.Enabled and then Req.Method = M_POST
              and then (Path_Is (Req, "/.well-known/est/simpleenroll")
                        or else Path_Is (Req, "/.well-known/est/simplereenroll"))
              and then Req.Content_Len > 0 and then Req.Body_First > 0
              and then Req.Body_First + Req.Content_Len - 1 <= Got
            then
               Respond_EST_Enroll
                 (Buf (Req.Body_First .. Req.Body_First + Req.Content_Len - 1));
            elsif Req.Method = M_GET and then Path_Is (Req, "/health") then
               Respond (OK_200, CT_Text, (1 => 111, 2 => 107));
            else
               Respond (Not_Found_404, CT_Text, Empty);
            end if;
      end case;
   end Handle;

   --  One accept-handle-close cycle; shared by the pool of workers.
   procedure Serve_One is
      Conn : Socket_Type;
      Peer : Sock_Addr_Type;
   begin
      Accept_Socket (G_Listener, Conn, Peer);
      Set_Socket_Option (Conn, Socket_Level, (Receive_Timeout, Timeout => 5.0));
      Handle (Conn);
      Close_Socket (Conn);
   exception
      when others =>
         begin
            Close_Socket (Conn);
         exception
            when others => null;
         end;
   end Serve_One;

   --  Number of concurrent connections served (a rate cap).  The environment
   --  task is the Pool_Size-th server; Pool_Size-1 static worker tasks join it.
   Pool_Size : constant := 8;

   --  Startup barrier.  The worker tasks are library-level, so they ACTIVATE at
   --  package elaboration -- long before Run has created and bound the listening
   --  socket.  They block on this gate until Run opens it (after Listen_Socket),
   --  so no worker ever calls Accept on an unready socket.  This is the standard
   --  Ravenscar/Jorvik release pattern: a protected object with one simple
   --  barrier, in place of an unsynchronised shared flag.
   protected Startup is
      entry Wait_Open;
      procedure Open;
   private
      Open_Flag : Boolean := False;
   end Startup;

   protected body Startup is
      entry Wait_Open when Open_Flag is
      begin
         null;
      end Wait_Open;
      procedure Open is
      begin
         Open_Flag := True;
      end Open;
   end Startup;

   task type Worker;
   task body Worker is
   begin
      Startup.Wait_Open;
      loop
         Serve_One;
      end loop;
   end Worker;

   --  The pool is a STATIC, library-level array -- no task allocator and no
   --  task hierarchy (Jorvik-compliant), so the worker count is fixed at compile
   --  time and no task lives on the heap.
   Workers : array (1 .. Pool_Size - 1) of Worker;

   function Nyb (C : Character) return Natural is
     (case C is
        when '0' .. '9' => Character'Pos (C) - Character'Pos ('0'),
        when 'a' .. 'f' => Character'Pos (C) - Character'Pos ('a') + 10,
        when 'A' .. 'F' => Character'Pos (C) - Character'Pos ('A') + 10,
        when others     => 0);

   procedure Run
     (Port               : Positive;
      CRL_File           : String;
      OCSP_File          : String := "";
      DB_Dir             : String := "";
      Responder_Seed_Hex : String := "";
      Responder_CN       : String := "PQC Root CA";
      EST_CA_Cert        : String := "")
   is
      Addr : Sock_Addr_Type;
   begin
      G_CRL := US.To_Unbounded_String (CRL_File);
      G_OCSP := US.To_Unbounded_String (OCSP_File);
      G_DB := US.To_Unbounded_String (DB_Dir);
      G_CN := US.To_Unbounded_String (Responder_CN);
      G_EST_Cert := US.To_Unbounded_String (EST_CA_Cert);

      if DB_Dir /= "" and then Responder_Seed_Hex'Length = 64 then
         declare
            Seed : Byte_Array (1 .. 32);
            PK   : Byte_Array (1 .. CS.Composite_PK_Len);
            P    : Natural := Responder_Seed_Hex'First;
         begin
            for I in 1 .. 32 loop
               Seed (I) := Byte (16 * Nyb (Responder_Seed_Hex (P))
                                 + Nyb (Responder_Seed_Hex (P + 1)));
               P := P + 2;
            end loop;
            SPARK.Certificates.Keys.Gen (Seed, PK, G_Cfg.SK, G_Cfg.ES);
            G_Cfg.Enabled := True;
         end;
      end if;

      Initialize;
      Create_Socket (G_Listener);
      Set_Socket_Option (G_Listener, Socket_Level, (Reuse_Address, True));
      Addr.Addr := Any_Inet_Addr;
      Addr.Port := Port_Type (Port);
      Bind_Socket (G_Listener, Addr);
      Listen_Socket (G_Listener, 64);     --  backlog (queued connections)
      Ada.Text_IO.Put_Line
        ("CRL/OCSP server on port" & Port'Image
         & "  (workers" & Pool_Size'Image
         & ", dynamic OCSP: " & (if G_Cfg.Enabled then "on" else "off") & ")");

      --  Release the (already-activated, waiting) static worker pool now that
      --  the socket is listening; this task is the Pool_Size-th server.
      Startup.Open;
      loop
         Serve_One;
      end loop;
   end Run;

end SPARK.Certificates.HTTP.Server;
