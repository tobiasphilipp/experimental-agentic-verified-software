#!/bin/sh
#  Live interop: our IKEv2 initiator against a strongSwan responder.
#
#  WHERE TO RUN THIS
#  -----------------
#  The development environment is an unprivileged container, so charon cannot
#  run there (it needs a kernel-ipsec backend over NETLINK_XFRM, i.e. root /
#  CAP_NET_ADMIN, and user namespaces are blocked).  But the work directory is
#  bind-mapped onto the host, so run this script ON THE HOST as root:
#
#      sudo sh tests/interop/run_strongswan.sh
#
#  It is fully self-locating: it derives every path from its own location, so it
#  works wherever the work dir is mounted, and it generates its own runtime
#  config + credentials (nothing is hardcoded to the container layout).
#
#  NOTE: charon's plugin directory is baked in at strongSwan build time
#  (--prefix).  It was built with prefix <workdir>/sswan; if the host mounts the
#  work dir at a *different* absolute path, rebuild strongSwan for the new path
#  (the script warns and tells you the prefix to use).  Likewise bin/ikev2_run
#  links the GNAT runtime dynamically; run on a host that has it, or rebuild
#  statically with:  gprbuild -P ikev2.gpr -largs -static-libgcc
set -eu

#  ---- self-locating paths (portable to any mount location) ----
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"                 # the ikev2 project dir
SS="${SS:-$(cd "$ROOT/../sswan" 2>/dev/null && pwd || echo "$ROOT/../sswan")}"
BIN="$ROOT/bin/ikev2_run"
C="$ROOT/tests/certs"
RUN="$HERE/run"                                   # writable runtime state
#  Standard IKE ports (we are root, so we can bind 500/4500 — the ports
#  strongSwan's socket-default is built and BPF-filtered for; custom high ports
#  are dropped by its packet filter).  Override with PORT_SS/PORT_NAT if needed.
PORT_SS="${PORT_SS:-500}"                          # strongSwan responder IKE port
PORT_NAT="${PORT_NAT:-4500}"                       # strongSwan NAT-T port
PORT_OURS="${PORT_OURS:-12500}"                    # our initiator's local port

#  Pass "pq" as the first argument to negotiate the hybrid X25519 + ML-KEM-768
#  key exchange (RFC 9370).  strongSwan must have ML-KEM (build with
#  --enable-ml, or use an OpenSSL >= 3.5 with --enable-openssl).
IKE_PROP="aes256gcm16-prfsha256-x25519"
PQ_ARG=""
if [ "${1:-}" = pq ]; then
   IKE_PROP="$IKE_PROP-ke1_mlkem768"
   PQ_ARG="pq"
fi

#  strongSwan bakes its --prefix into charon (RPATH for libstrongswan.so.0 and
#  the directory it dlopen()s plugins from).  Detect that prefix from charon's
#  RPATH so the script adapts to either the container build
#  (prefix /usr/local/app/work/sswan) or a host rebuild (prefix = real path);
#  $BUILD_PREFIX overrides the detection.
ACTUAL_PREFIX="$(cd "$ROOT/../sswan" 2>/dev/null && pwd || echo "$ROOT/../sswan")"
if [ -z "${BUILD_PREFIX:-}" ]; then
   _rp="$(readelf -d "$SS/libexec/ipsec/charon" 2>/dev/null \
          | sed -n 's/.*R\(UN\)\{0,1\}PATH.*\[\(.*\)\]/\2/p' \
          | tr ':' '\n' | grep -E '/lib(64)?/ipsec$' | head -1)"
   if [ -n "$_rp" ]; then
      BUILD_PREFIX="$(dirname "$(dirname "$_rp")")"
   else
      BUILD_PREFIX="/usr/local/app/work/sswan"
   fi
fi

CREATED_LINK=0
cleanup() {
   [ -n "${CPID:-}" ] && kill "$CPID" 2>/dev/null || true
   [ "$CREATED_LINK" = 1 ] && rm -f "$BUILD_PREFIX" 2>/dev/null || true
}
trap cleanup EXIT

#  ---- preconditions ----
[ "$(id -u)" = 0 ] || { echo "ERROR: run on the HOST as root: sudo sh $0"; exit 1; }
[ -x "$BIN" ] || { echo "ERROR: $BIN missing — run 'make build' first"; exit 1; }
[ -x "$SS/libexec/ipsec/charon" ] || { echo "ERROR: strongSwan not found at $SS"; exit 1; }

#  Make strongSwan's baked-in --prefix resolve.  charon's RPATH and (critically)
#  its plugin directory are the absolute build path; if the host mounts the work
#  dir elsewhere they don't exist, so libstrongswan.so.0 / every plugin fails to
#  load.  Symlinking the build prefix itself to the real sswan fixes all baked
#  paths at once — and works even when the parent dir already exists.
if [ "$ACTUAL_PREFIX" != "$BUILD_PREFIX" ]; then
   if [ -L "$BUILD_PREFIX" ] \
      && [ "$(readlink -f "$BUILD_PREFIX")" = "$(readlink -f "$ACTUAL_PREFIX")" ]; then
      :   # a prior run's symlink already points at our build — reuse it
   elif [ -e "$BUILD_PREFIX" ]; then
      echo "WARNING: $BUILD_PREFIX already exists and is not our build."
      echo "         Remove it, or rebuild strongSwan with --prefix=$ACTUAL_PREFIX"
      echo "         ( ./configure --prefix=$ACTUAL_PREFIX && make && make install )."
   elif mkdir -p "$(dirname "$BUILD_PREFIX")" 2>/dev/null \
        && ln -s "$ACTUAL_PREFIX" "$BUILD_PREFIX" 2>/dev/null; then
      CREATED_LINK=1
      echo "NOTE: symlinked $BUILD_PREFIX -> $ACTUAL_PREFIX (removed on exit)"
   else
      echo "WARNING: could not create $BUILD_PREFIX; rebuild with --prefix=$ACTUAL_PREFIX"
   fi
   #  Drive charon through the baked prefix path so RPATH + plugindir resolve.
   [ -x "$BUILD_PREFIX/libexec/ipsec/charon" ] && SS="$BUILD_PREFIX"
fi

#  Belt and suspenders for the shared libraries (lib or lib64; in case the
#  baked path is RUNPATH, which LD_LIBRARY_PATH can override).
export LD_LIBRARY_PATH="$SS/lib64/ipsec:$SS/lib/ipsec${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

case "$(ldd "$BIN" 2>/dev/null)" in
   *"not found"*) echo "WARNING: $BIN has unresolved shared libs (the GNAT runtime";
                  echo "         lives at /opt/gnat, which is not in the mapped work dir).";
                  echo "         Rebuild it statically in the container with:";
                  echo "             gprbuild -P ikev2.gpr -largs -static-libgcc" ;;
esac

mkdir -p "$RUN"

#  ---- generate runtime config ----
#  Do NOT override the vici socket: this swanctl has no --uri option, so charon
#  and swanctl must share the compiled-in default socket path.  We just make
#  sure its directory exists so charon can create the socket.
mkdir -p "$SS/var/run"
#  Log to stderr (unbuffered; the file-target section name can't contain the
#  '.' in a path, which strongSwan's config parser rejects).  net = 2 logs each
#  received/sent packet; we redirect charon's stderr to $RUN/charon.log.
cat > "$RUN/strongswan.conf" <<EOF
charon {
    port       = $PORT_SS
    port_nat_t = $PORT_NAT
    install_routes     = no
    install_virtual_ip = no
    filelog { stderr { default = 2  ike = 2  cfg = 2  net = 2  enc = 1  knl = 1 } }
}
EOF
export STRONGSWAN_CONF="$RUN/strongswan.conf"

#  ---- install responder credentials where swanctl looks ($SS/etc/swanctl) ----
mkdir -p "$SS/etc/swanctl/x509" "$SS/etc/swanctl/private" "$SS/etc/swanctl/x509ca"
cp "$C/resp.pem" "$SS/etc/swanctl/x509/resp.pem"
cp "$C/resp.key" "$SS/etc/swanctl/private/resp.key"
cp "$C/ca.pem"   "$SS/etc/swanctl/x509ca/ca.pem"
#  NOTE: strongSwan's config format takes each value to end-of-line, so every
#  key = value must be on its own line (do not collapse onto one line).
cat > "$SS/etc/swanctl/swanctl.conf" <<EOF
connections {
    interop {
        version = 2
        local_addrs = 127.0.0.1
        proposals = $IKE_PROP
        local {
            auth = pubkey
            certs = resp.pem
            id = responder.ikev2.test
        }
        remote {
            auth = pubkey
            id = initiator.ikev2.test
        }
        children {
            net {
                esp_proposals = aes256gcm16
                local_ts = 0.0.0.0/0
                remote_ts = 0.0.0.0/0
            }
        }
    }
}
EOF

#  ---- start charon (responder), load config, drive our initiator ----
"$SS/libexec/ipsec/charon" >"$RUN/charon.log" 2>&1 &
CPID=$!
sleep 3
kill -0 "$CPID" 2>/dev/null \
   || { echo "charon failed to start:"; cat "$RUN/charon.log"; exit 1; }

"$SS/sbin/swanctl" --load-all
"$SS/sbin/swanctl" --list-conns || true
echo "=== charon UDP listening sockets (expect :$PORT_SS) ==="
ss -ulnp 2>/dev/null | grep -iE "charon|:$PORT_SS|:$PORT_NAT" \
   || netstat -ulnp 2>/dev/null | grep -iE "charon|:$PORT_SS" \
   || echo "(ss/netstat unavailable)"

#  Does plain loopback UDP work on this host at all? (no charon involved)
if command -v python3 >/dev/null 2>&1; then
   echo "=== loopback UDP sanity (python3) ==="
   python3 - <<'PY' 2>&1 || true
import socket
def test(bind_addr, port):
    r = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); r.bind((bind_addr, port)); r.settimeout(2)
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"hello", ("127.0.0.1", port))
    try:
        d, a = r.recvfrom(64); print("  bind %-9s port %d: OK (%r from %s)" % (bind_addr, port, d, a))
    except Exception as e:
        print("  bind %-9s port %d: FAILED (%s)" % (bind_addr, port, e))
    r.close()
test("127.0.0.1", 15700)   # like the python test
test("0.0.0.0",   15701)   # like charon (INADDR_ANY)
PY
fi

echo "=== firewall ruleset (nft / iptables) ==="
{ nft list ruleset 2>/dev/null \
   || iptables-save 2>/dev/null \
   || iptables -L -n -v 2>/dev/null; } | head -50 || echo "(no firewall tool / not readable)"

#  Capture loopback IKE traffic to prove whether the datagram reaches charon
#  and whether charon replies (optional; needs tcpdump).
TCPDUMP_PID=""
if command -v tcpdump >/dev/null 2>&1; then
   tcpdump -i lo -n -U -w "$RUN/ike.pcap" "udp and (port $PORT_SS or port $PORT_NAT)" \
      >/dev/null 2>&1 &
   TCPDUMP_PID=$!
   sleep 1
fi

#  Probe: send a raw UDP datagram straight to charon's port.  If charon's
#  receive path works, its log will show "received packet ... (5 bytes)"; if not
#  even this appears, the datagram is being dropped before charon (firewall on
#  loopback?) — independent of our implementation.
if command -v python3 >/dev/null 2>&1; then
   echo "=== probe: sending 5-byte UDP datagram to 127.0.0.1:$PORT_SS ==="
   python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'probe', ('127.0.0.1', $PORT_SS))" \
      2>/dev/null && echo "probe sent" || echo "probe send failed"
   sleep 1
fi

echo "strongSwan responder ready on UDP $PORT_SS; initiating from our implementation..."
"$BIN" initiator "$PORT_OURS" 127.0.0.1 "$PORT_SS" \
   "$C/seed_init.bin" "$C/init.crt" "$C/ca.crt" initiator.ikev2.test $PQ_ARG || true

#  Did the datagrams actually land in charon's socket?  /proc/net/udp shows
#  rx_queue (col 5, after ':') and drops (last col) per socket.
HEX_SS="$(printf '%04X' "$PORT_SS")"
HEX_NAT="$(printf '%04X' "$PORT_NAT")"
echo "=== charon socket stats (/proc/net/udp; $PORT_SS=$HEX_SS $PORT_NAT=$HEX_NAT) ==="
awk -v p1=":$HEX_SS" -v p2=":$HEX_NAT" \
   'NR==1 || $2 ~ p1"$" || $2 ~ p2"$" {print $1, $2, "txrx="$5, "drops="$NF}' \
   /proc/net/udp 2>/dev/null || true
echo "--- Recv-Q (ss) ---"
ss -uanp 2>/dev/null | grep -E ":$PORT_SS|:$PORT_NAT" || true

sleep 2
[ -n "$TCPDUMP_PID" ] && kill "$TCPDUMP_PID" 2>/dev/null || true
if [ -f "$RUN/ike.pcap" ] && command -v tcpdump >/dev/null 2>&1; then
   echo "=== loopback IKE packets (src -> dst) ==="
   tcpdump -nr "$RUN/ike.pcap" 2>/dev/null | head -20 || true
fi
echo "=== swanctl --list-sas ==="
"$SS/sbin/swanctl" --list-sas || true
echo "=== full charon log ==="
cat "$RUN/charon.log" 2>/dev/null || true

if grep -qiE "IKE_SA .* established|established.*IKE_SA" "$RUN/charon.log" 2>/dev/null; then
   echo "STRONGSWAN INTEROP: PASS (IKE SA established)"
else
   echo "STRONGSWAN INTEROP: handshake did not complete (full log above)"
fi
