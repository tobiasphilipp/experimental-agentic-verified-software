#!/bin/sh
#  Userspace ESP gateway demo: two of our gateways, each in its own network
#  namespace, build an IKEv2 SA (optionally post-quantum) and then carry real
#  IP traffic over the proven userspace ESP data plane (RFC 4303 / RFC 4106).
#
#  Topology (all on one host, root required for netns + TUN):
#
#      netns "left"                         netns "right"
#   tun ik0 10.0.1.1/24                   tun ik0 10.0.2.1/24
#        |  (ESP over UDP)                      |
#   veth 10.255.0.1  <----- UDP :500 ----->  veth 10.255.0.2
#       initiator                             responder
#
#  ESP is UDP-encapsulated (RFC 3948-style) so no kernel XFRM is involved; the
#  whole data path is the SPARK IKEv2.ESP unit driven by the ikev2_run shell.
#
#  Usage:  sudo sh tests/interop/run_gateway.sh [pq]
#          ("pq" negotiates the ML-KEM-768 additional key exchange, RFC 9370)
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$ROOT/bin/ikev2_run"
C="$ROOT/tests/certs"
PQ="${1:-}"
PORT=500

[ "$(id -u)" = 0 ] || { echo "must run as root (netns + TUN)"; exit 1; }
[ -x "$BIN" ] || { echo "build first: make build"; exit 1; }

cleanup() {
   kill "${LPID:-}" "${RPID:-}" 2>/dev/null || true
   ip netns del left  2>/dev/null || true
   ip netns del right 2>/dev/null || true
}
trap cleanup EXIT INT TERM

#  Namespaces and the veth carrying IKE/ESP-over-UDP between them.
ip netns add left
ip netns add right
ip link add veth-l netns left type veth peer name veth-r netns right
ip -n left  addr add 10.255.0.1/24 dev veth-l
ip -n right addr add 10.255.0.2/24 dev veth-r
ip -n left  link set veth-l up
ip -n right link set veth-r up
ip -n left  link set lo up
ip -n right link set lo up

#  Pre-create the TUN devices (persistent) and the protected-subnet routes, so
#  the gateway only has to attach to them.  ikev2_run opens /dev/net/tun and
#  TUNSETIFFs the same name, attaching to these.
ip -n left  tuntap add dev ik0 mode tun
ip -n right tuntap add dev ik0 mode tun
ip -n left  addr add 10.0.1.1/24 dev ik0
ip -n right addr add 10.0.2.1/24 dev ik0
ip -n left  link set ik0 up
ip -n right link set ik0 up
ip -n left  route add 10.0.2.0/24 dev ik0
ip -n right route add 10.0.1.0/24 dev ik0

#  Responder (right) protects 10.0.2.0/24; initiator (left) protects 10.0.1.0/24.
ip netns exec right "$BIN" responder "$PORT" - - \
   "$C/seed_resp.bin" "$C/resp.crt" "$C/ca.crt" responder.ikev2.test \
   tsl=10.0.2.0/24 tsr=10.0.1.0/24 tun=ik0 $PQ \
   >/tmp/ikev2_gw_resp.log 2>&1 &
RPID=$!
sleep 1

ip netns exec left "$BIN" initiator "$PORT" 10.255.0.2 "$PORT" \
   "$C/seed_init.bin" "$C/init.crt" "$C/ca.crt" initiator.ikev2.test \
   tsl=10.0.1.0/24 tsr=10.0.2.0/24 tun=ik0 $PQ \
   >/tmp/ikev2_gw_init.log 2>&1 &
LPID=$!

#  Give the handshake a moment, then push traffic across the tunnel.
sleep 2
echo "=== ping 10.0.2.1 (right) from left, through the userspace ESP tunnel ==="
if ip netns exec left ping -c 3 -W 2 10.0.2.1; then
   RESULT=PASS
else
   RESULT=FAIL
fi

echo "=== initiator log ==="; cat /tmp/ikev2_gw_init.log
echo "=== responder log ==="; cat /tmp/ikev2_gw_resp.log
echo "GATEWAY DATA-PLANE: $RESULT"
[ "$RESULT" = PASS ]
