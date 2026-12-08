#!/usr/bin/env bash
# Exercise the text engine's exact preflight and nft policy in a disposable
# rootless Podman network namespace. No host firewall state is changed.
set -euo pipefail
[[ $(uname -s) == Linux && $EUID -ne 0 ]] || { echo 'Run as an ordinary Linux user' >&2; exit 1; }
command -v podman >/dev/null
PROJECT=$(cd "$(dirname "$0")/../../.." && pwd)
POLICY=$PROJECT/nodeos/text/rootfs/etc/nftables.conf
CHECK=$PROJECT/nodeos/text/rootfs/usr/lib/darkbloom/engine/check-network.py
IMAGE=${1:-localhost/darkbloom-nodeos-text-rootfs}
[[ -r $POLICY && -r $CHECK ]] || { echo 'Missing reviewed policy or checker' >&2; exit 1; }
podman image exists "$IMAGE" || { echo "Missing rootfs test image: $IMAGE" >&2; exit 1; }
podman run --rm --network none --cap-add NET_ADMIN \
    -v "$POLICY:/tmp/review-nftables.conf:ro" \
    -v "$CHECK:/tmp/check-network.py:ro" \
    --entrypoint /bin/sh "$IMAGE" -c '
set -eu
ip link add dbtest type dummy
ip addr add 192.0.2.2/24 dev dbtest
ip link set dbtest up
printf "DB_COORDINATOR=wss://192.0.2.1:8790/v1/provider/ws\n" >/usr/share/darkbloom/agent.env
if setpriv --reuid=dbengine --regid=dbjobs --clear-groups /usr/bin/python3 -I /tmp/check-network.py; then
    echo "FAIL: checker passed without firewall" >&2; exit 1
fi
echo "PASS: absent firewall rejected"
/usr/sbin/nft -f /tmp/review-nftables.conf
setpriv --reuid=dbengine --regid=dbjobs --clear-groups /usr/bin/python3 -I /tmp/check-network.py
echo "PASS: reviewed firewall accepted"
if [ -e /etc/nftables.d/darkbloom-time.nft ]; then
    # Time sync image: the same ruleset (with its include) decides real sends.
    server=$(awk '"'"'$1 == "server" {print $2; exit}'"'"' /etc/chrony/chrony.conf)
    ip addr add "$server/32" dev dbtest
    ip addr add 192.0.2.3/32 dev dbtest
    /usr/bin/python3 -I -c "
import socket, sys, time
socks = []
for host in sys.argv[1:]:
    for port, kind in ((4460, socket.SOCK_STREAM), (8000, socket.SOCK_STREAM), (123, socket.SOCK_DGRAM)):
        s = socket.socket(socket.AF_INET, kind); s.bind((host, port))
        if kind == socket.SOCK_STREAM: s.listen(8)
        socks.append(s)
time.sleep(20)" "$server" 192.0.2.3 &
    listeners=$!
    sleep 1
    probe() {
        result=$(setpriv --reuid="$1" --regid="$(id -g "$1")" --clear-groups /usr/bin/python3 -I -c "
import errno, socket, sys
proto, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
try:
    if proto == \"udp\":
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b\"x\", (host, port))
    else:
        socket.create_connection((host, port), timeout=2).close()
    print(\"sent\")
except OSError as e:
    print(\"denied\" if e.errno in (errno.EPERM, errno.EACCES, errno.EHOSTUNREACH) else \"error\")
" "$2" "$3" "$4")
        [ "$result" = "$5" ] || { echo "FAIL: $1 $2 $3:$4 gave $result, not $5" >&2; kill "$listeners"; exit 1; }
    }
    probe _chrony udp "$server" 123 sent
    probe _chrony tcp "$server" 4460 sent
    probe _chrony udp 192.0.2.3 123 denied
    probe _chrony tcp "$server" 8000 denied
    probe dbnode udp "$server" 123 denied
    probe dbnode tcp "$server" 4460 denied
    probe dbnode tcp "$server" 8000 sent
    kill "$listeners"
    echo "PASS: time sync rules: only _chrony reaches the time server, on its two ports"
fi
ip link del dbtest
if setpriv --reuid=dbengine --regid=dbjobs --clear-groups /usr/bin/python3 -I /tmp/check-network.py; then
    echo "FAIL: checker passed without route" >&2; exit 1
fi
echo "PASS: absent route rejected"
'
