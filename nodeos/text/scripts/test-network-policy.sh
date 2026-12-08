#!/usr/bin/env bash
# Exercise the text engine's exact network preflight (check-network.py) in a
# disposable rootless Podman network namespace, as the engine user. No host
# network state is changed.
set -euo pipefail
[[ $(uname -s) == Linux && $EUID -ne 0 ]] || { echo 'Run as an ordinary Linux user' >&2; exit 1; }
command -v podman >/dev/null
PROJECT=$(cd "$(dirname "$0")/../../.." && pwd)
CHECK=$PROJECT/nodeos/text/rootfs/usr/lib/darkbloom/engine/check-network.py
IMAGE=${1:-localhost/darkbloom-nodeos-text-rootfs}
[[ -r $CHECK ]] || { echo 'Missing reviewed checker' >&2; exit 1; }
podman image exists "$IMAGE" || { echo "Missing rootfs test image: $IMAGE" >&2; exit 1; }
podman run --rm --network none --cap-add NET_ADMIN \
    -v "$CHECK:/tmp/check-network.py:ro" \
    --entrypoint /bin/sh "$IMAGE" -c '
set -eu
setpriv --reuid=dbengine --regid=dbjobs --clear-groups /usr/bin/python3 -I /tmp/check-network.py
echo "PASS: a namespace with only lo accepted"
ip link add dbtest type dummy
if setpriv --reuid=dbengine --regid=dbjobs --clear-groups /usr/bin/python3 -I /tmp/check-network.py; then
    echo "FAIL: checker passed with a second interface" >&2; exit 1
fi
echo "PASS: a second interface rejected"
if [ -e /etc/nftables.d/darkbloom-time.nft ]; then
    # Time sync image: the whole ruleset of the image (with its include) decides
    # real sends. The engine has its own namespace (PrivateNetwork=yes), so this
    # namespace stands for the host side, where chronyd and dbnode run.
    /usr/sbin/nft -f /etc/nftables.conf
    ip link set dbtest up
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
'
