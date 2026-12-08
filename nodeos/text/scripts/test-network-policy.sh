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
ip link del dbtest
'
