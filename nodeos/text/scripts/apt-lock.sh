#!/bin/sh
# Hold one Containerfile stage's Debian packages to its lock file.
#
# Usage: apt-lock.sh pin LOCK     before the stage's first apt-get install
#        apt-lock.sh check LOCK   after the stage's last apt-get install
#
# LOCK (nodeos/text/packages/<stage>.lock) has one "name=version" line per
# package, sorted by name; lines that start with "#" are comments.
# scripts/lock-packages.py writes it from a resolved install of the stage on
# the pinned base image. "pin" turns it into an apt preferences file, so apt
# installs exactly the locked version of every package that the stage pulls
# in. "check" fails unless every installed package is in LOCK at exactly the
# locked version; a package that the stage newly needs, or a locked version
# that the archive no longer has, stops the build until a reviewed change
# updates the lock. A stage installs a subset of its lock: the lock covers
# every build variant (Wi-Fi mode, time sync, display).
set -eu
# APT_LOCK_PREFERENCES only moves the output for tests/test_image_pins.py.
PREFERENCES=${APT_LOCK_PREFERENCES:-/etc/apt/preferences.d/darkbloom-lock}
entries() {
    grep -v '^#' "$1" | grep -q . || { echo "apt-lock: empty lock $1" >&2; exit 1; }
    if grep -v '^#' "$1" | grep -vqE '^[a-z0-9][a-z0-9+.-]*=[A-Za-z0-9.+~:-]+$'; then
        echo "apt-lock: malformed line in $1" >&2; exit 1
    fi
    grep -v '^#' "$1" | LC_ALL=C sort -c -t '=' -k1,1 -u || { echo "apt-lock: $1 is not sorted by unique name" >&2; exit 1; }
    grep -v '^#' "$1"
}
case "${1:-}:${2:-}" in
pin:?*)
    entries "$2" >/dev/null
    entries "$2" | sed -E 's/^([^=]+)=(.*)$/Package: \1\nPin: version \2\nPin-Priority: 1001\n/' >"$PREFERENCES"
    chmod 0644 "$PREFERENCES"
    ;;
check:?*)
    lock=$(mktemp) installed=$(mktemp)
    entries "$2" >"$lock"
    LC_ALL=C sort -o "$lock" "$lock"
    dpkg-query -W -f='${db:Status-Status} ${Package}=${Version}\n' | awk '$1 == "installed" {print $2}' \
        | LC_ALL=C sort >"$installed"
    test -s "$installed" || { echo 'apt-lock: dpkg-query listed no package' >&2; exit 1; }
    extra=$(LC_ALL=C comm -23 "$installed" "$lock")
    rm -f "$lock" "$installed"
    if test -n "$extra"; then
        printf 'apt-lock: installed but not in %s:\n%s\n' "$2" "$extra" >&2
        exit 1
    fi
    echo "apt-lock: every installed package matches $2"
    ;;
*)
    echo 'Usage: apt-lock.sh {pin|check} LOCK' >&2
    exit 2
    ;;
esac
