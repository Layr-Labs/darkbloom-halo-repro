#!/usr/bin/python3
"""Prove that the text engine has no network before llama-server starts.

dbnode-llama.service runs with PrivateNetwork=yes: its own network namespace
holds only the loopback interface, and llama-server listens on a UNIX socket
(nodeos/text/engine-contract.json). This check fails if the namespace has any
other interface, so a unit change that drops PrivateNetwork= cannot go unseen.
"""
import socket
import sys


def interfaces():
    """The interface names of this process's network namespace (netlink)."""
    return sorted(name for _, name in socket.if_nameindex())


def main():
    if len(sys.argv) != 1:
        return 2
    try:
        names = interfaces()
    except OSError:
        names = None
    if names != ["lo"]:
        print('Engine network confinement check failed', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
