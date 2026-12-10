#!/usr/bin/python3 -I
"""Run strix-serve behind the engine contract's UNIX socket (dbnode-llama.service, Inkling 2 Mini images).

strix-halo-engine-lab's strix-serve listens on TCP only. This script starts it on 127.0.0.1:PORT inside the
unit's private network namespace (PrivateNetwork=yes: only the loopback interface, which nothing outside the unit
can reach) and forwards every connection on the contract socket to that port, byte for byte. The agent and the
supervisor reach the engine exactly as they reach llama-server. A connection that arrives before strix-serve
listens is closed at once, so /health on the socket fails until the model is loaded. When strix-serve exits,
this script exits with its status, and PID 1 stops the unit's whole control group (KillMode=control-group).

  shel-engine.py --socket PATH --port PORT -- STRIX-SERVE ARGS...
"""
import asyncio
import os
import signal
import socket
import subprocess
import sys


def parse(argv):
    if len(argv) < 6 or argv[0] != "--socket" or argv[2] != "--port" or argv[4] != "--":
        raise SystemExit(__doc__)
    path, port, cmd = argv[1], int(argv[3]), argv[5:]
    if not path.startswith("/") or not 1024 <= port <= 65535 or not cmd:
        raise SystemExit(__doc__)
    return path, port, cmd


async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(1 << 16)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        try:
            writer.close()
        except OSError:
            pass


async def main():
    path, port, cmd = parse(sys.argv[1:])
    child = subprocess.Popen(cmd, stdin=subprocess.DEVNULL)

    async def client(reader, writer):
        try:
            up_reader, up_writer = await asyncio.open_connection("127.0.0.1", port)
        except OSError:
            writer.close()
            return
        await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))

    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    server = await asyncio.start_unix_server(client, path=path, family=socket.AF_UNIX)
    loop = asyncio.get_running_loop()
    done = loop.create_future()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, lambda: done.done() or done.set_result(143))

    async def watch():
        while child.poll() is None and not done.done():
            await asyncio.sleep(0.5)
        if not done.done():
            done.set_result(child.returncode if child.returncode is not None else 1)

    asyncio.ensure_future(watch())
    status = await done
    server.close()
    if child.poll() is None:
        child.terminate()
    return status


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
