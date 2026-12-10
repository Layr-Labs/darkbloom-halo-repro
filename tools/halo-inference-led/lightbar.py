"""Drive the AMD Halo's RGB bar from the local llama.cpp active-request gauge."""
import argparse
import colorsys
import http.client
import signal
import threading
import time
from pathlib import Path

LED = Path("/sys/class/leds/amd_halo:multicolor:status")
CYCLE_SECONDS = 12.0
FRAME_SECONDS = 0.2


def color_at(seconds):
    """Return one frame as (red, green, blue), each between 0 and 1."""
    phase = (seconds % CYCLE_SECONDS) / CYCLE_SECONDS
    return colorsys.hsv_to_rgb(phase, 1.0, 1.0)


def rgb_frame(seconds, maxima):
    return tuple(round(value * limit) for value, limit in zip(color_at(seconds), maxima))


def preview():
    start = time.monotonic()
    while (elapsed := time.monotonic() - start) < CYCLE_SECONDS:
        red, green, blue = rgb_frame(elapsed, (255, 255, 255))
        print(f"\r\033[48;2;{red};{green};{blue}m        \033[0m  RGB {red:3} {green:3} {blue:3}",
              end="", flush=True)
        time.sleep(FRAME_SECONDS)
    print()


def inference_active(port):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request("GET", "/metrics")
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"metrics status {response.status}")
        for line in response:
            fields = line.split()
            if len(fields) >= 2 and fields[0] == b"llamacpp:requests_processing":
                return float(fields[1]) > 0
        raise ValueError("requests_processing gauge unavailable")
    finally:
        connection.close()


def write_if_changed(path, value):
    if path.read_text().strip() != value:
        path.write_text(value + "\n")


def run(port, led, stopping):
    if (led / "multi_index").read_text().split() != ["red", "green", "blue"]:
        raise ValueError("expected a Halo light bar with red, green and blue channels")
    maxima = [int(n) for n in (led / "multi_max_intensity").read_text().split()]
    active_level = (led / "max_brightness").read_text().strip()
    active = False
    last_sample = 0.0
    next_sample = 0.0
    while not stopping.is_set():
        now = time.monotonic()
        if now >= next_sample:
            try:
                active = inference_active(port)
                last_sample = time.monotonic()
            except (OSError, http.client.HTTPException, ValueError):
                if time.monotonic() - last_sample >= 5:
                    active = False
            now = time.monotonic()
            next_sample = now + 0.5
        if active:
            rgb = rgb_frame(now, maxima)
            write_if_changed(led / "multi_intensity", " ".join(map(str, rgb)))
        write_if_changed(led / "brightness", active_level if active else "0")
        stopping.wait(FRAME_SECONDS if active else 0.5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preview", action="store_true", help="show one cycle in a truecolor terminal")
    parser.add_argument("--port", type=int, default=18562, help="local llama.cpp metrics port (default 18562)")
    args = parser.parse_args()
    if args.preview:
        preview()
        return
    stopping = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopping.set())
    signal.signal(signal.SIGINT, lambda *_: stopping.set())
    run(args.port, LED, stopping)


if __name__ == "__main__":
    main()
