# Halo inference light bar

On the Halo's normal AMD Linux boot, the RGB bar cycles through a rainbow while the local llama.cpp server processes a request. The bar goes dark when the server is idle or its metrics have been unavailable for five seconds.

## Change the animation

Edit `color_at(seconds)` in [lightbar.py](lightbar.py). It receives monotonic time in seconds and returns a red, green and blue intensity from 0 to 1 for each channel. `CYCLE_SECONDS` sets the loop length, and `FRAME_SECONDS` sets the time between frames. The terminal preview and the hardware use the same function.

Run one cycle in a truecolor terminal on your development machine with Python 3.8 or later.

```sh
python3 tools/halo-inference-led/lightbar.py --preview
```

## Install on AMD Linux

The service expects the `amd_halo:multicolor:status` LED, the vendor's `halo-lp` group with write access to its brightness and color controls, and a local llama.cpp server started with `--metrics`. Check that the active-request gauge is available on your server's port.

```sh
curl -fsS http://127.0.0.1:18562/metrics | grep '^llamacpp:requests_processing '
```

Run these commands from the checkout on the Halo. If an older indicator is running, stop it first with `sudo systemctl stop halo-inference-led` so it restores the previous light-bar settings.

```sh
sudo install -D -m 0644 tools/halo-inference-led/lightbar.py /usr/local/libexec/halo-inference-led.py
sudo install -m 0644 tools/halo-inference-led/halo-inference-led.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now halo-inference-led.service
```

For a different local port, use `sudo systemctl edit halo-inference-led`, add the following override with your port, then run `sudo systemctl restart halo-inference-led`.

```ini
[Service]
Environment=LLAMA_METRICS_PORT=18562
```

## Try a design on the box

After previewing your edit, repeat the `install` command for `lightbar.py` and restart just the indicator with `sudo systemctl restart halo-inference-led`. Submit a request through your usual inference client. Watch the RGB channels and brightness during generation and after the last request finishes.

```sh
watch -n 0.5 'cd /sys/class/leds/amd_halo:multicolor:status && cat multi_intensity brightness'
```

To disable the indicator and restore the light-bar settings captured at service start, run `sudo systemctl disable --now halo-inference-led`.
