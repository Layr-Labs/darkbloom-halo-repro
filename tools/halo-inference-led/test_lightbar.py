"""Exercise the indicator without a model or a physical light bar."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import lightbar


class LightbarTests(unittest.TestCase):
    def test_activity_timeout_and_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            led = Path(directory)
            for name, value in {
                "multi_index": "red green blue", "multi_max_intensity": "50 100 200",
                "max_brightness": "80", "brightness": "30", "multi_intensity": "0 0 0",
            }.items():
                (led / name).write_text(value)

            # After one active request, lose metrics briefly, then for over five seconds.
            times = iter([0, 1, 2, 7, 8, 9])
            now = next(times)
            levels = []
            done = False

            def next_frame(_delay):
                nonlocal now, done
                levels.append(int((led / "brightness").read_text()))
                now = next(times, None)
                done = now is None

            stop = Mock()
            stop.is_set.side_effect = lambda: done
            stop.wait.side_effect = next_frame
            readings = [False, True, OSError(), OSError(), True, False]
            with patch.object(lightbar, "inference_active", side_effect=readings), \
                 patch.object(lightbar.time, "monotonic", side_effect=lambda: now), \
                 patch.object(lightbar, "color_at", return_value=(1.0, 0.5, 0.0)):
                lightbar.run(18562, led, stop)

            self.assertEqual(levels, [0, 80, 80, 0, 80, 0])
            self.assertEqual((led / "multi_intensity").read_text().strip(), "50 50 0")
