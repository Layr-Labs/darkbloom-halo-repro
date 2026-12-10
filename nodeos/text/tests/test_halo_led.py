"""Confinement for the AMD Halo status light bar."""

from pathlib import Path
import unittest

from test_display_kiosk import KG

ROOTFS = Path(__file__).resolve().parents[1] / "rootfs"
LED = "/sys/class/leds/amd_halo:multicolor:status"


class HaloLedTests(unittest.TestCase):
    def test_udev_rule_only_grants_dbnode_access_to_halo_led_attributes(self):
        rule = ROOTFS / "etc/udev/rules.d/90-amd-halo-led.rules"
        self.assertTrue(rule.is_file())
        lines = list(KG.rule_lines(rule.read_text()))
        for tokens in lines:
            self.assertIs(KG.card_verdict(tokens), False)
        self.assertEqual(lines, [[
            ("ACTION", "", "==", "add|change"),
            ("SUBSYSTEM", "", "==", "leds"),
            ("KERNEL", "", "==", "amd_halo:multicolor:status"),
            ("RUN", "", "+=", "/usr/bin/chgrp dbnode /sys%p/brightness /sys%p/multi_intensity"),
            ("RUN", "", "+=", "/usr/bin/chmod 0660 /sys%p/brightness /sys%p/multi_intensity"),
        ]])

    def test_service_keeps_confinement_and_optional_led_paths(self):
        service = KG.parse((ROOTFS / "etc/systemd/system/dbnode.service").read_text())["Service"]
        for key, value in {
            "User": "dbnode",
            "Group": "dbnode",
            "ProtectKernelTunables": "yes",
            "DevicePolicy": "closed",
            "CapabilityBoundingSet": "",
            "NoNewPrivileges": "yes",
        }.items():
            with self.subTest(key=key):
                self.assertEqual(service[key], [value])
        self.assertCountEqual(" ".join(service["ReadWritePaths"]).split(), [
            "/run/dbnode-engine", "/run/dbnode-control", f"-{LED}/brightness", f"-{LED}/multi_intensity",
        ])
