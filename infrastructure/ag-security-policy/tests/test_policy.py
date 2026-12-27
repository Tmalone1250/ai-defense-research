import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from events import observation, replay
from render import configurations, load


class PolicyTests(unittest.TestCase):
    def test_department_interfaces_cover_the_existing_relay_configurations(self):
        policy = load()
        self.assertEqual(len(policy["zones"]), 11)
        self.assertEqual(len({zone["prefix"] for zone in policy["zones"]}), 11)
        self.assertEqual(len({(zone["router"], zone["interface"]) for zone in policy["zones"]}), 11)
        for site, config in [("MainHQ", "hq"), ("Admin", "admin"), ("Tech", "tech")]:
            path = ROOT.parent / "ag-campus-services" / "configs" / f"relay-{config}.conf"
            expected = {line.split("=", 1)[1].split(",")[0]
                        for line in path.read_text().splitlines() if line.startswith("dhcp-relay=")}
            actual = {zone["relay"] for zone in policy["zones"] if zone["router"] == site and zone["relay"]}
            self.assertEqual(actual, expected)

    def test_asymmetric_core_does_not_admit_local_router_access(self):
        rules = configurations(load())
        for core in ("Campus1", "Campus2"):
            self.assertIn('iifname { "eth0", "eth1", "eth2" } oifname', rules[core])
            self.assertNotIn("ct state { established, related }", rules[core])
            self.assertIn("jump default_input_deny", rules[core])
        for building in ("MainHQ", "Admin", "Tech"):
            self.assertIn("hook prerouting priority -150", rules[building])
            self.assertIn("ct mark 0xa6060001 ct state { established, related }", rules[building])
            self.assertIn("192.168.10.23 } ip daddr 192.168.100.21 tcp dport 636", rules[building])
        self.assertIn("tcp dport { 389, 636 } jump directory_deny", rules["SRV-LDAP-1"])

    def test_private_replay_matches_regardless_of_output_path(self):
        with tempfile.TemporaryDirectory() as directory:
            first, second = (Path(directory) / name for name in ("one", "two"))
            self.assertEqual(replay(ROOT / "fixtures", first), 3)
            self.assertEqual(replay(ROOT / "fixtures", second), 3)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            records = [json.loads(line) for line in first.read_text().splitlines()]
        self.assertEqual(records[1]["network"]["ingress_zone"], "security")
        self.assertIsNone(records[1]["network"]["source_zone"])
        self.assertEqual(records[2]["network"]["protocol"], "icmpv6")
        self.assertIsNone(records[2]["network"]["destination_port"])

    def test_malformed_transport_port_rejected(self):
        line = ("1767225600.010000000\tkernel\tag1:allow:ldaps\teth2\teth0\t"
                "192.168.10.23\t192.168.100.21\t6\t65536\t636")
        with self.assertRaises(ValueError):
            observation("MainHQ", line)
