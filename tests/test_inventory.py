import unittest
from pathlib import Path

from inventory.nmapxml import load
from inventory.report import to_csv, to_html
from inventory.risk import assess, compare

S = Path(__file__).resolve().parents[1] / "samples"


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.w1 = load(S / "lab_scan_week1.xml")
        self.w2 = load(S / "lab_scan_week2.xml")

    def test_hosts_loaded_and_sorted(self):
        self.assertEqual([h.ip for h in self.w1.up_hosts],
                         ["192.168.56.1", "192.168.56.10", "192.168.56.101", "192.168.56.102"])

    def test_ports_sorted(self):
        nums = [p.number for p in self.w2.up_hosts[1].open_ports]
        self.assertEqual(nums, sorted(nums))

    def test_telnet_is_high_risk(self):
        risks = assess(self.w2)
        self.assertTrue(any("telnet" in r.port and r.severity == "High" for r in risks))

    def test_rdp_flagged(self):
        self.assertTrue(any(r.port.startswith("3389") for r in assess(self.w1)))

    def test_diff_finds_new_host_and_ports(self):
        d = compare(self.w1, self.w2)
        self.assertEqual([h.ip for h in d.new_hosts], ["192.168.56.30"])
        self.assertEqual({p.split()[0] for _, p in d.new_ports}, {"21/tcp", "23/tcp"})
        self.assertEqual(d.closed_ports, [])

    def test_same_scan_no_diff(self):
        self.assertTrue(compare(self.w1, self.w1).empty)

    def test_outputs(self):
        self.assertIn("192.168.56.102", to_csv(self.w1))
        self.assertIn("<table>", to_html(self.w1, assess(self.w1)))

    def test_rejects_non_nmap_xml(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
            f.write("<root/>")
        with self.assertRaises(ValueError):
            load(f.name)


if __name__ == "__main__":
    unittest.main()
