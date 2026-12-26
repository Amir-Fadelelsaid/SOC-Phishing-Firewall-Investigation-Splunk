"""Offline reference for normalized firewall events within the search horizon."""
import unittest
from collections import defaultdict


def event(t, action="blocked", src="192.0.2.10", dst="198.51.100.5", port=443, proto="tcp"):
    return t, action, src, dst, port, proto


def detect(rows):
    last, hits, buckets = {}, [], defaultdict(list)
    for t, action, src, dst, port, proto in sorted(rows):
        key = src, dst, port, proto
        if action == "blocked":
            last[key] = t
            buckets[t // 300, src].append(dst)
        elif action == "allowed" and key in last and 0 < t - last[key] <= 600:
            hits.append((key, t - last[key]))
    return hits, {k for k, v in buckets.items() if len(v) >= 5 and len(set(v)) >= 3}


class FirewallCases(unittest.TestCase):
    def test_latest_prior_block(self):
        hits, _ = detect([event(30, "allowed"), event(10), event(20)])
        self.assertEqual([delay for _, delay in hits], [10])

    def test_ten_minute_limit(self):
        self.assertTrue(detect([event(0), event(600, "allowed")])[0])
        self.assertFalse(detect([event(0), event(601, "allowed")])[0])

    def test_no_prior_block(self):
        for t in (0, 10):
            self.assertFalse(detect([event(10), event(t, "allowed")])[0])

    def test_unrelated_traffic(self):
        for change in [dict(src="192.0.2.11"), dict(dst="198.51.100.6"),
                       dict(port=80), dict(proto="udp")]:
            self.assertFalse(detect([event(0), event(10, "allowed", **change)])[0])

    def test_repeated_blocks(self):
        events = [event(i, dst=f"198.51.100.{1+i%3}") for i in range(5)]
        self.assertEqual(detect(events)[1], {(0, "192.0.2.10")})
        self.assertFalse(detect(events[:4])[1])

    def test_single_destination(self):
        self.assertFalse(detect([event(i) for i in range(6)])[1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
