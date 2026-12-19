"""Unit tests of the moments an exposure is made of (app/history.py)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

import history  # noqa: E402

PACKAGE = ("plain", "libz")


def state(version):
    return (".".join(map(str, version)), version, [PACKAGE[1]])


def walk(changes, coverage):
    return history.walk("d1", "A1", PACKAGE, changes, coverage)


class WalkTests(unittest.TestCase):
    below_1_1 = [((0,), (1, 1))]
    below_1_2 = [((0,), (1, 2))]

    def test_opens_when_the_vulnerable_version_is_scanned(self):
        records = walk([(6, 3, state((1, 0)))], [(0, 1, self.below_1_1)])
        self.assertEqual([(r["opened_day"], r["closed_day"]) for r in records], [(6, None)])

    def test_coverage_before_publication_exposes_nothing(self):
        records = walk([(2, 1, state((1, 0)))], [(5, 2, self.below_1_1)])
        self.assertEqual([r["opened_day"] for r in records], [5])

    def test_a_late_scan_changes_only_the_days_until_the_next_scan(self):
        changes = [(3, 7, state((1, 0))), (8, 4, state((1, 1)))]     # the first arrived late
        records = walk(changes, [(0, 1, self.below_1_1)])
        self.assertEqual([(r["opened_day"], r["closed_day"]) for r in records], [(3, 8)])

    def test_an_amendment_widens_and_a_withdrawal_ends_the_exposure(self):
        coverage = [(0, 1, self.below_1_1), (5, 3, self.below_1_2), (9, 6, None)]
        records = walk([(1, 2, state((1, 1)))], coverage)
        self.assertEqual([(r["opened_day"], r["closed_day"]) for r in records], [(5, 9)])

    def test_moments_of_one_day_follow_the_order_they_were_accepted(self):
        records = walk([(4, 2, state((1, 0))), (4, 5, state((1, 1)))], [(0, 1, self.below_1_1)])
        self.assertEqual([(r["opened_day"], r["closed_day"]) for r in records], [(4, 4)])

    def test_the_version_shown_follows_the_scans_while_it_is_open(self):
        changes = [(1, 2, state((1, 0))), (3, 4, state((0, 9)))]
        record = walk(changes, [(0, 1, self.below_1_1)])[0]
        self.assertEqual([u[:3] for u in record["updates"]],
                         [(1, "1.0", ["libz"]), (3, "0.9", ["libz"])])

    def test_cutting_records_reopens_what_closed_later(self):
        records = walk([(1, 2, state((1, 0))), (8, 6, state((1, 1)))], [(0, 1, self.below_1_1)])
        cut = history.cut_records(records, (5, 4))
        self.assertEqual([(r["opened_day"], r["closed_day"]) for r in cut], [(1, None)])
        self.assertEqual(records[0]["closed_day"], 8)


if __name__ == "__main__":
    unittest.main()
