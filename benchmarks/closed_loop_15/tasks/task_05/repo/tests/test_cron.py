from datetime import datetime
import unittest
from src.cron import CronExpr
from src.fields import parse_field


class CronTests(unittest.TestCase):
    def test_range_step_anchors_at_range_start(self) -> None:
        is_wild, vals = parse_field("10-25/5", 0, 59)
        self.assertFalse(is_wild)
        self.assertEqual(sorted(vals), [10, 15, 20, 25])
        _, vals2 = parse_field("5-17/4", 0, 59)
        self.assertEqual(sorted(vals2), [5, 9, 13, 17])

    def test_posix_dom_and_dow_union_when_both_restricted(self) -> None:
        expr = CronExpr("0 9 15 * 1")  # 9:00 on 15th OR any Monday
        # 2026-06-15 is a Monday; test another non-Monday 15th (2026-04-15 is Wednesday)
        self.assertTrue(expr.matches(datetime(2026, 4, 15, 9, 0)))
        # 2026-04-20 is a Monday (not 15th)
        self.assertTrue(expr.matches(datetime(2026, 4, 20, 9, 0)))
        # 2026-04-16 is Thursday (neither 15th nor Monday)
        self.assertFalse(expr.matches(datetime(2026, 4, 16, 9, 0)))

    def test_single_day_constraint_when_other_is_wildcard(self) -> None:
        expr = CronExpr("30 14 * * 5")  # Fridays at 14:30
        self.assertTrue(expr.matches(datetime(2026, 4, 17, 14, 30)))
        self.assertFalse(expr.matches(datetime(2026, 4, 16, 14, 30)))
