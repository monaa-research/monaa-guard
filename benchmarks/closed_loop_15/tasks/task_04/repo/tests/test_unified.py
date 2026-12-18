import unittest
from src.unified import format_range_unified, generate_hunks


class UnifiedDiffTests(unittest.TestCase):
    def test_pure_insertion_empty_range_anchor(self) -> None:
        self.assertEqual(format_range_unified(0, 0), "0,0")
        self.assertEqual(format_range_unified(4, 4), "4,0")
        self.assertEqual(format_range_unified(2, 3), "3")
        self.assertEqual(format_range_unified(1, 4), "2,3")

    def test_adjacent_changes_merge_into_single_hunk(self) -> None:
        a = [f"line {i}" for i in range(1, 11)]
        b = list(a)
        b[1] = "line 2 modified"
        b[4] = "line 5 modified"
        hunks = generate_hunks(a, b, context=3)
        self.assertEqual(len(hunks), 1)
        self.assertTrue(hunks[0].startswith("@@ -1,8 +1,8 @@"))
        self.assertIn("-line 2", hunks[0])
        self.assertIn("+line 5 modified", hunks[0])

    def test_top_of_file_insertion_header(self) -> None:
        a = []
        b = ["alpha", "beta"]
        hunks = generate_hunks(a, b, context=3)
        self.assertEqual(len(hunks), 1)
        self.assertTrue(hunks[0].startswith("@@ -0,0 +1,2 @@"))
