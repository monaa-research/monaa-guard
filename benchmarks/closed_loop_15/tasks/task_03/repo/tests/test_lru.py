import unittest
from src.lru import LruCache


class LruTests(unittest.TestCase):
    def test_update_existing_key_at_capacity_does_not_evict(self) -> None:
        cache = LruCache(2)
        cache.put("a", 1)
        cache.put("b", 2)
        cache.put("b", 20)
        self.assertEqual(cache.get("a"), 1)
        self.assertEqual(cache.get("b"), 20)
        self.assertEqual(cache.keys_mru_to_lru(), ["b", "a"])

    def test_capacity_one_eviction_cycle(self) -> None:
        cache = LruCache(1)
        cache.put("x", 10)
        cache.put("y", 20)
        self.assertIsNone(cache.get("x"))
        self.assertEqual(cache.get("y"), 20)
        cache.put("y", 30)
        self.assertEqual(cache.get("y"), 30)
        cache.put("z", 40)
        self.assertIsNone(cache.get("y"))
        self.assertEqual(cache.get("z"), 40)

    def test_get_promotes_to_mru(self) -> None:
        cache = LruCache(2)
        cache.put("k1", 1)
        cache.put("k2", 2)
        self.assertEqual(cache.get("k1"), 1)
        cache.put("k3", 3)
        self.assertIsNone(cache.get("k2"))
        self.assertEqual(cache.get("k1"), 1)
